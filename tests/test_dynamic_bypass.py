"""Tests for dynamic obstacle handling: 403 bypass, 400 schema oracle, and WAF resilience."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from metis.agents.factory import (
    _BASE_TOOLS,
    _COORDINATOR_EXCLUDED_TOOLS,
    _DISCOVERY_EXCLUDED_TOOLS,
    _VALIDATION_EXCLUDED_TOOLS,
)
from metis.tools.primitives.tools import (
    VALID_PRIMITIVE_TYPES,
    clear_primitives,
    get_primitives_snapshot,
)
from metis.tools.proxy.bypass_403 import (
    _generate_context_mutations,
    _generate_header_mutations,
    _generate_path_mutations,
    _generate_verb_mutations,
    test_403_bypass,
)
from metis.tools.proxy.schema_oracle import (
    _extract_schema_diagnostics,
    _infer_default_value,
    _repair_payload,
    adapt_400_request,
)
from metis.tools.proxy.tools import fuzz_parameter


@pytest.fixture(autouse=True)
def _reset_blackboard():
    clear_primitives()
    yield
    clear_primitives()


class Test403BypassMutations:
    def test_path_mutations_generation(self):
        muts = _generate_path_mutations("/api/v1/admin/users")
        names = [m["name"] for m in muts]
        assert "trailing_slash" in names
        assert "trailing_dot" in names
        assert "semicolon_suffix" in names
        assert "matrix_param" in names
        assert "double_slash_prefix" in names
        assert "url_encoded_dot_prefix" in names
        assert "traversal_prefix" in names
        assert "case_toggled_route" in names

        semi_mut = next(m for m in muts if m["name"] == "semicolon_suffix")
        assert semi_mut["path"] == "/api/v1/admin/users;"

    def test_header_mutations_generation(self):
        muts = _generate_header_mutations("/admin")
        names = [m["name"] for m in muts]
        assert "x_original_url" in names
        assert "x_rewrite_url" in names
        assert "x_forwarded_for_loopback" in names
        assert "x_custom_ip_authorization" in names
        assert "true_client_ip_loopback" in names
        assert "x_forwarded_proto_https" in names

        orig_url_mut = next(m for m in muts if m["name"] == "x_original_url")
        assert orig_url_mut["use_root_path"] is True
        assert orig_url_mut["headers"] == {"X-Original-URL": "/admin"}

    def test_verb_mutations_generation(self):
        muts = _generate_verb_mutations("GET")
        names = [m["name"] for m in muts]
        assert "method_post" in names
        assert "method_head" in names
        assert "override_header_post_to_get" in names

        override_mut = next(m for m in muts if m["name"] == "override_header_post_to_get")
        assert override_mut["method"] == "POST"
        assert override_mut["headers"]["X-HTTP-Method-Override"] == "GET"

    def test_context_mutations_generation(self):
        muts = _generate_context_mutations("https://target.com/api/admin")
        names = [m["name"] for m in muts]
        assert "xml_http_request" in names
        assert "origin_and_referer" in names
        assert "accept_json_negotiation" in names

        xhr_mut = next(m for m in muts if m["name"] == "xml_http_request")
        assert xhr_mut["headers"] == {"X-Requested-With": "XMLHttpRequest"}


class TestSchemaOracleDiagnostics:
    def test_fastapi_pydantic_error_parsing(self):
        body = json.dumps({
            "detail": [
                {"loc": ["body", "workspace_id"], "msg": "Field required", "type": "missing"},
                {"loc": ["body", "tier"], "msg": "Field required", "type": "missing"},
            ]
        })
        missing, _, ct_err = _extract_schema_diagnostics(body)
        assert "workspace_id" in missing
        assert "tier" in missing
        assert not ct_err

    def test_django_rest_framework_error_parsing(self):
        body = json.dumps({
            "organization_name": ["This field is required."],
            "is_active": ["This field may not be null."],
        })
        missing, _, _ = _extract_schema_diagnostics(body)
        assert "organization_name" in missing
        assert "is_active" in missing

    def test_plaintext_error_parsing(self):
        body = "Error 400: missing required parameter 'account_token'"
        missing, _, _ = _extract_schema_diagnostics(body)
        assert "account_token" in missing

    def test_content_type_mismatch_parsing(self):
        body = '{"error": "Unsupported Media Type: expected application/json"}'
        _, _, ct_err = _extract_schema_diagnostics(body)
        assert ct_err is True

    def test_infer_default_values(self):
        assert _infer_default_value("user_id") == "00000000-0000-0000-0000-000000000001"
        assert _infer_default_value("email") == "probe@target.internal"
        assert _infer_default_value("is_admin") is True
        assert _infer_default_value("role") == "user"
        assert _infer_default_value("amount", "int") == 1

    def test_repair_payload_json(self):
        orig_body = '{"name": "test"}'
        headers = {"content-type": "application/json"}
        missing = ["workspace_id", "is_active"]
        repaired, _ = _repair_payload(orig_body, headers, missing, [], False)  # noqa: FBT003
        parsed = json.loads(repaired)
        assert parsed["name"] == "test"
        assert parsed["workspace_id"] == "00000000-0000-0000-0000-000000000001"
        assert parsed["is_active"] is True


class TestEndToEndDynamicBypass:
    @pytest.mark.asyncio
    async def test_403_bypass_discovers_matrix_parameter_bypass(self):
        mock_client = MagicMock()
        mock_ctx = MagicMock()
        mock_ctx.context = {"caido_client": mock_client}

        raw_req = b"GET /api/v1/admin HTTP/1.1\r\nHost: target.com\r\n\r\n"
        mock_request_data = MagicMock()
        mock_request_data.request.raw = raw_req
        mock_request_data.request.host = "target.com"
        mock_request_data.request.port = 443
        mock_request_data.request.is_tls = True

        async def mock_replay(_client: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
            _ = connection
            raw_str = raw.decode("utf-8", errors="replace")
            if "/api/v1/admin;" in raw_str:
                return {
                    "request_id": "req_bypass_success",
                    "response_raw": (
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                        b'{"status": "admin_dashboard_unlocked", "users": [1, 2, 3]}'
                    ),
                }
            return {
                "request_id": "req_403_blocked",
                "response_raw": (
                    b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nAccess Denied"
                ),
            }

        with (
            patch("metis.tools.proxy.bypass_403._ctx_client", return_value=mock_client),
            patch(
                "metis.tools.proxy.caido_api.get_request_with_client",
                return_value=mock_request_data,
            ),
            patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=mock_replay),
        ):
            res_str = await test_403_bypass.on_invoke_tool(
                mock_ctx, json.dumps({"request_id": "req_initial", "probe_depth": "deep"})
            )
            res = json.loads(res_str)

            assert res["success"] is True
            assert res["baseline_status"] == 403
            assert res["bypasses_confirmed_count"] >= 1
            best = res["best_bypass"]
            assert best is not None
            assert "403 -> 200" in best["status_transition"]
            assert "admin_dashboard_unlocked" in best["sample_body_preview"]

            prims = list(get_primitives_snapshot().values())
            assert any(p["primitive_type"] == "acl_path_bypass" for p in prims)

    @pytest.mark.asyncio
    async def test_403_bypass_accepts_llm_custom_hypotheses(self):
        mock_client = MagicMock()
        mock_ctx = MagicMock()
        mock_ctx.context = {"caido_client": mock_client}

        raw_req = b"GET /api/v1/billing HTTP/1.1\r\nHost: target.com\r\n\r\n"
        mock_request_data = MagicMock()
        mock_request_data.request.raw = raw_req
        mock_request_data.request.host = "target.com"
        mock_request_data.request.port = 443
        mock_request_data.request.is_tls = True

        async def mock_replay(_client: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
            _ = connection
            raw_str = raw.decode("utf-8", errors="replace")
            # Custom header hypothesized by LLM unlocks the endpoint!
            if "X-Tenant-Secret: supersecret" in raw_str:
                return {
                    "request_id": "req_unlocked_custom",
                    "response_raw": (
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                        b'{"status": "billing_admin_unlocked"}'
                    ),
                }
            return {
                "request_id": "req_403",
                "response_raw": b"HTTP/1.1 403 Forbidden\r\n\r\nAccess Denied",
            }

        with (
            patch("metis.tools.proxy.bypass_403._ctx_client", return_value=mock_client),
            patch(
                "metis.tools.proxy.caido_api.get_request_with_client",
                return_value=mock_request_data,
            ),
            patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=mock_replay),
        ):
            res_str = await test_403_bypass.on_invoke_tool(
                mock_ctx,
                json.dumps({
                    "request_id": "req_initial_403",
                    "custom_headers": {"X-Tenant-Secret": "supersecret"},
                    "custom_paths": ["/internal/billing"],
                }),
            )
            res = json.loads(res_str)

            assert res["success"] is True
            assert res["bypasses_confirmed_count"] >= 1
            best = res["best_bypass"]
            assert "403 -> 200" in best["status_transition"]
            assert "billing_admin_unlocked" in best["sample_body_preview"]

    @pytest.mark.asyncio
    async def test_adapt_400_request_auto_repairs_missing_fields(self):
        mock_client = MagicMock()
        mock_ctx = MagicMock()
        mock_ctx.context = {"caido_client": mock_client}

        raw_req = (
            b"POST /api/v1/projects HTTP/1.1\r\n"
            b"Host: target.com\r\n"
            b"Content-Type: application/json\r\n\r\n{}"
        )
        mock_request_data = MagicMock()
        mock_request_data.request.raw = raw_req
        mock_request_data.request.host = "target.com"
        mock_request_data.request.port = 443
        mock_request_data.request.is_tls = True

        async def mock_replay(_client: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
            _ = connection
            raw_str = raw.decode("utf-8", errors="replace")
            if '"workspace_id"' in raw_str:
                return {
                    "request_id": "req_repaired_ok",
                    "response_raw": (
                        b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n"
                        b'{"id": "proj_123", "status": "created"}'
                    ),
                }
            return {
                "request_id": "req_400_err",
                "response_raw": (
                    b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\r\n"
                    b'{"detail": [{"loc": ["body", "workspace_id"], "msg": "Field required"}]}'
                ),
            }

        with (
            patch("metis.tools.proxy.schema_oracle._ctx_client", return_value=mock_client),
            patch(
                "metis.tools.proxy.caido_api.get_request_with_client",
                return_value=mock_request_data,
            ),
            patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=mock_replay),
        ):
            res_str = await adapt_400_request.on_invoke_tool(
                mock_ctx,
                json.dumps({"request_id": "req_bad_initial", "max_repair_iterations": 3}),
            )
            res = json.loads(res_str)

            assert res["success"] is True
            assert res["repaired"] is True
            assert res["original_status"] == 400
            assert res["final_status"] == 201
            assert "workspace_id" in res["fields_auto_injected"]

            prims = list(get_primitives_snapshot().values())
            assert any(p["primitive_type"] == "schema_oracle_disclosure" for p in prims)

    @pytest.mark.asyncio
    async def test_fuzz_parameter_detects_waf_blocks(self):
        mock_client = MagicMock()
        mock_ctx = MagicMock()
        mock_ctx.context = {"caido_client": mock_client}

        raw_req = b"GET /search?q=test HTTP/1.1\r\nHost: target.com\r\n\r\n"
        mock_request_data = MagicMock()
        mock_request_data.request.raw = raw_req
        mock_request_data.request.host = "target.com"
        mock_request_data.request.port = 443
        mock_request_data.request.is_tls = True

        call_count = 0

        async def mock_replay(
            _client: Any, *, raw: bytes = b"", connection: Any = None
        ) -> dict[str, Any]:
            _ = raw
            _ = connection
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return {
                    "request_id": "req_base",
                    "response_raw": (
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nSearch results"
                    ),
                }
            return {
                "request_id": f"req_probe_{call_count}",
                "response_raw": (
                    b"HTTP/1.1 403 Forbidden\r\n"
                    b"CF-RAY: 8292837482-LHR\r\nServer: cloudflare\r\n\r\n"
                    b"error code: 1020 Access Denied"
                ),
            }

        with (
            patch("metis.tools.proxy.tools._ctx_client", return_value=mock_client),
            patch(
                "metis.tools.proxy.caido_api.get_request_with_client",
                return_value=mock_request_data,
            ),
            patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=mock_replay),
        ):
            res_str = await fuzz_parameter.on_invoke_tool(
                mock_ctx, json.dumps({"request_id": "req_base", "parameter_name": "q"})
            )
            res = json.loads(res_str)

            assert res["success"] is True
            assert "waf_detection" in res
            assert res["waf_detection"]["blocked_by_waf"] is True
            assert "Cloudflare" in res["waf_detection"]["waf_provider"]
            assert "interrupted by WAF" in res["summary"]


class TestToolWiringAndPrimitives:
    def test_primitive_types_extended(self):
        assert "acl_path_bypass" in VALID_PRIMITIVE_TYPES
        assert "waf_bypass_vector" in VALID_PRIMITIVE_TYPES
        assert "schema_oracle_disclosure" in VALID_PRIMITIVE_TYPES

    def test_tools_registered_in_base_tools(self):
        tool_names = [t.name for t in _BASE_TOOLS]
        assert "test_403_bypass" in tool_names
        assert "adapt_400_request" in tool_names

    def test_tools_accessible_to_solver_and_validation(self):
        assert "test_403_bypass" in _COORDINATOR_EXCLUDED_TOOLS
        assert "adapt_400_request" in _COORDINATOR_EXCLUDED_TOOLS

        assert "test_403_bypass" not in _DISCOVERY_EXCLUDED_TOOLS
        assert "adapt_400_request" not in _DISCOVERY_EXCLUDED_TOOLS
        assert "test_403_bypass" not in _VALIDATION_EXCLUDED_TOOLS
        assert "adapt_400_request" not in _VALIDATION_EXCLUDED_TOOLS
