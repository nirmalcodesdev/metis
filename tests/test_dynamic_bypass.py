"""Tests for dynamic obstacle handling: 400 schema oracle and WAF resilience."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from metis.agents.factory import (
    _BASE_TOOLS,
    _COORDINATOR_EXCLUDED_TOOLS,
    _DISCOVERY_EXCLUDED_TOOLS,
    _VALIDATION_EXCLUDED_TOOLS,
)
from metis.runtime.caido_handle import SharedCaidoClient
from metis.tools.primitives.tools import (
    VALID_PRIMITIVE_TYPES,
    clear_primitives,
    get_primitives_snapshot,
)
from metis.tools.proxy.schema_oracle import (
    _extract_schema_diagnostics,
    _infer_default_value,
    _repair_payload,
    adapt_400_request,
)


@pytest.fixture(autouse=True)
def _reset_blackboard():
    clear_primitives()
    yield
    clear_primitives()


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
    async def test_adapt_400_request_auto_repairs_missing_fields(self):
        base_raw = (
            b"POST /api/v1/projects HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"Content-Type: application/json\r\n"
            b"\r\n"
            b'{"title": "Project Alpha"}'
        )

        call_count = 0

        async def mock_replay(_client: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
            nonlocal call_count
            call_count += 1
            body_str = raw.split(b"\r\n\r\n", 1)[1].decode("utf-8", errors="replace")

            if "workspace_id" not in body_str:
                resp_body = json.dumps({
                    "detail": [{"loc": ["body", "workspace_id"], "msg": "Field required", "type": "missing"}]
                })
                return {
                    "request_id": f"repair_{call_count}",
                    "response_raw": f"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\r\n{resp_body}".encode(),
                }
            if "owner_email" not in body_str:
                resp_body = json.dumps({
                    "detail": [{"loc": ["body", "owner_email"], "msg": "Field required", "type": "missing"}]
                })
                return {
                    "request_id": f"repair_{call_count}",
                    "response_raw": f"HTTP/1.1 422 Unprocessable Entity\r\nContent-Type: application/json\r\n\r\n{resp_body}".encode(),
                }

            return {
                "request_id": f"repair_{call_count}",
                "response_raw": b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n{\"id\": \"proj_999\", \"status\": \"created\"}",
            }

        client_mock = MagicMock()
        client_mock.request.get = AsyncMock(
            return_value=MagicMock(
                request=MagicMock(raw=base_raw, host="example.com", port=80, is_tls=False)
            )
        )

        with (
            patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=mock_replay),
            patch(
                "metis.tools.proxy.schema_oracle._ctx_caido",
                return_value=SharedCaidoClient(client_mock),
            ),
        ):
            ctx = MagicMock()
            res_json = await adapt_400_request.on_invoke_tool(
                ctx,
                json.dumps({"request_id": "req_orig", "max_repair_iterations": 3}),
            )
            res = json.loads(res_json)

            assert res["success"] is True
            assert res["final_status"] == 201
            assert "workspace_id" in res["fields_auto_injected"]
            assert "owner_email" in res["fields_auto_injected"]
            assert res["repaired_request_id"] is not None

            # Verify primitive recording
            prims = get_primitives_snapshot()
            assert any(p["primitive_type"] == "schema_oracle_disclosure" for p in prims.values())

    def test_primitive_types_extended(self):
        assert "acl_path_bypass" in VALID_PRIMITIVE_TYPES
        assert "waf_bypass_vector" in VALID_PRIMITIVE_TYPES
        assert "schema_oracle_disclosure" in VALID_PRIMITIVE_TYPES

    def test_tools_registered_in_base_tools(self):
        tool_names = [t.name for t in _BASE_TOOLS]
        assert "adapt_400_request" in tool_names

    def test_tools_accessible_to_solver_and_validation(self):
        assert "adapt_400_request" in _COORDINATOR_EXCLUDED_TOOLS
        assert "adapt_400_request" not in _DISCOVERY_EXCLUDED_TOOLS
        assert "adapt_400_request" not in _VALIDATION_EXCLUDED_TOOLS
