"""Autonomous HTTP 400 / 422 Bad Request Schema Oracle & Request Auto-Repair Engine.

Parses diagnostic error bodies from frameworks (FastAPI/Pydantic, Django REST Framework,
Spring Boot/Jackson, Express/Joi, GraphQL) to extract missing required fields, expected
data types, and Content-Type constraints. Dynamically auto-repairs and replays the request
until reaching the application logic layer (HTTP 200/201/204 or 403 Forbidden).
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from agents import RunContextWrapper, function_tool

from metis.tools.primitives.tools import add_primitive
from metis.tools.proxy import caido_api
from metis.tools.proxy.tools import _call as _caido_call
from metis.tools.proxy.tools import _ctx_caido


logger = logging.getLogger(__name__)

# Framework-specific error extraction patterns
_FIELD_REQUIRED_PATTERNS = [
    re.compile(
        r"['\"]?([a-zA-Z0-9_\-]+)['\"]?\s+(?:is required|cannot be null|is missing|"
        r"field required|was not provided)",
        re.IGNORECASE,
    ),
    re.compile(
        r"missing\s+(?:required\s+)?(?:field|parameter|property|key)\s+['\"]?([a-zA-Z0-9_\-]+)['\"]?",
        re.IGNORECASE,
    ),
    re.compile(r"Field\s+['\"]?([a-zA-Z0-9_\-]+)['\"]?\s+is\s+mandatory", re.IGNORECASE),
    re.compile(r"Field error in object '.*' on field '([a-zA-Z0-9_\-]+)'", re.IGNORECASE),
    re.compile(r"Variable \"\$([a-zA-Z0-9_\-]+)\" of required type", re.IGNORECASE),
]

_TYPE_ERROR_PATTERNS = [
    re.compile(
        r"expected\s+(string|int|integer|boolean|array|object|number|list)\b.*?"
        r"(?:for field\s+['\"]?([a-zA-Z0-9_\-]+)['\"])?",
        re.IGNORECASE,
    ),
    re.compile(
        r"invalid\s+(uuid|email|date|integer|number)\s+for\s+['\"]?([a-zA-Z0-9_\-]+)['\"]?",
        re.IGNORECASE,
    ),
]

_CONTENT_TYPE_PATTERNS = [
    re.compile(r"unsupported\s+media\s+type", re.IGNORECASE),
    re.compile(r"content-type.*not\s+supported", re.IGNORECASE),
    re.compile(r"cannot\s+deserialize.*from\s+content\s+type", re.IGNORECASE),
    re.compile(r"expected\s+application/json", re.IGNORECASE),
]


def _infer_default_value(field_name: str, expected_type: str | None = None) -> Any:  # noqa: PLR0911
    """Generate sensible dummy default value based on parameter semantics."""
    fn = field_name.lower()
    t = (expected_type or "").lower()

    if t in ("int", "integer", "number"):
        return 1
    if t in ("bool", "boolean"):
        return True
    if t in ("array", "list"):
        return ["test_item"]
    if t in ("object", "dict"):
        return {"key": "val"}

    if "uuid" in fn or fn == "id" or fn.endswith("_id"):
        return "00000000-0000-0000-0000-000000000001"
    if "email" in fn:
        return "probe@target.internal"
    if fn.startswith(("is_", "has_")) or fn in ("active", "enabled", "verified"):
        return True
    if fn in ("role", "type", "tier", "plan"):
        return "user"
    if fn in ("amount", "quantity", "count", "num", "age", "limit", "offset", "page"):
        return 1
    if fn in ("date", "timestamp", "created_at", "updated_at"):
        return "2026-01-01T00:00:00Z"
    if fn in ("url", "redirect", "callback"):
        return "https://target.internal/"

    return "probe_val"


def _extract_diagnostics_from_json(  # noqa: PLR0912
    data: Any,
) -> tuple[list[str], list[dict[str, str]], bool]:
    """Parse JSON error response structures for schema feedback."""
    missing_fields: list[str] = []
    type_corrections: list[dict[str, str]] = []
    ct_error = False

    if isinstance(data, dict):
        detail = data.get("detail") or data.get("errors") or data.get("error")
        if isinstance(detail, list):
            for item in detail:
                if isinstance(item, dict):
                    loc = item.get("loc") or []
                    msg = str(item.get("msg") or item.get("message") or "")
                    if "missing" in msg.lower() or "required" in msg.lower():
                        for part in reversed(loc):
                            if isinstance(part, str) and part not in ("body", "query", "header"):
                                missing_fields.append(part)
                                break
                    elif "type" in msg.lower():
                        for part in reversed(loc):
                            if isinstance(part, str) and part not in ("body", "query"):
                                type_corrections.append({"field": part, "msg": msg})
                                break

        for k, v in data.items():
            if isinstance(v, list) and v and isinstance(v[0], str):
                v_str = v[0].lower()
                if "required" in v_str or "blank" in v_str or "null" in v_str:
                    missing_fields.append(k)
                elif "valid" in v_str or "expected" in v_str:
                    type_corrections.append({"field": k, "msg": v_str})

        msg_str = str(data.get("message") or data.get("error") or data.get("detail") or "")
        if any(p.search(msg_str) for p in _CONTENT_TYPE_PATTERNS):
            ct_error = True

    return missing_fields, type_corrections, ct_error


def _extract_schema_diagnostics(  # noqa: PLR0912
    body: str,
) -> tuple[list[str], list[dict[str, str]], bool]:
    """Extract missing fields, type requirements, and Content-Type errors from 400 response."""
    missing_fields: list[str] = []
    type_corrections: list[dict[str, str]] = []
    ct_error = False

    stripped = body.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            mf, tc, cte = _extract_diagnostics_from_json(parsed)
            missing_fields.extend(mf)
            type_corrections.extend(tc)
            if cte:
                ct_error = True
        except json.JSONDecodeError:
            pass

    for pattern in _FIELD_REQUIRED_PATTERNS:
        for match in pattern.finditer(body):
            fld = match.group(1).strip()
            if fld and fld not in missing_fields and len(fld) < 50:
                missing_fields.append(fld)

    for pattern in _TYPE_ERROR_PATTERNS:
        for match in pattern.finditer(body):
            expected_type = match.group(1)
            target_field = match.group(2) if match.lastindex and match.lastindex >= 2 else None
            if target_field:
                type_corrections.append({"field": target_field, "expected": expected_type})

    for pattern in _CONTENT_TYPE_PATTERNS:
        if pattern.search(body):
            ct_error = True
            break

    clean_missing: list[str] = []
    for f in missing_fields:
        if f not in clean_missing and f.isidentifier():
            clean_missing.append(f)

    return clean_missing, type_corrections, ct_error


def _repair_payload(  # noqa: PLR0912
    orig_body: str,
    headers: dict[str, str],
    missing_fields: list[str],
    type_corrections: list[dict[str, str]],
    ct_mismatch: bool,
) -> tuple[str, dict[str, str]]:
    """Mutate and repair request body and headers based on diagnostic clues."""
    mut_headers = dict(headers)
    ct = mut_headers.get("content-type", "").lower()

    if ct_mismatch:
        if "application/json" not in ct:
            mut_headers["content-type"] = "application/json"
            form_dict = parse_qs(orig_body, keep_blank_values=True)
            simple_json = {k: v[0] if len(v) == 1 else v for k, v in form_dict.items()}
            orig_body = json.dumps(simple_json) if simple_json else "{}"
        else:
            mut_headers["content-type"] = "application/x-www-form-urlencoded"
            try:
                parsed_json = json.loads(orig_body) if orig_body.strip() else {}
                if isinstance(parsed_json, dict):
                    orig_body = urlencode(parsed_json)
            except json.JSONDecodeError:
                pass

    is_json = "application/json" in mut_headers.get("content-type", "").lower()
    if is_json or orig_body.strip().startswith("{"):
        try:
            body_dict = json.loads(orig_body) if orig_body.strip() else {}
            if isinstance(body_dict, dict):
                for fld in missing_fields:
                    if fld not in body_dict:
                        body_dict[fld] = _infer_default_value(fld)
                for tc in type_corrections:
                    f = tc.get("field")
                    exp = tc.get("expected")
                    if f and f in body_dict:
                        body_dict[f] = _infer_default_value(f, exp)
                return json.dumps(body_dict), mut_headers
        except json.JSONDecodeError:
            pass

    form_data = parse_qs(orig_body, keep_blank_values=True)
    for fld in missing_fields:
        if fld not in form_data:
            form_data[fld] = [str(_infer_default_value(fld))]
    return urlencode(form_data, doseq=True), mut_headers


@function_tool(strict_mode=False)
async def adapt_400_request(
    ctx: RunContextWrapper,
    request_id: str,
    max_repair_iterations: int = 5,
) -> str:
    """Parse HTTP 400/422 error diagnostics and dynamically auto-repair the request schema.

    Extracts missing fields, expected types, and validation rules from the response body,
    mutates Content-Type and payload structure, and replays until the request is accepted
    by the backend application logic (reaching HTTP 200/201/204 OK or 403 Forbidden).

    When successful, records an exploit primitive and outputs the repaired request ID and
    payload shape so the agent can resume differential testing.

    Args:
        ctx: Agent run context containing Caido client.
        request_id: Caido request ID (from ``list_requests``) of the rejected request.
        max_repair_iterations: Maximum consecutive auto-repair iterations to attempt (default 5).
    """
    caido = await _ctx_caido(ctx)
    if caido is None:
        return json.dumps({"success": False, "error": "Caido client not available in run context"})

    async def _do_repair(caido_client: Any) -> dict[str, Any] | None:
        orig = await caido_api.get_request_with_client(caido_client, request_id, part="request")
        if orig is None or orig.request.raw is None:
            return None

        raw_str = orig.request.raw.decode("utf-8", errors="replace")
        components = caido_api.parse_raw_request(raw_str)
        method = components["method"].upper()
        full_url = caido_api.full_url_from_components(orig.request, components, {})
        curr_headers = dict(components["headers"])
        curr_body = components["body"] or ""

        b_conn, b_raw = caido_api.build_raw_request(
            method=method,
            url=full_url,
            headers=curr_headers,
            body=curr_body,
        )
        base_rep = await caido_api.replay_send_raw(caido_client, raw=b_raw, connection=b_conn)
        base_parsed = caido_api.parse_raw_response(base_rep.get("response_raw")) or {}
        curr_status = int(base_parsed.get("status_code") or 0)
        curr_body_resp = str(base_parsed.get("body") or "")

        if curr_status not in (400, 422, 415, 406):
            return {
                "success": False,
                "message": (
                    f"Baseline request returned HTTP {curr_status} "
                    "(not a 400/422/415 schema error)."
                ),
                "baseline_status": curr_status,
                "baseline_body_preview": curr_body_resp[:300],
            }

        iteration_history: list[dict[str, Any]] = []
        cumulative_injected_fields: list[str] = []

        for iteration in range(1, max_repair_iterations + 1):
            missing_fields, type_corrections, ct_mismatch = _extract_schema_diagnostics(
                curr_body_resp
            )

            if not missing_fields and not type_corrections and not ct_mismatch:
                ct_hdr = curr_headers.get("content-type", "").lower()
                if "application/json" not in ct_hdr and curr_body.startswith("{"):
                    ct_mismatch = True
                else:
                    break

            cumulative_injected_fields.extend(
                f for f in missing_fields if f not in cumulative_injected_fields
            )

            repaired_body, repaired_headers = _repair_payload(
                curr_body,
                curr_headers,
                missing_fields,
                type_corrections,
                ct_mismatch,
            )

            r_conn, r_raw = caido_api.build_raw_request(
                method=method,
                url=full_url,
                headers=repaired_headers,
                body=repaired_body,
            )
            r_rep = await caido_api.replay_send_raw(caido_client, raw=r_raw, connection=r_conn)
            r_parsed = caido_api.parse_raw_response(r_rep.get("response_raw")) or {}
            new_status = int(r_parsed.get("status_code") or 0)
            new_body_resp = str(r_parsed.get("body") or "")

            iter_record = {
                "iteration": iteration,
                "missing_fields_identified": missing_fields,
                "type_corrections_identified": type_corrections,
                "content_type_mismatch": ct_mismatch,
                "status_transition": f"{curr_status} -> {new_status}",
                "repaired_request_id": r_rep.get("request_id"),
                "repaired_body_sample": repaired_body[:300],
            }
            iteration_history.append(iter_record)

            if new_status in (200, 201, 204) or (new_status == 403 and curr_status != 403):
                parsed_url = urlsplit(full_url)
                path = parsed_url.path or "/"

                add_primitive(
                    primitive_type="schema_oracle_disclosure",
                    value=f"Fields: {cumulative_injected_fields}",
                    source_surface=path,
                    description=(
                        f"Schema Oracle auto-repaired 400 rejection on {method} {full_url}: "
                        f"{curr_status} -> {new_status}"
                    ),
                    http_exchange_id=r_rep.get("request_id"),
                )

                return {
                    "success": True,
                    "repaired": True,
                    "target_url": full_url,
                    "original_status": curr_status,
                    "final_status": new_status,
                    "repaired_request_id": r_rep.get("request_id"),
                    "iterations_completed": len(iteration_history),
                    "fields_auto_injected": cumulative_injected_fields,
                    "final_repaired_body": repaired_body,
                    "final_headers": repaired_headers,
                    "history": iteration_history,
                    "summary": (
                        f"Schema Oracle auto-repair succeeded! Injected fields "
                        f"{cumulative_injected_fields}. Status transitioned from {curr_status} -> "
                        f"{new_status}. Request has reached the application logic layer."
                    ),
                }

            curr_status = new_status
            curr_body_resp = new_body_resp
            curr_body = repaired_body
            curr_headers = repaired_headers

        return {
            "success": False,
            "repaired": False,
            "target_url": full_url,
            "original_status": 400,
            "final_status": curr_status,
            "iterations_completed": len(iteration_history),
            "fields_auto_injected": cumulative_injected_fields,
            "history": iteration_history,
            "summary": (
                f"Auto-repair completed {len(iteration_history)} iterations without logic access. "
                f"Final status remains {curr_status}."
            ),
        }

    try:
        res = await _caido_call(caido, _do_repair, idempotent=False)
    except Exception as exc:
        logger.exception("adapt_400_request error")
        return json.dumps({"success": False, "error": f"adapt_400_request failed: {exc!s}"})

    if res is None:
        return json.dumps({"success": False, "error": f"Request {request_id} not found in Caido"})

    return json.dumps(res, ensure_ascii=False, default=str)
