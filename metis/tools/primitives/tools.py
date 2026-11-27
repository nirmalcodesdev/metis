"""Shared Exploit Primitive & Leaked-Identifier Blackboard.

Allows discovery and recon agents to publish low-severity building blocks
(leaked UUIDs, tokens, open redirects, CSPT sinks, LFI file-read primitives,
CORS reflections, mass-assignment fields) so validation and exploitation
subagents can chain them into high-impact vulnerabilities.
Mirrored to ``{state_dir}/primitives.json``.
"""

from __future__ import annotations

import json
import logging
import re
import tempfile
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from agents import function_tool

from metis.tools.primitives.lattice import (
    PlanResult,
    _primitive_is_verified,
    get_lattice,
    plan_default_objectives,
    plan_to_objective,
)


logger = logging.getLogger(__name__)

# Known primitive kinds, from the open-world kind catalog (§3.1). This set is
# advisory vocabulary, not a gate: ``add_primitive`` accepts any kind slug and
# unknown kinds are recorded rather than rejected — an enum always loses to an
# agent that discovers something new. Capabilities for known kinds are derived
# from the catalog; the recipe (or an explicit override) declares them for
# custom kinds.
VALID_PRIMITIVE_TYPES: frozenset[str] = frozenset(get_lattice().kinds)

#: Sentinel header values proving a binding's secret was redacted at rest (§3.5).
REDACTED_HEADER_PREFIX = "<redacted:"

#: Headers whose values are secrets or credentials — never stored in plaintext.
SENSITIVE_BINDING_HEADERS: frozenset[str] = frozenset(
    {"authorization", "proxy-authorization", "cookie", "x-api-key", "x-vault-token"}
)

# Capability Taxonomy for Multi-Hop State Graph Traversal
# DEPRECATED legacy constants from the closed-dictionary era (§1.1). Kept only
# as an alias vocabulary for stored artifacts; the authoritative capability
# model is the open-world lattice in ``metis/tools/primitives/lattice.py``
# backed by ``data/capability_lattice.yaml`` + ``data/primitive_kinds.yaml``.
CAP_UNAUTHENTICATED = "cap:unauthenticated"
CAP_USER_UUID = "cap:user_uuid"
CAP_LOW_PRIV_TOKEN = "cap:low_priv_token"  # noqa: S105
CAP_ADMIN_SECRET = "cap:admin_secret"  # noqa: S105
CAP_ADMIN_TOKEN = "cap:admin_token"  # noqa: S105
CAP_CSPT_TRAVERSAL = "cap:cspt_traversal"
CAP_SSRF_INTERNAL = "cap:ssrf_internal"
CAP_ARBITRARY_FILE_READ = "cap:arbitrary_file_read"
CAP_PROTOTYPE_POLLUTION = "cap:prototype_pollution"
CAP_CACHE_POISONED = "cap:cache_poisoned"
CAP_FILE_UPLOAD = "cap:file_upload"
CAP_XSS_STORED = "cap:xss_stored"
CAP_XSS_DOM = "cap:xss_dom"
CAP_CSRF_BYPASS = "cap:csrf_bypass"
CAP_OPEN_REDIRECT = "cap:open_redirect"
CAP_RCE = "cap:rce"
CAP_ACCOUNT_TAKEOVER = "cap:account_takeover"
CAP_DATA_EXFILTRATION = "cap:data_exfiltration"
CAP_ACL_BYPASS = "cap:acl_bypass"
CAP_SHADOW_API_ACCESS = "cap:shadow_api_access"
CAP_CONCURRENCY_DESYNC = "cap:concurrency_desync"

PRIMITIVE_GRAPH_RULES: dict[str, dict[str, Any]] = {
    "leaked_uuid": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_USER_UUID],
        "action": "Harvest victim user or tenant UUID",
    },
    "leaked_token": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_LOW_PRIV_TOKEN],
        "action": "Replay captured token/session",
    },
    "leaked_secret": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_ADMIN_SECRET],
        "action": "Recover cryptographic secret or API signing key",
    },
    "file_read_primitive": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_ARBITRARY_FILE_READ, CAP_ADMIN_SECRET],
        "action": "Read server configuration or secret files via LFI",
    },
    "lfi_readable_file": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_ARBITRARY_FILE_READ, CAP_ADMIN_SECRET],
        "action": "Read server configuration or secret files via LFI",
    },
    "open_redirect": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_OPEN_REDIRECT],
        "action": "Induce client or server redirect to arbitrary target",
    },
    "cspt_sink": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_CSPT_TRAVERSAL],
        "action": "Traverse client-side fetch/XHR path",
    },
    "cors_reflection": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_DATA_EXFILTRATION, CAP_USER_UUID],
        "action": "Exfiltrate private cross-origin response data",
    },
    "csrf_bypass": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_CSRF_BYPASS],
        "action": "Bypass cross-site request forgery protections",
    },
    "prototype_pollution": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_PROTOTYPE_POLLUTION],
        "action": "Pollute JavaScript Object prototype",
    },
    "cache_poisoning": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_CACHE_POISONED],
        "action": "Poison reverse proxy/CDN cache with unkeyed inputs",
    },
    "file_upload_sink": {
        "consumes": [CAP_LOW_PRIV_TOKEN, CAP_UNAUTHENTICATED],
        "produces": [CAP_FILE_UPLOAD],
        "action": "Upload arbitrary or polyglot file payload",
    },
    "semantic_parser_differential": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_ACL_BYPASS],
        "action": "Bypass gateway ACL via path parser disparity",
    },
    "acl_path_bypass": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_ACL_BYPASS],
        "action": "Bypass gateway ACL via normalized path traversal",
    },
    "shadow_api_endpoint": {
        "consumes": [CAP_UNAUTHENTICATED, CAP_USER_UUID],
        "produces": [CAP_SHADOW_API_ACCESS, CAP_LOW_PRIV_TOKEN],
        "action": "Probe deprecated shadow API route with victim identifier",
    },
    "race_condition": {
        "consumes": [CAP_LOW_PRIV_TOKEN, CAP_UNAUTHENTICATED],
        "produces": [CAP_CONCURRENCY_DESYNC],
        "action": "Execute concurrency burst against state mutation",
    },
    "jwt_authentication_bypass": {
        "consumes": [CAP_ADMIN_SECRET],
        "produces": [CAP_ADMIN_TOKEN],
        "action": "Forge administrative JWT token using recovered secret",
    },
    "compromised_credential": {
        "consumes": [CAP_UNAUTHENTICATED],
        "produces": [CAP_ADMIN_TOKEN, CAP_LOW_PRIV_TOKEN],
        "action": "Authenticate with compromised user/admin credentials",
    },
    "bfla_endpoint": {
        "consumes": [
            CAP_LOW_PRIV_TOKEN,
            CAP_ADMIN_TOKEN,
            CAP_USER_UUID,
            CAP_ACL_BYPASS,
            CAP_SHADOW_API_ACCESS,
            CAP_CSRF_BYPASS,
        ],
        "produces": [CAP_ACCOUNT_TAKEOVER, CAP_DATA_EXFILTRATION],
        "terminal_severity": "critical",
        "action": "Execute privileged administrative mutation or cross-tenant query",
    },
    "ssrf_sink": {
        "consumes": [CAP_OPEN_REDIRECT, CAP_CSPT_TRAVERSAL, CAP_UNAUTHENTICATED],
        "produces": [CAP_SSRF_INTERNAL, CAP_ADMIN_SECRET],
        "terminal_severity": "critical",
        "action": "Trigger server-side fetch targeting cloud metadata or internal network",
    },
    "xss_sink": {
        "consumes": [
            CAP_CSPT_TRAVERSAL,
            CAP_PROTOTYPE_POLLUTION,
            CAP_FILE_UPLOAD,
            CAP_CACHE_POISONED,
            CAP_UNAUTHENTICATED,
        ],
        "produces": [CAP_XSS_DOM, CAP_XSS_STORED, CAP_ACCOUNT_TAKEOVER],
        "terminal_severity": "high",
        "action": "Inject payload into unescaped client DOM sink",
    },
    "rce_sink": {
        "consumes": [
            CAP_ADMIN_TOKEN,
            CAP_ADMIN_SECRET,
            CAP_FILE_UPLOAD,
            CAP_ARBITRARY_FILE_READ,
            CAP_SSRF_INTERNAL,
        ],
        "produces": [CAP_RCE],
        "terminal_severity": "critical",
        "action": "Execute arbitrary operating system commands",
    },
    "deserialization_sink": {
        "consumes": [CAP_ADMIN_SECRET, CAP_LOW_PRIV_TOKEN, CAP_UNAUTHENTICATED],
        "produces": [CAP_RCE],
        "terminal_severity": "critical",
        "action": "Deliver serialized gadget payload to gain RCE",
    },
}

_CHAIN_SUGGESTIONS: dict[str, list[str]] = {
    "origin_ip_discovered": [
        "Send requests directly to https://<origin_ip>/ with `Host: <target_domain>` "
        "to bypass CDN/WAF rules and rate limits.",
        "Check if administrative, internal, or debug endpoints are directly reachable "
        "without edge WAF inspection.",
    ],
    "leaked_uuid": [
        "Supply this leaked UUID to IDOR/BOLA tests on object endpoints "
        "(satisfies attacker-acquisition proof).",
        "Test password-reset, profile-update, or order-lookup endpoints with this victim UUID.",
    ],
    "leaked_token": [
        "Replay this token against authenticated API endpoints or exchange it for a session.",
        "Inspect token claims/entropy and test whether it remains valid after logout or rotation.",
    ],
    "leaked_secret": [
        "Use leaked secret/key to sign forged session cookies (Flask/Rails/Express) or JWT tokens.",
        "Test leaked API credentials against internal/cloud endpoints or third-party integrations.",
    ],
    "open_redirect": [
        "Chain with OAuth/OIDC `redirect_uri` or `state` parameter to exfiltrate auth codes.",
        "Chain with server-side URL fetchers (SSRF) to bypass allowlists via HTTP 302 redirect.",
        "Chain with Client-Side Path Traversal (CSPT) to redirect browser `fetch()` calls.",
    ],
    "cspt_sink": [
        "CSPT-to-CSRF: Traverse path (`../../api/admin/...`) in state-changing browser `fetch`.",
        "CSPT-to-XSS: Traverse a GET `fetch` sink that renders JSON/HTML into the DOM.",
    ],
    "file_read_primitive": [
        "Read `/proc/self/environ`, `.env`, or `settings.py` to extract signing keys.",
        "Read application source files to uncover hidden admin routes and deserialization sinks.",
    ],
    "lfi_readable_file": [
        "Read `/proc/self/environ`, `.env`, or configuration files to extract signing keys.",
        (
            "Chain with secret recovery for forged administrative session cookies or "
            "deserialization RCE."
        ),
    ],
    "cors_reflection": [
        "Verify whether `Access-Control-Allow-Credentials: true` accompanies origin reflection.",
    ],
    "mass_assignment_field": [
        "Inject discovered model property (`role`, `is_admin`, `tenant_id`) into write requests.",
    ],
    "ssrf_sink": [
        "Probe cloud metadata (`169.254.169.254`), internal ports, or protocol wrappers.",
    ],
    "bfla_endpoint": [
        "Send requests using unprivileged user tokens (`user_a`) to privileged admin routes.",
        "Test vertical privilege escalation or role manipulation without admin credentials.",
    ],
    "workflow_anomaly": [
        "Test multi-step state machine bypass: execute payment/fulfillment step before auth.",
        "Test parameter tampering between workflow steps (e.g. price, quantity, coupon reuse).",
    ],
    "cache_poisoning": [
        "Inject unkeyed headers (`X-Forwarded-Host`, `X-Original-URL`) to store poisoned cache.",
        "Chain with stored XSS or defacement targeting cached responses for all visitors.",
    ],
    "crypto_padding_oracle": [
        "Execute CBC padding oracle decryption or bit-flipping to decrypt or forge tokens.",
        "Chain with authentication bypass or privileged cookie manipulation.",
    ],
    "csrf_bypass": [
        "Test state-changing requests without CSRF tokens or with stripped anti-CSRF headers.",
        "Chain with CSPT or open redirect to forge victim actions across origins.",
    ],
    "header_injection": [
        "Inject CRLF (`\\r\\n`) characters to set arbitrary response headers or split responses.",
        "Chain with cache poisoning, cross-site scripting, or cookie tossing.",
    ],
    "host_header_poisoning": [
        "Manipulate `Host` or `X-Forwarded-Host` during password resets to hijack reset links.",
        "Chain with web cache poisoning or SSRF via reverse proxy routing.",
    ],
    "request_smuggling_socket": [
        "Exploit CL.TE / TE.CL desync to poison front-end pipeline sockets or steal requests.",
        "Chain with credential capture or administrative route bypass.",
    ],
    "deserialization_sink": [
        "Craft serialized gadget payloads (ysoserial, py-pickle) for remote code execution.",
        "Chain with internal service compromise or persistence.",
    ],
    "file_upload_sink": [
        "Upload executable web shells, polyglot scripts, or SVG files to gain RCE or stored XSS.",
        "Test extension bypass, MIME sniffing, and directory traversal during file upload.",
    ],
    "ldap_injection": [
        "Inject LDAP filter wildcards or operators (`*`, `)(|`) to bypass authentication.",
        "Chain with administrative login bypass or sensitive user attribute enumeration.",
    ],
    "nosql_operator_injection": [
        "Inject NoSQL query operators (`$gt`, `$ne`, `$where`) to bypass auth or extract data.",
        "Chain with database exfiltration or password reset token extraction.",
    ],
    "prototype_pollution": [
        "Inject `__proto__` or `constructor.prototype` properties to pollute Object prototypes.",
        "Chain with client-side DOM XSS gadgets or server-side denial-of-service / RCE.",
    ],
    "race_condition": [
        "Execute synchronized HTTP/2 single-packet bursts to double-spend or bypass limits.",
        "Test TOCTOU race windows on coupon redemption, gift cards, or invite acceptance.",
    ],
    "argument_injection_primitive": [
        "Inject command-line flags (`--output`, `--eval`, `-o`) into underlying system tools.",
        "Chain with arbitrary file write or remote code execution.",
    ],
    "semantic_parser_differential": [
        "Exploit differences between edge reverse proxy and backend server URL parsing.",
        "Chain with WAF/auth-rule bypass to reach internal microservices.",
    ],
    "shadow_api_endpoint": [
        "Test deprecated API versions (`/v1/`) with outdated auth checks or known regressions.",
        "Chain with IDOR, BFLA, or parameter injection against older backend handlers.",
    ],
    "subdomain_takeover": [
        "Verify dangling CNAME or DNS record pointing to unclaimed third-party cloud service.",
        "Claim the cloud asset to execute stored XSS or session hijacking under target domain.",
    ],
    "compromised_credential": [
        "Replay discovered credentials against admin portals, API endpoints, SSH, or SSO.",
        "Chain with BFLA or sensitive configuration export.",
    ],
    "xss_sink": [
        "Craft DOM or stored XSS payloads targeting sinks (`innerHTML`, `eval`, `document.write`).",
        "Chain with session token exfiltration, CSRF bypass, or credential harvesting.",
    ],
    "prompt_injection_sink": [
        "Inject adversarial instructions into LLM application inputs to override system prompts.",
        "Chain with unauthorized tool invocation or server-side credential disclosure.",
    ],
    "acl_path_bypass": [
        "Replay privileged/admin operations using confirmed path normalization or proxy headers.",
        "Chain with BOLA/IDOR or mass assignment to escalate privileges behind the gate.",
    ],
    "waf_bypass_vector": [
        "Deliver SQLi, RCE, or SSTI payloads through confirmed zonal transmutation or encoding.",
        "Chain with blind injection or OAST callback triggers.",
    ],
    "schema_oracle_disclosure": [
        "Use disclosed required fields and data types to construct valid API mutations.",
        "Probe newly uncovered model attributes for Mass Assignment (CWE-915).",
    ],
}

_primitives_storage: dict[str, dict[str, Any]] = {}
_primitive_links: dict[str, list[dict[str, Any]]] = {}
_workflow_states: dict[str, list[dict[str, Any]]] = {}
_synthesized_chains_storage: dict[str, dict[str, Any]] = {}
_chain_executions_storage: dict[str, dict[str, Any]] = {}
_objectives_met_storage: set[str] = set()
_primitives_lock = threading.RLock()
_primitives_path: Path | None = None


def clear_primitives() -> None:
    """Clear all stored primitives, links, workflow states, and synthesized chains."""
    with _primitives_lock:
        _primitives_storage.clear()
        _primitive_links.clear()
        _workflow_states.clear()
        _synthesized_chains_storage.clear()
        _chain_executions_storage.clear()
        _objectives_met_storage.clear()


def hydrate_primitives_from_disk(state_dir: Path) -> None:
    """Point the primitives blackboard at ``state_dir/primitives.json`` and load entries."""
    global _primitives_path  # noqa: PLW0603
    _primitives_path = state_dir / "primitives.json"
    with _primitives_lock:
        _primitives_storage.clear()
        _primitive_links.clear()
        _workflow_states.clear()
        _synthesized_chains_storage.clear()
        _chain_executions_storage.clear()
        if not _primitives_path.exists():
            return
        try:
            data = json.loads(_primitives_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception(
                "primitives.json at %s is unreadable; starting with empty store",
                _primitives_path,
            )
            return
        if not isinstance(data, dict):
            return
        raw_prims = data.get("primitives", data)
        if isinstance(raw_prims, dict):
            _primitives_storage.update(
                {
                    pid: entry
                    for pid, entry in raw_prims.items()
                    if isinstance(pid, str) and isinstance(entry, dict)
                }
            )
        raw_links = data.get("links", {})
        if isinstance(raw_links, dict):
            _primitive_links.update(
                {
                    lid: list(entries)
                    for lid, entries in raw_links.items()
                    if isinstance(lid, str) and isinstance(entries, list)
                }
            )
        raw_wf = data.get("workflow_states", {})
        if isinstance(raw_wf, dict):
            _workflow_states.update(
                {
                    k: list(v)
                    for k, v in raw_wf.items()
                    if isinstance(k, str) and isinstance(v, list)
                }
            )
        raw_chains = data.get("synthesized_chains", {})
        if isinstance(raw_chains, dict):
            _synthesized_chains_storage.update(
                {
                    cid: entry
                    for cid, entry in raw_chains.items()
                    if isinstance(cid, str) and isinstance(entry, dict)
                }
            )
        raw_execs = data.get("chain_executions", {})
        if isinstance(raw_execs, dict):
            _chain_executions_storage.update(
                {
                    cid: entry
                    for cid, entry in raw_execs.items()
                    if isinstance(cid, str) and isinstance(entry, dict)
                }
            )
        raw_met = data.get("objectives_met", [])
        if isinstance(raw_met, list):
            _objectives_met_storage.update(str(item) for item in raw_met if str(item).strip())
        logger.info(
            "primitives hydrated from %s (%d entr(ies), %d workflow(s))",
            _primitives_path,
            len(_primitives_storage),
            len(_workflow_states),
        )


def _persist_locked() -> None:
    """Mirror the primitives blackboard to disk. Callers must hold ``_primitives_lock``."""
    path = _primitives_path
    if path is None:
        return
    try:
        payload = json.dumps(
            {
                "primitives": _primitives_storage,
                "links": _primitive_links,
                "workflow_states": _workflow_states,
                "synthesized_chains": _synthesized_chains_storage,
                "chain_executions": _chain_executions_storage,
                "objectives_met": sorted(_objectives_met_storage),
            },
            ensure_ascii=False,
            default=str,
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp.write(payload)
            tmp_path = Path(tmp.name)
        tmp_path.replace(path)
    except OSError:
        logger.exception("primitives persist to %s failed", path)


def get_primitives_snapshot() -> dict[str, dict[str, Any]]:
    """Return a copy of all recorded primitives."""
    with _primitives_lock:
        return {k: dict(v) for k, v in _primitives_storage.items()}


def _as_cap_list(value: Any) -> list[str]:
    """Capabilities arrive as a list, a JSON list string, or a comma string."""
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("["):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, list):
                    return [str(v).strip() for v in parsed if str(v).strip()]
            except json.JSONDecodeError:
                pass
        return [part.strip() for part in text.split(",") if part.strip()]
    if isinstance(value, (list, tuple, set, frozenset)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [str(value).strip()] if str(value).strip() else []


def _redact_binding_headers(headers: dict[str, str], auth_principal: str | None) -> dict[str, str]:
    """Redact secret-bearing header values at rest (§3.5). Replays re-derive
    credentials from the named principal's live session instead."""
    redacted: dict[str, str] = {}
    owner = (auth_principal or "principal").strip() or "principal"
    for name, value in (headers or {}).items():
        lname = str(name).strip().lower()
        lvalue = str(value)
        if (
            lname in SENSITIVE_BINDING_HEADERS
            and lvalue
            and not lvalue.startswith(REDACTED_HEADER_PREFIX)
        ):
            redacted[str(name)] = f"{REDACTED_HEADER_PREFIX}{owner}>"
        else:
            redacted[str(name)] = lvalue
    return redacted


def _normalize_binding(binding: Any, auth_principal: str | None) -> dict[str, Any] | None:
    """Normalize a binding into the stored exchange shape (§3.3).

    A binding is the actual exchange that produced the primitive: method,
    path, headers, auth context and notes. Secrets are redacted at rest;
    the replay fills them from the named principal at execution time.
    """
    if binding is None:
        return None
    if isinstance(binding, str):
        try:
            binding = json.loads(binding)
        except (json.JSONDecodeError, TypeError):
            return None
    if not isinstance(binding, dict):
        return None
    method = str(binding.get("method") or "GET").strip().upper() or "GET"
    url = str(binding.get("url") or binding.get("path") or "").strip()
    headers_raw = binding.get("headers")
    headers = (
        {str(k): str(v) for k, v in headers_raw.items() if str(k).strip()}
        if isinstance(headers_raw, dict)
        else {}
    )
    principal = str(binding.get("auth_principal") or auth_principal or "").strip() or None
    if not url and not headers:
        return None
    normalized: dict[str, Any] = {
        "method": method,
        "url": url,
        "headers": _redact_binding_headers(headers, principal),
        "body": binding.get("body"),
        "auth_principal": principal,
    }
    notes = str(binding.get("notes") or "").strip()
    if notes:
        normalized["notes"] = notes
    return normalized


def _normalize_oracle(oracle: Any) -> dict[str, Any] | None:
    """Normalize the oracle that proves a primitive's exchange (§3.3)."""
    if oracle is None:
        return None
    if isinstance(oracle, str):
        text = oracle.strip()
        if not text:
            return None
        if text.startswith("{"):
            try:
                oracle = json.loads(text)
            except json.JSONDecodeError:
                return {"contains": [text]}
            # Parsed — fall through to the dict handling below.
        else:
            return {"contains": [text]}
    if not isinstance(oracle, dict):
        return None
    normalized: dict[str, Any] = {}
    if oracle.get("expected_status"):
        normalized["expected_status"] = oracle["expected_status"]
    if oracle.get("contains"):
        normalized["contains"] = oracle["contains"]
    if oracle.get("regex"):
        normalized["regex"] = oracle["regex"]
    if oracle.get("json_path"):
        normalized["json_path"] = oracle["json_path"]
    return normalized or None


def _resolve_binding_status(
    *, kind: str, binding: dict[str, Any] | None, http_exchange_id: str | None
) -> str:
    """An executable primitive with no binding is a note, not a primitive (§3.3)."""
    spec = get_lattice().kind_spec(kind)
    if binding is not None:
        return "bound"
    if http_exchange_id:
        return "exchange_ref"
    if spec is not None and not spec.step:
        return "material"
    return "note"


def add_primitive(
    primitive_type: str,
    value: str,
    source_surface: str,
    description: str,
    http_exchange_id: str | None = None,
    *,
    produces: list[str] | str | None = None,
    consumes: list[str] | str | None = None,
    binding: dict[str, Any] | str | None = None,
    oracle: dict[str, Any] | str | None = None,
    cost_profile: str | None = None,
    auth_principal: str | None = None,
    intel: bool = False,
) -> dict[str, Any]:
    """Record a primitive on the blackboard (Python API). Open-world (§3.1).

    Any kind slug is accepted; capabilities for known kinds come from the
    catalog — the recipe declares them, the agent does not type them — and
    ``produces``/``consumes`` override for custom kinds. ``binding`` stores
    the actual exchange so execution replays evidence instead of fiction.
    """
    ptype = (primitive_type or "").strip().lower() or "other"
    lattice = get_lattice()
    spec = lattice.kind_spec(ptype)
    val = (value or "").strip()
    surface = (source_surface or "").strip()
    desc = (description or "").strip()
    if not val or not surface or not desc:
        return {
            "success": False,
            "error": "value, source_surface, and description are required and cannot be empty",
        }
    if ptype not in VALID_PRIMITIVE_TYPES and spec is None:
        logger.info(
            "primitive kind '%s' is outside the catalog; recorded open-world (declare "
            "capabilities via produces/consumes or a recipe)",
            ptype,
        )

    declared_produces = _as_cap_list(produces)
    declared_consumes = _as_cap_list(consumes)
    is_intel = bool(intel) or ptype == "topology_intel"
    # Topology, negative results and gotchas are intel, not primitives (§3.3):
    # they never become capabilities, but the planner reads them as context.
    produces_caps = lattice.expand(declared_produces) if not is_intel else frozenset()
    consumes_caps = lattice.expand(declared_consumes) if not is_intel else frozenset()
    if not is_intel and not declared_produces and spec is not None:
        produces_caps = lattice.expand(spec.produces)
    if not is_intel and not declared_consumes and spec is not None:
        consumes_caps = lattice.expand(spec.consumes)

    normalized_binding = _normalize_binding(binding, auth_principal)
    normalized_oracle = _normalize_oracle(oracle)
    exchange_id = (http_exchange_id or "").strip() or None
    principal = (
        auth_principal or (normalized_binding or {}).get("auth_principal") or ""
    ).strip() or None
    binding_status = _resolve_binding_status(
        kind=ptype, binding=normalized_binding, http_exchange_id=exchange_id
    )
    cost = (cost_profile or "").strip().lower() or (spec.cost_profile if spec else "read")
    if cost not in {"read", "write"}:
        cost = "read"

    prim_id = f"prim-{uuid.uuid4().hex[:6]}"
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    suggestions = _CHAIN_SUGGESTIONS.get(
        ptype,
        ["Evaluate how this primitive can be chained with other surfaces."],
    )

    record: dict[str, Any] = {
        "id": prim_id,
        "primitive_type": ptype,
        "value": val,
        "source_surface": surface,
        "description": desc,
        "http_exchange_id": exchange_id,
        "capabilities_produced": sorted(produces_caps),
        "capabilities_consumed": sorted(consumes_caps),
        "cost_profile": cost,
        "binding_status": binding_status,
        "binding": normalized_binding,
        "oracle": normalized_oracle,
        "auth_principal": principal,
        "intel": is_intel,
        "in_catalog": ptype in VALID_PRIMITIVE_TYPES,
        "chain_suggestions": suggestions,
        "created_at": now,
    }
    with _primitives_lock:
        _primitives_storage[prim_id] = record
        _persist_locked()

    # Automatically synthesize attack chains for the newly added primitive
    new_chains = _synthesize_chains_internal(focus_primitive_id=prim_id)
    high_critical = [c for c in new_chains if c.get("target_severity") in {"critical", "high"}]

    return {
        "success": True,
        "primitive_id": prim_id,
        "primitive": record,
        "chain_suggestions": suggestions,
        "synthesized_chains": new_chains,
        "unlocked_high_impact_chains": high_critical,
    }


@function_tool(strict_mode=False)
def record_primitive(
    primitive_type: str,
    value: str,
    source_surface: str,
    description: str,
    http_exchange_id: str | None = None,
    produces: str | None = None,
    consumes: str | None = None,
    binding: str | None = None,
    oracle: str | None = None,
    cost_profile: str | None = None,
    auth_principal: str | None = None,
    intel: bool = False,
) -> str:
    """Record a reusable exploit primitive, capability, or intel on the shared blackboard.

    Record every building block other agents need for chaining. Any kind slug
    is accepted (open world): known kinds include leaked_uuid, leaked_token,
    leaked_secret, open_redirect, cspt_sink, file_read_primitive, cors_reflection,
    mass_assignment_field, ssrf_sink, sqli_endpoint, rce_sink, xss_sink,
    bfla_endpoint, idor_object_access, jwt_authentication_bypass, deserialization_sink,
    file_upload_sink, cache_poisoning, header_injection, host_header_poisoning,
    request_smuggling_socket, race_condition, nosql_operator_injection, prototype_pollution,
    shadow_api_endpoint, subdomain_takeover, prompt_injection_sink, ssti_sink,
    cloud_metadata_reflection, vault_endpoint, redis_endpoint, jenkins_endpoint,
    k8s_api_endpoint, etcd_endpoint, object_storage_endpoint, container_registry_endpoint,
    internal_service_discovered, waf_bypass_vector, schema_oracle_disclosure,
    origin_ip_discovered, mfa_bypass, csrf_bypass, crypto_padding_oracle,
    argument_injection_primitive, semantic_parser_differential, acl_path_bypass,
    workflow_anomaly, compromised_credential, unrestricted_file_upload,
    ldap_injection, lfi_readable_file, mfa_rate_limit_absence, topology_intel, other.

    Capabilities are derived from the kind catalog — you do not type them.
    Pass ``produces``/``consumes`` only for a custom kind whose effect the
    catalog cannot know.

    A primitive you can act on needs a BINDING: the actual request that
    produced it. An executable primitive without a binding is a note, not a
    primitive — it cannot be executed by the chain engine.

    Args:
        primitive_type: Category of primitive (any slug; see above for known kinds).
        value: Exact artifact value (e.g. the leaked UUID string, redirect URL parameter,
            secret key, or sink expression).
        source_surface: Endpoint, URL, or file:line where the primitive was discovered.
        description: How the primitive is triggered or how another agent can acquire it.
        http_exchange_id: Caido request ID demonstrating the primitive. An id alone
            is a weak reference — prefer a full ``binding``.
        produces: Optional comma/JSON list of capabilities this primitive produces
            (override for custom kinds only, e.g. ``"tenant:cross"``).
        consumes: Optional comma/JSON list of capabilities executing it requires.
        binding: JSON object describing the actual exchange: {"method": "GET",
            "url": "https://host/path?query", "headers": {"Header": "value"},
            "body": {...} or "raw", "auth_principal": "user_a", "notes": "..."}.
            Secret-bearing headers (Authorization, Cookie, X-API-Key) are
            redacted at rest and re-derived from the principal on replay.
        oracle: JSON object proving the exchange worked: {"expected_status": [200],
            "contains": ["marker"], "regex": "...", "json_path": "data.data"}.
        cost_profile: ``read`` or ``write`` — write mutations are proposed,
            not executed, unless explicitly approved (they must touch only
            your own test objects).
        auth_principal: Name of the registered principal whose session the
            binding used (e.g. ``user_a``); lets replays re-derive credentials.
        intel: True for topology or negative results ("Redis is empty",
            "Vault is at .2:8200") — recorded as context for the planner,
            never as a capability.
    """
    return json.dumps(
        add_primitive(
            primitive_type=primitive_type,
            value=value,
            source_surface=source_surface,
            description=description,
            http_exchange_id=http_exchange_id,
            produces=produces,
            consumes=consumes,
            binding=binding,
            oracle=oracle,
            cost_profile=cost_profile,
            auth_principal=auth_principal,
            intel=intel,
        )
    )


@function_tool(strict_mode=False)
def list_primitives(
    primitive_type: str | None = None,
    surface_filter: str | None = None,
) -> str:
    """List recorded exploit primitives and leaked identifiers from the shared blackboard.

    Call this before ruling out UUID-based IDORs or when looking for building blocks
    to chain into higher-impact exploits (e.g. open redirects for SSRF/OAuth, leaked
    UUIDs/tokens, CSPT sinks, or leaked secrets).

    Args:
        primitive_type: Optional filter by category (e.g. ``leaked_uuid``, ``open_redirect``).
        surface_filter: Optional substring to filter by ``source_surface`` or ``value``.
    """
    with _primitives_lock:
        items = [dict(p) for p in _primitives_storage.values()]
    if primitive_type and primitive_type.strip():
        target_type = primitive_type.strip().lower()
        items = [p for p in items if p.get("primitive_type") == target_type]
    if surface_filter and surface_filter.strip():
        sub = surface_filter.strip().lower()
        items = [
            p
            for p in items
            if sub in str(p.get("source_surface") or "").lower()
            or sub in str(p.get("value") or "").lower()
        ]
    items.sort(key=lambda p: str(p.get("created_at") or ""))
    return json.dumps(
        {
            "success": True,
            "total_count": len(items),
            "primitives": items,
        }
    )


def _build_bound_templates_for_primitives(
    primitives: list[dict[str, Any]],
    chain_type: str,
) -> list[dict[str, Any]]:
    templates: list[dict[str, Any]] = []

    for idx, p in enumerate(primitives, start=1):
        ptype = str(p.get("primitive_type", "other"))
        surface = str(p.get("source_surface") or "/").strip()
        pid = str(p.get("id") or f"prim-{idx}")

        # Real binding first (§3.3): replay the exchange that actually produced
        # the primitive instead of fabricating a request from its type string.
        binding = p.get("binding") if isinstance(p.get("binding"), dict) else None
        if binding:
            bound_oracle = p.get("oracle") if isinstance(p.get("oracle"), dict) else {}
            templates.append(
                {
                    "step_number": idx,
                    "primitive_id": pid,
                    "primitive_type": ptype,
                    "endpoint": str(binding.get("url") or surface),
                    "method": str(binding.get("method") or "GET").upper(),
                    "headers": dict(binding.get("headers") or {})
                    or {"User-Agent": "Metis-Security-Scanner/1.0"},
                    "body": binding.get("body"),
                    "extract_variables": {},
                    "oracle": bound_oracle or {"expected_status": [200, 201, 204]},
                    "auth_principal": binding.get("auth_principal"),
                    "binding_quality": "real",
                    "description": (
                        f"Step {idx}: Replay bound exchange for {ptype} at "
                        f"'{binding.get('url') or surface}'"
                    ),
                }
            )
            continue

        method = "GET"
        headers: dict[str, str] = {"User-Agent": "Metis-Security-Scanner/1.0"}
        body: dict[str, Any] | str | None = None
        extract: dict[str, str] = {}
        oracle: dict[str, Any] = {"expected_status": [200, 201, 204]}

        if ptype in ("leaked_uuid", "schema_oracle_disclosure"):
            method = "GET"
            extract["extracted_uuid"] = "regex:([0-9a-fA-F-]{36}|usr_[a-zA-Z0-9]+)"
            oracle["expected_status"] = [200]
        elif ptype in ("leaked_token", "compromised_credential"):
            method = "GET"
            extract["auth_token"] = r"regex:(?:Bearer\s+|token=)([A-Za-z0-9._~+/-]+)"  # noqa: S105
            oracle["expected_status"] = [200]
        elif ptype in ("file_read_primitive", "lfi_readable_file"):
            method = "GET"
            extract["recovered_secret"] = (
                r"regex:(?:SECRET_KEY|APP_KEY|JWT_SECRET)\s*=\s*['\"]([^'\"]+)['\"]"  # noqa: S105
            )
            oracle["contains"] = ["SECRET", "KEY", "TOKEN", "root:x:"]
        elif ptype == "jwt_authentication_bypass":
            method = "POST"
            headers["Content-Type"] = "application/json"
            body = {"alg": "none", "role": "admin"}
            extract["auth_token"] = "regex:(eyJ[A-Za-z0-9._-]+)"  # noqa: S105
            oracle["expected_status"] = [200, 201]
        elif ptype == "bfla_endpoint":
            method = "POST"
            headers["Authorization"] = "Bearer {{auth_token}}"
            headers["Content-Type"] = "application/json"
            target_endpoint = surface
            if "{" in target_endpoint:
                target_endpoint = re.sub(
                    r"\{[a-zA-Z0-9_]*id[a-zA-Z0-9_]*\}",
                    "{{extracted_uuid}}",
                    target_endpoint,
                    flags=re.IGNORECASE,
                )
            surface = target_endpoint
            body = {"role": "admin", "is_admin": True}
            oracle["expected_status"] = [200, 201, 204]
        elif ptype == "shadow_api_endpoint":
            method = "GET"
            headers["Authorization"] = "Bearer {{auth_token}}"
            target_endpoint = surface
            if "{" in target_endpoint:
                target_endpoint = re.sub(
                    r"\{[a-zA-Z0-9_]*id[a-zA-Z0-9_]*\}",
                    "{{extracted_uuid}}",
                    target_endpoint,
                    flags=re.IGNORECASE,
                )
            surface = target_endpoint
            extract["auth_token"] = r"regex:(?:token|session)['\"]\s*:\s*['\"]([^'\"]+)['\"]"  # noqa: S105
            oracle["expected_status"] = [200, 201]
        elif ptype == "cspt_sink":
            method = "GET"
            surface = f"{surface}#../../api/admin/action"
            oracle["expected_status"] = [200]
        elif ptype == "open_redirect":
            method = "GET"
            oracle["expected_status"] = [301, 302, 307, 308]
        elif ptype == "file_upload_sink":
            method = "POST"
            headers["Content-Type"] = "multipart/form-data"
            body = {"file": "<svg onload=alert(document.domain)>", "filename": "avatar.svg"}
            oracle["expected_status"] = [200, 201]
        elif ptype == "ssrf_sink":
            method = "GET"
            oracle["contains"] = ["ami-id", "instance-id", "latest", "meta-data"]

        templates.append(
            {
                "step_number": idx,
                "primitive_id": pid,
                "primitive_type": ptype,
                "endpoint": surface,
                "method": method,
                "headers": headers,
                "body": body,
                "extract_variables": extract,
                "oracle": oracle,
                "binding_quality": "synthetic",
                "description": f"Step {idx}: Exploit {ptype} at '{surface}' (synthesized template — verify before trusting)",
            }
        )

    return templates


def _build_chain_candidate(
    *,
    chain_type: str,
    title: str,
    target_severity: str,
    primitives: list[dict[str, Any]],
    steps: list[str],
    verification_oracle: str,
    recommended_skills: list[str],
    bound_request_templates: list[dict[str, Any]] | None = None,
    hop_count: int | None = None,
) -> dict[str, Any]:
    templates = bound_request_templates
    if templates is None:
        templates = _build_bound_templates_for_primitives(primitives, chain_type)

    hops = hop_count if hop_count is not None else max(len(primitives), 1)
    return {
        "chain_id": f"chain-{uuid.uuid4().hex[:6]}",
        "chain_type": chain_type,
        "title": title,
        "target_severity": target_severity,
        "hop_count": hops,
        "primitives_involved": [p["id"] for p in primitives if "id" in p],
        "primitives_summary": [
            f"[{p.get('id', 'prim')}] {p.get('primitive_type')}: {p.get('value')} at {p.get('source_surface')}"
            for p in primitives
        ],
        "execution_steps": steps,
        "bound_request_templates": templates,
        "verification_oracle": verification_oracle,
        "recommended_skills": recommended_skills,
    }


def _synthesize_redirect_chains(
    redirects: list[dict[str, Any]],
    ssrf_sinks: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    chains: list[dict[str, Any]] = []
    for red in redirects:
        red_url = red.get("value", "")
        for ssrf in ssrf_sinks:
            ssrf_target = ssrf.get("source_surface", "")
            chains.append(
                _build_chain_candidate(
                    chain_type="open_redirect_to_ssrf_bypass",
                    title="Open Redirect -> SSRF Bypass (Cloud Metadata / Internal Pivot)",
                    target_severity="critical",
                    primitives=[red, ssrf],
                    steps=[
                        f"1. Target SSRF sink at '{ssrf_target}' validates domain allowlist.",
                        f"2. Feed open redirect '{red_url}' pointing to "
                        "'http://169.254.169.254/latest/meta-data/' into SSRF sink.",
                        "3. Server validates initial domain, follows HTTP 302 redirect internally, "
                        "and bypasses egress allowlist.",
                        "4. Inspect reflected response or OOB callback for cloud IAM credentials.",
                    ],
                    verification_oracle=(
                        "Response reflects cloud metadata tokens or internal service response."
                    ),
                    recommended_skills=["attack_chaining", "ssrf", "open_redirect"],
                )
            )
        chains.append(
            _build_chain_candidate(
                chain_type="open_redirect_to_oauth_token_theft",
                title="Open Redirect -> OAuth/OIDC Code Theft (Account Takeover)",
                target_severity="critical",
                primitives=[red],
                steps=[
                    f"1. Target OAuth authorization endpoint using redirect '{red_url}'.",
                    "2. Construct OAuth authorize request setting redirect_uri to the open "
                    "redirect URL with attacker callback destination.",
                    "3. Induce auth; server validates domain prefix and redirects "
                    "code to attacker.",
                ],
                verification_oracle=(
                    "Authorization code or token delivered to attacker callback listener."
                ),
                recommended_skills=["attack_chaining", "open_redirect", "authentication_jwt"],
            )
        )
    return chains


def _synthesize_uuid_and_secret_chains(
    uuids: list[dict[str, Any]],
    secrets: list[dict[str, Any]],
    files: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    chains: list[dict[str, Any]] = [
        _build_chain_candidate(
            chain_type="leaked_uuid_to_idor_exploitation",
            title="Leaked UUID/Identifier -> IDOR/BOLA Data Access & Privilege Escalation",
            target_severity="high",
            primitives=[uid],
            steps=[
                f"1. Extract victim/tenant UUID '{uid.get('value')}' from "
                f"'{uid.get('source_surface')}'.",
                "2. Authenticate as a different user (user_a or unprivileged principal).",
                f"3. Probe object endpoints (/api/orders/{uid.get('value')}, "
                f"/api/users/{uid.get('value')}/profile) replacing ID with victim UUID.",
                "4. Verify unauthorized cross-tenant data access or modification.",
            ],
            verification_oracle=(
                "Endpoint returns 200 OK with victim private data instead of 401/403/404."
            ),
            recommended_skills=[
                "attack_chaining",
                "idor",
                "broken_function_level_authorization",
            ],
        )
        for uid in uuids
    ]
    chains.extend(
        _build_chain_candidate(
            chain_type="lfi_to_secret_recovery_and_rce",
            title="Arbitrary File Read (LFI) -> Secret Key Recovery & RCE/Admin ATO",
            target_severity="critical",
            primitives=[fil],
            steps=[
                f"1. Exploit file read primitive at '{fil.get('source_surface')}' to read "
                "configuration files (/proc/self/environ, .env, settings.py, appsettings.json).",
                "2. Extract framework SECRET_KEY, database credentials, or JWT signing keys.",
                "3. Forge administrator session cookie or sign serialized payload.",
                "4. Send forged token to admin endpoints to gain RCE or administrative takeover.",
            ],
            verification_oracle=(
                "Administrative endpoints accept forged signature; or code execution verified."
            ),
            recommended_skills=["attack_chaining", "path_traversal_lfi_rfi", "rce"],
        )
        for fil in files
    )
    chains.extend(
        _build_chain_candidate(
            chain_type="leaked_secret_to_session_forgery",
            title="Leaked Secret/API Key -> Session Forgery & Elevated Access",
            target_severity="critical",
            primitives=[sec],
            steps=[
                f"1. Acquire leaked secret key from '{sec.get('source_surface')}'.",
                "2. Sign administrative session cookie or JWT token using recovered secret.",
                "3. Send request to privileged API endpoints with forged token.",
            ],
            verification_oracle=(
                "Privileged API accepts forged token and returns administrative data."
            ),
            recommended_skills=["attack_chaining", "authentication_jwt"],
        )
        for sec in secrets
    )
    return chains


def _synthesize_misc_chains(
    cors: list[dict[str, Any]],
    mass: list[dict[str, Any]],
    cspt: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    chains: list[dict[str, Any]] = [
        _build_chain_candidate(
            chain_type="cors_to_sensitive_data_exfiltration",
            title="CORS Origin Reflection -> Cross-Origin Sensitive Data Exfiltration",
            target_severity="high",
            primitives=[c],
            steps=[
                f"1. Verify CORS reflection with ACAC: true at '{c.get('source_surface')}'.",
                "2. Host cross-origin HTML page with JavaScript issuing fetch() with "
                "credentials: 'include'.",
                "3. Exfiltrate private JSON/user data to attacker origin.",
            ],
            verification_oracle=("Cross-origin browser fetch reads authenticated response body."),
            recommended_skills=["attack_chaining", "cors_misconfiguration"],
        )
        for c in cors
    ]
    chains.extend(
        _build_chain_candidate(
            chain_type="mass_assignment_to_privilege_escalation",
            title="Mass Assignment Parameter Injection -> Vertical Privilege Escalation",
            target_severity="critical",
            primitives=[m],
            steps=[
                f"1. Inject hidden property '{m.get('value')}' into user registration or "
                "profile update payload.",
                "2. Submit state mutation with elevated value (e.g. true or 'admin').",
                "3. Verify user account gains administrative role.",
            ],
            verification_oracle=(
                "User profile updates role to admin or gains access to admin dashboards."
            ),
            recommended_skills=["attack_chaining", "mass_assignment"],
        )
        for m in mass
    )
    chains.extend(
        _build_chain_candidate(
            chain_type="cspt_to_csrf_bypass",
            title="Client-Side Path Traversal (CSPT) -> CSRF Protection Bypass",
            target_severity="high",
            primitives=[cs],
            steps=[
                f"1. Leverage CSPT sink at '{cs.get('source_surface')}'.",
                "2. Inject traversal (../../api/admin/action) into browser fetch destination.",
                "3. Browser sends first-party authenticated request, executing state change "
                "without CSRF token.",
            ],
            verification_oracle=(
                "State-changing action executed by victim browser with ambient cookies."
            ),
            recommended_skills=["attack_chaining", "csrf", "browser_security"],
        )
        for cs in cspt
    )
    chains.extend(
        _build_chain_candidate(
            chain_type="cspt_to_web_cache_deception",
            title="Client-Side Path Traversal (CSPT) -> Web Cache Deception & Sensitive Token Leakage",
            target_severity="high",
            primitives=[cs],
            steps=[
                f"1. Target CSPT sink at '{cs.get('source_surface')}'.",
                "2. Force client fetch to traverse into static cacheable extension: `../../api/user/profile/avatar.png` or `../../user/settings.css`.",
                "3. Edge cache or CDN stores sensitive user profile response under public static path.",
                "4. Access cached static URL unauthenticated to retrieve victim private token/data.",
            ],
            verification_oracle=(
                "Unauthenticated GET request to cached static path returns victim private data."
            ),
            recommended_skills=["attack_chaining", "cache_poisoning", "browser_security"],
        )
        for cs in cspt
    )
    return chains


def _synthesize_workflow_chains(
    workflows: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    chains: list[dict[str, Any]] = []
    for wf_name, raw_steps in workflows.items():
        if len(raw_steps) < 2:
            continue
        sorted_steps = sorted(raw_steps, key=lambda s: int(s.get("step_index", 0)))
        first_step = sorted_steps[0]
        last_step = sorted_steps[-1]
        step_names = " -> ".join(str(s.get("step_name", s.get("step_index"))) for s in sorted_steps)
        chains.append(
            _build_chain_candidate(
                chain_type="workflow_step_skipping_bypass",
                title=f"Workflow Step Skipping: {wf_name} ({step_names})",
                target_severity="high",
                primitives=[],
                steps=[
                    f"1. Start multi-step workflow '{wf_name}' at step 1 "
                    f"({first_step.get('step_name')}) via {first_step.get('method')} "
                    f"{first_step.get('endpoint')}.",
                    f"2. Skip intermediate verification/payment steps and replay the terminal step "
                    f"({last_step.get('step_name')}) directly via {last_step.get('method')} "
                    f"{last_step.get('endpoint')}.",
                    "3. Inspect whether server completes state transition or fulfillment "
                    "without validating prior steps.",
                ],
                verification_oracle=(
                    "Terminal workflow state accepted or processed without prerequisite completion."
                ),
                recommended_skills=["attack_chaining", "business_logic"],
            )
        )
        chains.append(
            _build_chain_candidate(
                chain_type="workflow_post_validation_tampering",
                title=f"Workflow Post-Validation Parameter Tampering: {wf_name}",
                target_severity="high",
                primitives=[],
                steps=[
                    f"1. Progress workflow '{wf_name}' through validation "
                    "up to final confirmation.",
                    "2. Replay an earlier step's mutation request (e.g. price, quantity, discount) "
                    "before final commit.",
                    "3. Complete finalization to verify if transaction commits "
                    "with tampered state.",
                ],
                verification_oracle=(
                    "Transaction finalizes with mutated attributes rather than validated snapshot."
                ),
                recommended_skills=["attack_chaining", "business_logic"],
            )
        )
    return chains


def _synthesize_bfla_and_auth_chains(
    bfla_endpoints: list[dict[str, Any]],
    tokens: list[dict[str, Any]],
    credentials: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    chains: list[dict[str, Any]] = []
    auth_prims = tokens + credentials
    for bfla in bfla_endpoints:
        endpoint = bfla.get("value") or bfla.get("source_surface")
        if auth_prims:
            chains.extend(
                _build_chain_candidate(
                    chain_type="bfla_to_privilege_escalation",
                    title="BFLA Privileged Route + Token -> Vertical Privilege Escalation",
                    target_severity="high",
                    primitives=[bfla, auth],
                    steps=[
                        f"1. Target administrative route at '{endpoint}'.",
                        f"2. Present non-admin credential or token '{auth.get('value')}'.",
                        "3. Verify privileged administrative action executes or returns data.",
                    ],
                    verification_oracle=(
                        "Administrative endpoint responds 200 OK without 403 Forbidden."
                    ),
                    recommended_skills=[
                        "attack_chaining",
                        "broken_function_level_authorization",
                    ],
                )
                for auth in auth_prims
            )
        else:
            chains.append(
                _build_chain_candidate(
                    chain_type="bfla_unauthenticated_access",
                    title="BFLA Administrative Route Exposed -> Vertical Access Verification",
                    target_severity="high",
                    primitives=[bfla],
                    steps=[
                        f"1. Target administrative route '{endpoint}'.",
                        "2. Probe with unprivileged or anonymous request.",
                        "3. Verify whether functional access is granted without admin role.",
                    ],
                    verification_oracle=(
                        "Endpoint executes administrative function without admin authorization."
                    ),
                    recommended_skills=["attack_chaining", "broken_function_level_authorization"],
                )
            )
    return chains


def _synthesize_shadow_and_race_chains(
    shadows: list[dict[str, Any]],
    races: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    chains: list[dict[str, Any]] = []
    for sh in shadows:
        sh_target = sh.get("value") or sh.get("source_surface")
        chains.append(
            _build_chain_candidate(
                chain_type="shadow_api_regression_exploitation",
                title=f"Shadow / Deprecated API Exposure at {sh_target}",
                target_severity="high",
                primitives=[sh],
                steps=[
                    f"1. Target deprecated or shadow endpoint '{sh_target}'.",
                    (
                        "2. Probe for authentication regressions, missing rate-limits, or legacy "
                        "parameter handling."
                    ),
                    (
                        "3. Test whether deprecated route accesses live database state without "
                        "modern protections."
                    ),
                ],
                verification_oracle=(
                    "Shadow API responds with data or allows operations blocked on modern "
                    "endpoints."
                ),
                recommended_skills=["attack_chaining", "shadow_api", "idor"],
            )
        )
    for rc in races:
        rc_target = rc.get("value") or rc.get("source_surface")
        chains.append(
            _build_chain_candidate(
                chain_type="race_condition_concurrency_attack",
                title=f"TOCTOU Race Condition Exploitation at {rc_target}",
                target_severity="high",
                primitives=[rc],
                steps=[
                    f"1. Target state mutation endpoint '{rc_target}'.",
                    (
                        "2. Send synchronized HTTP/2 single-packet burst or last-byte parallel "
                        "requests via send_race_burst."
                    ),
                    (
                        "3. Verify duplicate state transition, multiple coupon redemptions, or "
                        "limit bypass."
                    ),
                ],
                verification_oracle=(
                    "Multiple requests succeed beyond intended limit or balance allows overdraft."
                ),
                recommended_skills=["attack_chaining", "race_conditions"],
            )
        )
    return chains


def _synthesize_parser_differential_chains(
    differentials: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    chains: list[dict[str, Any]] = []
    for diff in differentials:
        surface = diff.get("value") or diff.get("source_surface") or ""
        chains.append(
            _build_chain_candidate(
                chain_type="parser_differential_to_acl_bypass",
                title=f"Parser Differential -> Access Control / WAF Bypass at {surface}",
                target_severity="high",
                primitives=[diff],
                steps=[
                    f"1. Target endpoint '{surface}' where parser divergence was identified.",
                    (
                        "2. Exploit URL path normalization disparity (e.g. `/%2e%2e/` or URI "
                        "dot-segment stripping) between reverse proxy/WAF and backend application server."
                    ),
                    "3. Send request targeting internal/admin route routed through the public gateway.",
                    "4. Verify backend processes administrative request while reverse proxy fails to match ACL deny rules.",
                ],
                verification_oracle=(
                    "Backend responds with administrative data or executes state change behind the ACL."
                ),
                recommended_skills=["attack_chaining", "reverse_proxy_bypass", "waf_evasion"],
            )
        )
    return chains


def _synthesize_xss_and_client_chains(
    xss_sinks: list[dict[str, Any]],
    cspt_sinks: list[dict[str, Any]],
    proto_pollution: list[dict[str, Any]],
    cache_poisoning: list[dict[str, Any]],
    header_injections: list[dict[str, Any]],
    file_uploads: list[dict[str, Any]],
    cors_reflections: list[dict[str, Any]],
    csrf_bypasses: list[dict[str, Any]],
    subdomain_takeovers: list[dict[str, Any]],
    open_redirects: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    chains: list[dict[str, Any]] = []

    # 1. CSPT -> DOM XSS (CSPT2XSS)
    for cs in cspt_sinks:
        paired_gadgets = [*file_uploads[:1], *open_redirects[:1], *xss_sinks[:1]]
        cs_surface = str(cs.get("source_surface") or "client_side_router")
        gadget_desc = (
            f"same-origin gadget ({paired_gadgets[0].get('source_surface')})"
            if paired_gadgets
            else "controllable same-origin JSON/upload/redirect endpoint"
        )
        chains.append(
            _build_chain_candidate(
                chain_type="cspt_to_dom_xss",
                title="Client-Side Path Traversal (CSPT) -> DOM XSS (CSPT2XSS)",
                target_severity="high",
                primitives=[cs, *paired_gadgets],
                steps=[
                    f"1. Target client-side fetch interpolation / CSPT sink at '{cs_surface}'.",
                    f"2. Inject path traversal (`../../`) to force client-side fetch to load {gadget_desc}.",
                    "3. Response payload injects malicious property values into frontend DOM sink or dynamic import.",
                    "4. Verify DOM execution in browser context without requiring unescaped HTML query reflection.",
                ],
                verification_oracle=(
                    "DOM-observable execution (window.__metis_xss or document.title) triggered by traversed fetch."
                ),
                recommended_skills=["attack_chaining", "xss", "browser_security"],
            )
        )

    # 2. Client-Side Prototype Pollution -> DOM XSS Gadget
    for pp in proto_pollution:
        pp_surface = str(pp.get("source_surface") or "url_parameters")
        chains.append(
            _build_chain_candidate(
                chain_type="prototype_pollution_to_dom_xss",
                title="Client-Side Prototype Pollution -> DOM XSS Gadget Execution",
                target_severity="high",
                primitives=[pp, *xss_sinks[:1]],
                steps=[
                    f"1. Pollute Object.prototype via recursive merge or query parser at '{pp_surface}'.",
                    "2. Inject polluted gadget properties (e.g. `src`, `innerHTML`, `headers`, or framework template options).",
                    "3. Trigger application workflow that reads polluted default property into execution sink.",
                    "4. Verify arbitrary JavaScript execution in victim browsing context.",
                ],
                verification_oracle=(
                    "Polluted property reaches DOM sink and triggers execution verified in browser."
                ),
                recommended_skills=[
                    "attack_chaining",
                    "prototype_pollution",
                    "xss",
                    "browser_security",
                ],
            )
        )

    # 3. Cache Poisoning / Header Injection -> Persistent Stored XSS
    cache_prims = cache_poisoning + header_injections
    chains.extend(
        _build_chain_candidate(
            chain_type="cache_poisoning_to_stored_xss",
            title="Unkeyed Header / Web Cache Poisoning -> Unauthenticated Stored XSS",
            target_severity="critical",
            primitives=[cp, xs],
            steps=[
                f"1. Exploit unkeyed header or parameter at '{cp.get('source_surface')}' reflecting into '{xs.get('source_surface')}'.",
                "2. Send poisoned request to populate edge CDN / reverse proxy cache.",
                "3. Request poisoned URL with pristine unauthenticated headers to confirm persistent cache hit.",
                "4. Verify all unauthenticated visitors receive cached script execution response.",
            ],
            verification_oracle=(
                "Clean unauthenticated GET returns cached response containing executable script."
            ),
            recommended_skills=["attack_chaining", "cache_poisoning", "xss"],
        )
        for cp in cache_prims
        for xs in xss_sinks
    )

    # 4. Sibling XSS / Subdomain Takeover -> CORS / CSRF Token Theft
    sibling_xss_prims = xss_sinks + subdomain_takeovers
    cross_origin_prims = cors_reflections + csrf_bypasses
    chains.extend(
        _build_chain_candidate(
            chain_type="sibling_xss_to_cross_origin_bypass",
            title="Sibling Origin XSS -> Cross-Origin Data Exfiltration & CSRF Bypass",
            target_severity="high",
            primitives=[sx, co],
            steps=[
                f"1. Execute JavaScript on trusted sibling origin '{sx.get('source_surface')}'.",
                f"2. Exploit wildcard/subdomain trust at '{co.get('source_surface')}' (e.g. *.target.com CORS or parent domain cookies).",
                "3. Issue authenticated cross-origin fetch requests reading sensitive tenant data or forging state changes.",
                "4. Exfiltrate private API responses bypassing SameSite and Anti-CSRF token barriers.",
            ],
            verification_oracle=(
                "Script on sibling origin reads authenticated response headers and private data from target origin."
            ),
            recommended_skills=["attack_chaining", "xss", "cors_misconfiguration", "csrf"],
        )
        for sx in sibling_xss_prims[:2]
        for co in cross_origin_prims[:2]
    )

    # 5. Insecure File Upload -> Stored SVG/HTML / Cloud Storage Header Override XSS
    for fu in file_uploads:
        fu_surface = str(fu.get("source_surface") or "file_upload")
        chains.append(
            _build_chain_candidate(
                chain_type="file_upload_to_stored_xss",
                title="Insecure File Upload -> Stored SVG/HTML or Cloud Storage Override XSS",
                target_severity="high",
                primitives=[fu],
                steps=[
                    f"1. Upload SVG, HTML, or XML file with embedded script payloads at '{fu_surface}'.",
                    "2. Check if target serves file inline without 'X-Content-Type-Options: nosniff' or allows presigned URL overrides.",
                    "3. Test S3/GCS presigned URL parameters: `?response-content-type=text/html&response-content-disposition=inline`.",
                    "4. Navigate to file URL in browser and verify script execution within target origin context.",
                ],
                verification_oracle=(
                    "Target domain serves uploaded file as text/html or image/svg+xml and executes script."
                ),
                recommended_skills=["attack_chaining", "insecure_file_uploads", "xss"],
            )
        )

    return chains


def _held_capabilities(primitives: list[dict[str, Any]]) -> frozenset[str]:
    """Expanded capabilities proven by the blackboard: bound primitives and
    material facts. Executable primitives without bindings are claims — they
    enter backward plans as steps, not as held state (§3.3)."""
    lattice = get_lattice()
    caps: set[str] = set()
    for p in primitives:
        if p.get("intel"):
            continue
        if not _primitive_is_verified(p):
            continue
        caps.update(_as_cap_list(p.get("capabilities_produced")))
    return lattice.expand(caps)


_OBJECTIVE_SEVERITY: dict[str, str] = {
    "admin_access": "critical",
    "account_takeover": "critical",
    "code_execution": "critical",
    "secret_store_read": "critical",
    "cloud_credential_theft": "critical",
    "auth_forgery": "critical",
    "stored_xss_admin_execution": "high",
    "cross_tenant_read": "high",
    "internal_network_pivot": "high",
    "cross_origin_data_read": "high",
    "workflow_invariant_bypass": "high",
    "cache_persistence": "medium",
}

_SKILL_HINTS_BY_KIND: dict[str, tuple[str, ...]] = {
    "bfla_endpoint": ("broken_function_level_authorization",),
    "idor_object_access": ("idor",),
    "ssrf_sink": ("ssrf",),
    "xss_sink": ("xss",),
    "cspt_sink": ("xss", "browser_security"),
    "file_read_primitive": ("path_traversal_lfi_rfi",),
    "lfi_readable_file": ("path_traversal_lfi_rfi",),
    "sqli_endpoint": ("sql_injection",),
    "jwt_authentication_bypass": ("authentication_jwt",),
    "rce_sink": ("rce",),
    "ssti_sink": ("ssti",),
    "cache_poisoning": ("cache_poisoning",),
    "shadow_api_endpoint": ("shadow_api",),
    "mass_assignment_field": ("mass_assignment",),
    "race_condition": ("race_conditions",),
    "prototype_pollution": ("prototype_pollution", "xss"),
    "subdomain_takeover": ("subdomain_takeover",),
    "deserialization_sink": ("insecure_deserialization",),
    "nosql_operator_injection": ("nosql_injection",),
    "request_smuggling_socket": ("http_request_smuggling",),
    "prompt_injection_sink": ("llm_prompt_injection",),
    "cloud_metadata_reflection": ("ssrf",),
}


def _objective_chain_candidate(
    result: PlanResult,
    by_id: dict[str, dict[str, Any]],
    lattice: Any,
) -> dict[str, Any]:
    """Turn one reachable backward plan into a chain candidate (§3.2 + §3.3)."""
    steps_text: list[str] = []
    templates: list[dict[str, Any]] = []
    agent_hops: list[dict[str, Any]] = []
    involved: list[str] = []
    summaries: list[str] = []
    rec_skills = {"attack_chaining"}
    step_no = 0
    final_oracle = ""

    def _add_primitive_step(prim: dict[str, Any]) -> None:
        nonlocal step_no, final_oracle
        step_no += 1
        kind = str(prim.get("primitive_type") or "other")
        involved.append(str(prim.get("id") or ""))
        summaries.append(
            f"[{prim.get('id')}] {kind}: {prim.get('value')} at {prim.get('source_surface')}"
        )
        built = _build_bound_templates_for_primitives([prim], "objective_plan")
        for tpl in built:
            tpl["step_number"] = step_no
            templates.append(tpl)
        status = str(prim.get("binding_status") or "note")
        action = lattice.kind_action(kind)
        provenance_replay = status != "bound" and step_no <= len(result.provenance)
        steps_text.append(
            f"{step_no}. {action} at '{prim.get('source_surface')}' "
            f"(binding: {status}) — "
            + (
                "provenance replay: re-establish this capability before the chain uses it"
                if provenance_replay
                else (
                    "replay the bound exchange"
                    if status == "bound"
                    else "re-execute; prose is never trusted"
                )
            )
        )
        oracle = prim.get("oracle") if isinstance(prim.get("oracle"), dict) else None
        if oracle:
            final_oracle = json.dumps(oracle)
        for skill in _SKILL_HINTS_BY_KIND.get(kind, ()):
            rec_skills.add(skill)

    # Provenance replay first: unbound primitives whose recorded capabilities
    # the plan consumes. Re-establishing them re-binds the variables the later
    # steps interpolate (§3.3 — a hop is re-executed, prose is never trusted).
    for pid in result.provenance:
        prim = by_id.get(pid)
        if prim is not None:
            _add_primitive_step(prim)

    for step in result.plan:
        step_no += 1
        if step.via == "primitive":
            prim = by_id.get(str(step.detail.get("primitive_id")), {})
            kind = str(prim.get("primitive_type") or "other")
            involved.append(str(prim.get("id") or ""))
            summaries.append(
                f"[{prim.get('id')}] {kind}: {prim.get('value')} at {prim.get('source_surface')}"
            )
            built = _build_bound_templates_for_primitives([prim], "objective_plan")
            for tpl in built:
                tpl["step_number"] = step_no
                templates.append(tpl)
            action = step.detail.get("action") or lattice.kind_action(kind)
            status = step.detail.get("binding_status") or "note"
            steps_text.append(
                f"{step_no}. {action} at '{prim.get('source_surface')}' "
                f"(binding: {status}) — "
                + (
                    "replay the bound exchange"
                    if status == "bound"
                    else "re-execute; prose is never trusted"
                )
            )
            oracle = prim.get("oracle") if isinstance(prim.get("oracle"), dict) else None
            if oracle:
                final_oracle = json.dumps(oracle)
            for skill in _SKILL_HINTS_BY_KIND.get(kind, ()):
                rec_skills.add(skill)
        else:
            hop_id = str(step.detail.get("hop_id") or "")
            hop = lattice.hops.get(hop_id)
            agent_hops.append(
                {
                    "step_number": step_no,
                    "hop_id": hop_id,
                    "via": "hop_library",
                    "do": step.detail.get("do") or (hop.do if hop else ""),
                    "oracle": step.detail.get("oracle") or (hop.oracle if hop else ""),
                    "cost_profile": step.detail.get("cost_profile")
                    or (hop.cost_profile if hop else "read"),
                }
            )
            steps_text.append(
                f"{step_no}. [hop:{hop_id}] {step.detail.get('do')} — prove: {step.detail.get('oracle')}"
            )
            final_oracle = str(step.detail.get("oracle") or final_oracle)

    objective = lattice.objective(result.objective_id)
    obj_text = objective.text if objective else f"objective {result.objective_id}"
    severity = _OBJECTIVE_SEVERITY.get(result.objective_id, "high")
    has_real = any(t.get("binding_quality") == "real" for t in templates)
    has_synthetic = any(t.get("binding_quality") == "synthetic" for t in templates)
    if has_real and has_synthetic:
        binding_quality = "mixed"
    elif has_real:
        binding_quality = "real"
    elif has_synthetic:
        binding_quality = "synthetic"
    else:
        binding_quality = "agent_hops_only"

    return {
        "chain_id": f"chain-{uuid.uuid4().hex[:6]}",
        "chain_type": "objective_plan",
        "objective_id": result.objective_id,
        "objective_text": obj_text,
        "plan_signature": [result.objective_id]  # noqa: RUF005
        + sorted(
            [
                *{pid for pid in involved if pid},
                *{h["hop_id"] for h in agent_hops if h.get("hop_id")},
            ]
        ),
        "title": f"Objective plan: {result.objective_id} ({step_no} hops)",
        "target_severity": severity,
        "hop_count": step_no,
        "primitives_involved": [pid for pid in involved if pid],
        "primitives_summary": summaries,
        "execution_steps": steps_text,
        "bound_request_templates": templates,
        "agent_hops": agent_hops,
        "verification_oracle": final_oracle
        or "Final hop oracle proves the objective; each step's oracle must pass in order.",
        "binding_quality": binding_quality,
        "status": "planned",
        "recommended_skills": sorted(rec_skills),
    }


def _synthesize_objective_chains(
    primitives: list[dict[str, Any]],
    focus_primitive_id: str | None = None,
) -> list[dict[str, Any]]:
    """Objective-driven chains: search backwards from each impact goal (§3.2).

    Replaces the closed-dictionary forward enumeration (§1.1 — 64% of
    primitives invisible, 5-7 hop targets structurally unproposable). Every
    reachable plan becomes a chain candidate whose steps replay real bindings
    where they exist; hop-library entries that are services rather than HTTP
    requests are returned as agent hops — one hop, one oracle, then done.
    """
    non_intel = [p for p in primitives if not p.get("intel")]
    if not non_intel:
        return []
    held = _held_capabilities(non_intel)
    by_id = {str(p.get("id")): p for p in non_intel if p.get("id")}
    lattice = get_lattice()

    chains: list[dict[str, Any]] = []
    for result in plan_default_objectives(held, non_intel):
        if result.status != "reachable" or not result.plan:
            continue
        candidate = _objective_chain_candidate(result, by_id, lattice)
        if (
            focus_primitive_id
            and focus_primitive_id.strip()
            and focus_primitive_id.strip() not in candidate.get("primitives_involved", [])
        ):
            continue
        chains.append(candidate)
    return chains


def _synthesize_chains_internal(
    focus_primitive_id: str | None = None,
) -> list[dict[str, Any]]:
    with _primitives_lock:
        items = [dict(p) for p in _primitives_storage.values()]
        workflows_snapshot = {k: list(v) for k, v in _workflow_states.items()}

    if focus_primitive_id and focus_primitive_id.strip():
        f_id = focus_primitive_id.strip()
        items = [p for p in items if p.get("id") == f_id]
        if not items:
            return []

    by_type: dict[str, list[dict[str, Any]]] = {}
    for p in items:
        ptype = str(p.get("primitive_type", "other"))
        by_type.setdefault(ptype, []).append(p)

    file_prims = by_type.get("file_read_primitive", []) + by_type.get("lfi_readable_file", [])

    chains: list[dict[str, Any]] = []
    chains.extend(
        _synthesize_redirect_chains(
            by_type.get("open_redirect", []),
            by_type.get("ssrf_sink", []),
        )
    )
    chains.extend(
        _synthesize_uuid_and_secret_chains(
            by_type.get("leaked_uuid", []),
            by_type.get("leaked_secret", []),
            file_prims,
        )
    )
    chains.extend(
        _synthesize_misc_chains(
            by_type.get("cors_reflection", []),
            by_type.get("mass_assignment_field", []),
            by_type.get("cspt_sink", []),
        )
    )
    chains.extend(
        _synthesize_xss_and_client_chains(
            by_type.get("xss_sink", []),
            by_type.get("cspt_sink", []),
            by_type.get("prototype_pollution", []),
            by_type.get("cache_poisoning", []),
            by_type.get("header_injection", []),
            by_type.get("file_upload_sink", []),
            by_type.get("cors_reflection", []),
            by_type.get("csrf_bypass", []),
            by_type.get("subdomain_takeover", []),
            by_type.get("open_redirect", []),
        )
    )
    chains.extend(
        _synthesize_bfla_and_auth_chains(
            by_type.get("bfla_endpoint", []),
            by_type.get("leaked_token", []),
            by_type.get("compromised_credential", []),
        )
    )
    chains.extend(
        _synthesize_shadow_and_race_chains(
            by_type.get("shadow_api_endpoint", []),
            by_type.get("race_condition", []),
        )
    )
    chains.extend(
        _synthesize_parser_differential_chains(
            by_type.get("semantic_parser_differential", []) + by_type.get("acl_path_bypass", []),
        )
    )
    chains.extend(_synthesize_workflow_chains(workflows_snapshot))

    # 9. Objective-driven backward planning (§3.2) over the open-world lattice
    # and the hop library — replaces the closed-dictionary n-hop DFS.
    graph_chains = _synthesize_objective_chains(items, focus_primitive_id=focus_primitive_id)

    seen_combinations: set[tuple[str, ...]] = set()
    deduped_chains: list[dict[str, Any]] = []

    for c in chains:
        sig = tuple(sorted(str(pid) for pid in c.get("primitives_involved", [])))
        if sig:
            seen_combinations.add(sig)
        deduped_chains.append(c)

    for gc in graph_chains:
        sig = tuple(
            sorted(
                str(x)
                for x in (gc.get("plan_signature") or gc.get("primitives_involved", []) or [])
            )
        )
        if sig not in seen_combinations:
            seen_combinations.add(sig)
            deduped_chains.append(gc)

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    deduped_chains.sort(
        key=lambda c: (
            sev_order.get(c.get("target_severity", "medium"), 9),
            -int(c.get("hop_count", 1)),
            c.get("title", ""),
        )
    )

    with _primitives_lock:
        _synthesized_chains_storage.clear()
        for c in deduped_chains:
            cid = c.get("chain_id")
            if cid:
                _synthesized_chains_storage[cid] = c

    return deduped_chains


@function_tool(strict_mode=False)
def synthesize_attack_chains(
    focus_primitive_id: str | None = None,
) -> str:
    """Analyze all recorded primitives and findings to synthesize multi-step exploit chains.

    Implements the XBOW-style attack chaining engine. Scans the primitive blackboard
    and existing vulnerability reports to find combinable building blocks, producing
    actionable, step-by-step blueprints for high/critical exploit chains.

    Args:
        focus_primitive_id: Optional ID of a specific primitive to find chains for.
            If omitted, analyzes all recorded primitives.
    """
    with _primitives_lock:
        items_count = len(_primitives_storage)
        exists = focus_primitive_id.strip() in _primitives_storage if focus_primitive_id else True

    if focus_primitive_id and focus_primitive_id.strip() and not exists:
        return json.dumps(
            {
                "success": False,
                "error": f"Primitive '{focus_primitive_id}' not found on blackboard",
            }
        )

    chains = _synthesize_chains_internal(focus_primitive_id=focus_primitive_id)
    analyzed_count = 1 if (focus_primitive_id and focus_primitive_id.strip()) else items_count

    # Objectives view (§3.2): every default goal, classified by how its
    # backward search ended — reachable plans become chains; surface gaps and
    # hop-library gaps are named so the next move is derived, not hoped for.
    with _primitives_lock:
        snapshot = [dict(p) for p in _primitives_storage.values()]
    objective_view = [
        r.to_dict()
        for r in plan_default_objectives(
            _held_capabilities([p for p in snapshot if not p.get("intel")]),
            [p for p in snapshot if not p.get("intel")],
        )
    ]

    return json.dumps(
        {
            "success": True,
            "total_primitives_analyzed": analyzed_count,
            "total_chains_synthesized": len(chains),
            "chains": chains,
            "objectives": objective_view,
            "orchestration_guidance": (
                "Deploy an Attack Chaining Specialist subagent (role='validation', "
                "skills=['attack_chaining']) to execute and verify these multi-step chains. "
                "Report confirmed chains via create_vulnerability_report or execute them via "
                "execute_attack_chain. For objectives classified surface_gap, dispatch a "
                "specialist to find the missing producer and record it with record_primitive "
                "(with a binding); for hop_library_gap, the engine's vocabulary is missing an "
                "entry — report it in the run summary."
            ),
        }
    )


_WAF_BODY_MARKERS: tuple[str, ...] = (
    "cloudflare",
    "akamai",
    "imperva",
    "sucuri",
    "radware",
    "captcha",
    "request blocked",
    "access denied",
    "blocked by",
    "denied by",
)

#: Replanning responses per failure class (§3.4): graph search, not retry.
_FAILURE_REPLAN: dict[str, str] = {
    "auth_rejected": (
        "need an auth:* capability — find a producer on the blackboard, insert a hop, "
        "or replay with the right principal (auth_principal / override_variables)"
    ),
    "not_found": (
        "route shape wrong — surface recall, re-derive the route (version drift, "
        "alias routes, method upgrades)"
    ),
    "blocked_filter": "WAF — branch to the WAF bypass recipe (403_waf_bypass) before retrying",
    "unreachable": "topology — a different egress primitive is needed (origin IP, SSRF, smuggling)",
    "oracle_failed": (
        "the oracle did not match — the capability may be present but unproven; "
        "re-derive the expectation before re-probing"
    ),
    "auth_principal_missing": (
        "the binding's principal is not registered — register/refresh it, or pass "
        "override_variables with fresh credentials"
    ),
}


def _chain_step_cost(chain: dict[str, Any], step: dict[str, Any]) -> str:
    """Cost profile of one chain step (§3.5): write hops need approval."""
    declared = str(step.get("cost_profile") or "").strip().lower()
    if declared in {"read", "write"}:
        return declared
    return get_lattice().kind_cost_profile(str(step.get("primitive_type") or "other"))


def _resolve_principal_headers(principal_name: str | None) -> dict[str, str]:
    """Re-derive redacted credential headers from the named principal's live session.

    Bindings redact secret-bearing headers at rest (§3.5); replay fills them
    from the principals ledger instead of trusting stored secrets.
    """
    if not principal_name:
        return {}
    try:
        from metis.tools.principals.tools import get_principal_record
    except ImportError:
        return {}
    record = get_principal_record(principal_name)
    if not record:
        return {}
    headers: dict[str, str] = {}
    for name, value in (record.get("auth_headers") or {}).items():
        if value:
            headers[str(name)] = str(value)
    cookies = [f"{k}={v}" for k, v in (record.get("cookies") or {}).items() if v]
    if cookies:
        headers.setdefault("Cookie", "; ".join(cookies))
    return headers


def _fill_redacted_headers(headers: dict[str, str]) -> tuple[dict[str, str], str | None]:
    """Replace ``<redacted:principal>`` header values from the principal's session.

    Returns the filled headers and the first principal that could not be
    resolved (None when everything resolved).
    """
    filled = dict(headers)
    missing: str | None = None
    for name, value in list(filled.items()):
        if isinstance(value, str) and value.startswith(REDACTED_HEADER_PREFIX):
            principal = value[len(REDACTED_HEADER_PREFIX) :].rstrip(">")
            resolved = _resolve_principal_headers(principal)
            replacement = resolved.get(str(name))
            if replacement:
                filled[name] = replacement
            elif missing is None:
                missing = principal
    return filled, missing


def _classify_hop_failure(status_code: int | None, resp_text: str, exc: Exception | None) -> str:
    """Classify a hop failure for replanning (§3.4)."""
    if exc is not None:
        return "unreachable"
    lowered = (resp_text or "").lower()
    if any(marker in lowered for marker in _WAF_BODY_MARKERS):
        return "blocked_filter"
    if status_code in (401, 403):
        return "auth_rejected"
    if status_code in (400, 404, 405, 410):
        return "not_found"
    return "oracle_failed"


async def execute_attack_chain_internal(  # noqa: PLR0911
    chain_id: str,
    *,
    dry_run: bool = False,
    override_variables: dict[str, Any] | None = None,
    approve_write: bool = False,
) -> dict[str, Any]:
    """Replay a synthesized chain: real bindings first, oracles per step (§3.3-3.5)."""
    with _primitives_lock:
        chain = _synthesized_chains_storage.get(chain_id)

    if not chain:
        with _primitives_lock:
            avail = list(_synthesized_chains_storage.keys())[:10]
        return {
            "success": False,
            "error": f"Chain '{chain_id}' not found. Run synthesize_attack_chains first.",
            "available_chain_ids": avail,
        }

    steps = chain.get("bound_request_templates", [])
    agent_hops = chain.get("agent_hops", []) or []
    if not steps and not agent_hops:
        return {
            "success": False,
            "error": f"Chain '{chain_id}' has no executable steps.",
        }

    ctx: dict[str, Any] = dict(override_variables or {})

    def _interpolate(val: Any) -> Any:
        if isinstance(val, str):
            return re.sub(
                r"\{\{([a-zA-Z0-9_]+)\}\}",
                lambda m: str(ctx.get(m.group(1), m.group(0))),
                val,
            )
        if isinstance(val, dict):
            return {k: _interpolate(v) for k, v in val.items()}
        if isinstance(val, list):
            return [_interpolate(v) for v in val]
        return val

    # §3.5: write hops are the exception. Anything that changes state beyond
    # the agent's own test objects is proposed, not executed.
    write_steps = [s for s in [*steps, *agent_hops] if _chain_step_cost(chain, s) == "write"]
    if write_steps and not approve_write and not dry_run:
        return {
            "success": False,
            "status": "write_approval_required",
            "chain_id": chain_id,
            "title": chain.get("title"),
            "proposed_write_steps": [
                {
                    "step_number": s.get("step_number"),
                    "description": s.get("description") or s.get("do"),
                    "cost_profile": "write",
                }
                for s in write_steps
            ],
            "message": (
                "Write hops are proposed, not executed (§3.5). Re-call with "
                "approve_write=True ONLY if every mutation is confined to your own "
                "test objects (proof-minimal, once); otherwise list this hop in the "
                "report as available, pending approval."
            ),
        }

    if dry_run:
        resolved_steps = [
            {
                "step_number": s.get("step_number"),
                "primitive_id": s.get("primitive_id"),
                "primitive_type": s.get("primitive_type"),
                "binding_quality": s.get("binding_quality", "synthetic"),
                "cost_profile": _chain_step_cost(chain, s),
                "resolved_endpoint": _interpolate(s.get("endpoint", "")),
                "resolved_method": s.get("method", "GET"),
                "resolved_headers": _interpolate(s.get("headers", {})),
                "resolved_body": _interpolate(s.get("body")),
                "extract_variables": s.get("extract_variables", {}),
                "oracle": s.get("oracle", {}),
            }
            for s in steps
        ]
        return {
            "success": True,
            "dry_run": True,
            "chain_id": chain_id,
            "title": chain.get("title"),
            "objective_id": chain.get("objective_id"),
            "binding_quality": chain.get("binding_quality"),
            "target_severity": chain.get("target_severity"),
            "hop_count": len(resolved_steps) + len(agent_hops),
            "resolved_steps": resolved_steps,
            "agent_hops": agent_hops,
            "verification_oracle": chain.get("verification_oracle"),
        }

    # Live execution with httpx — replay real bindings, verify each oracle.
    executed_history: list[dict[str, Any]] = []
    base_url = str(ctx.get("target_base_url") or "").rstrip("/")

    # If no base_url, try to extract from primitives
    if not base_url:
        for s in steps:
            ep = str(s.get("endpoint", ""))
            if ep.startswith(("http://", "https://")):
                m = re.match(r"(https?://[^/]+)", ep)
                if m:
                    base_url = m.group(1)
                    break

    async with httpx.AsyncClient(
        verify=False,  # nosec B501  # noqa: S501
        timeout=15.0,
        follow_redirects=True,
    ) as client:
        for s in steps:
            s_num = s.get("step_number", 1)
            raw_ep = str(s.get("endpoint", ""))
            interp_ep = _interpolate(raw_ep)

            if interp_ep.startswith(("http://", "https://")):
                target_url = interp_ep
            elif base_url:
                target_url = f"{base_url}/{interp_ep.lstrip('/')}"
            else:
                return {
                    "success": False,
                    "error": (
                        f"Step {s_num} endpoint '{interp_ep}' is relative, but no target_base_url "
                        "could be determined. Provide override_variables={'target_base_url': 'https://...'}"
                    ),
                    "chain_id": chain_id,
                    "failed_step": s_num,
                }

            headers, missing_principal = _fill_redacted_headers(_interpolate(s.get("headers", {})))
            if missing_principal:
                failure = _classify_hop_failure(None, "", None)
                return {
                    "success": False,
                    "chain_id": chain_id,
                    "failed_step": s_num,
                    "failure_classification": "auth_principal_missing",
                    "failure_replan": _FAILURE_REPLAN["auth_principal_missing"],
                    "detail": (
                        f"Binding header redacted for principal '{missing_principal}' and no "
                        "live session was found — register/refresh the principal or pass "
                        "fresh credentials via override_variables"
                    ),
                    "endpoint": target_url,
                }
            body = _interpolate(s.get("body"))
            method = str(s.get("method", "GET")).upper()

            exc: Exception | None = None
            resp: httpx.Response | None = None
            try:
                resp = await client.request(
                    method=method,
                    url=target_url,
                    headers=headers,
                    json=body if isinstance(body, dict) else None,
                    content=body.encode("utf-8") if isinstance(body, str) else None,
                )
            except (httpx.HTTPError, OSError) as request_exc:
                exc = request_exc

            if exc is not None or resp is None:
                failure = _classify_hop_failure(None, "", exc)
                return {
                    "success": False,
                    "chain_id": chain_id,
                    "failed_step": s_num,
                    "failure_classification": failure,
                    "failure_replan": _FAILURE_REPLAN[failure],
                    "error": f"HTTP request failed at step {s_num}: {exc}",
                    "endpoint": target_url,
                }

            resp_text = resp.text
            status_code = resp.status_code

            # Extract variables
            for var_name, rule in s.get("extract_variables", {}).items():
                if rule.startswith("regex:"):
                    pat = rule[6:]
                    m = re.search(pat, resp_text)
                    if m:
                        ctx[var_name] = m.group(1) if m.groups() else m.group(0)
                elif rule.startswith("json:"):
                    key = rule[5:].lstrip("$.")
                    try:
                        js_data = resp.json()
                        if isinstance(js_data, dict) and key in js_data:
                            ctx[var_name] = str(js_data[key])
                    except (json.JSONDecodeError, KeyError, TypeError):
                        pass
                elif rule.startswith("header:"):
                    hdr_name = rule[7:]
                    if hdr_name in resp.headers:
                        ctx[var_name] = resp.headers[hdr_name]

            # Verify step oracle (§3.3: replay with the oracle that proves it)
            oracle = s.get("oracle", {})
            oracle_failed_reason: str | None = None
            expected_status = oracle.get("expected_status")
            if expected_status and status_code not in expected_status:
                oracle_failed_reason = (
                    f"Expected HTTP status in {expected_status}, but received {status_code}"
                )

            if oracle_failed_reason is None:
                contains_keywords = oracle.get("contains", [])
                if contains_keywords and not any(
                    kw.lower() in resp_text.lower() for kw in contains_keywords
                ):
                    oracle_failed_reason = f"None of the required strings {contains_keywords} were found in response body"

            if oracle_failed_reason is None and oracle.get("regex"):  # noqa: SIM102
                if not re.search(oracle["regex"], resp_text):
                    oracle_failed_reason = f"Response did not match oracle regex {oracle['regex']}"

            if oracle_failed_reason is None and oracle.get("json_path"):
                try:
                    js_data = resp.json()
                    node: Any = js_data
                    for part in str(oracle["json_path"]).lstrip("$.").split("."):
                        if isinstance(node, dict) and part in node:
                            node = node[part]
                        else:
                            node = None
                            break
                    if node is None:
                        oracle_failed_reason = (
                            f"Response JSON has no value at oracle path {oracle['json_path']}"
                        )
                except (json.JSONDecodeError, TypeError):
                    oracle_failed_reason = "Response body is not JSON; oracle path unverifiable"

            if oracle_failed_reason is not None:
                failure = _classify_hop_failure(status_code, resp_text, None)
                payload = {
                    "success": False,
                    "chain_id": chain_id,
                    "failed_step": s_num,
                    "failure_classification": failure,
                    "failure_replan": _FAILURE_REPLAN[failure],
                    "reason": oracle_failed_reason,
                    "endpoint": target_url,
                    "response_status": status_code,
                    "response_snippet": resp_text[:500],
                    "binding_quality": s.get("binding_quality", "synthetic"),
                }
                if failure == "auth_rejected":
                    payload["context_state"] = {k: str(v) for k, v in ctx.items()}
                with _primitives_lock:
                    _chain_executions_storage[chain_id] = {
                        "status": "FAILED",
                        **payload,
                    }
                    _persist_locked()
                return payload

            executed_history.append(
                {
                    "step": s_num,
                    "endpoint": target_url,
                    "status_code": status_code,
                    "binding_quality": s.get("binding_quality", "synthetic"),
                    "extracted_variables": {
                        k: ctx[k] for k in s.get("extract_variables", {}) if k in ctx
                    },
                }
            )

    poc_lines = [
        f"# Reproduction Proof-of-Concept: {chain.get('title')}",
        f"**Severity**: {chain.get('target_severity', 'high').upper()}",
        f"**Hop Count**: {len(steps) + len(agent_hops)} steps",
        "",
        "## Execution Trace",
    ]
    for h in executed_history:
        poc_lines.append(f"- **Step {h['step']}**: `{h['endpoint']}` -> HTTP {h['status_code']}")
        if h["extracted_variables"]:
            poc_lines.append(f"  - Extracted: `{json.dumps(h['extracted_variables'])}`")

    # Hop-library entries are services, not HTTP requests: the executor cannot
    # run a raw-socket or console hop. They are returned as instructions — one
    # hop, one oracle, then done (§5).
    pending_agent_hops = [
        {
            "step_number": h.get("step_number"),
            "hop_id": h.get("hop_id"),
            "instruction": h.get("do"),
            "oracle": h.get("oracle"),
            "cost_profile": h.get("cost_profile", "read"),
        }
        for h in agent_hops
    ]

    all_replayable_verified = len(executed_history) == len(steps)
    chain_status = (
        "VERIFIED" if all_replayable_verified and not pending_agent_hops else "partially_verified"
    )

    result_payload: dict[str, Any] = {
        "success": True,
        "status": chain_status,
        "chain_id": chain_id,
        "title": chain.get("title"),
        "objective_id": chain.get("objective_id"),
        "binding_quality": chain.get("binding_quality"),
        "target_severity": chain.get("target_severity"),
        "steps_executed": len(executed_history),
        "execution_history": executed_history,
        "final_context": {k: str(v) for k, v in ctx.items()},
        "poc_markdown": "\n".join(poc_lines),
    }
    if pending_agent_hops:
        result_payload["pending_agent_hops"] = pending_agent_hops
        result_payload["message"] = (
            "Replayable steps verified. The remaining hop-library steps are services, "
            "not HTTP requests — execute each one manually per its instruction, prove "
            "it with its oracle, and record the result as a primitive or intel."
        )
    else:
        objective_id = str(chain.get("objective_id") or "").strip()
        if objective_id:
            with _primitives_lock:
                _objectives_met_storage.add(objective_id)
            result_payload["objectives_met"] = [objective_id]

    with _primitives_lock:
        _chain_executions_storage[chain_id] = result_payload
        _persist_locked()

    return result_payload


@function_tool(strict_mode=False)
async def execute_attack_chain(
    chain_id: str,
    *,
    dry_run: bool = False,
    override_variables: dict[str, Any] | None = None,
    approve_write: bool = False,
) -> str:
    """Execute or simulate a synthesized multi-step attack chain.

    Replays the chain's steps in order — real bound exchanges where they exist
    (secrets redacted at rest are re-derived from the named principal) —
    extracting dynamic identifiers, tokens, and response variables at each
    step and binding them into downstream requests. Every step is verified
    against its oracle. A hop failure is classified (auth_rejected / not_found /
    blocked_filter / unreachable / oracle_failed) with the replanning response,
    so the next move is derived, not retried.

    Args:
        chain_id: ID of the synthesized chain to execute (from synthesize_attack_chains).
        dry_run: If True, resolves and displays all templated requests and variable bindings
                 without dispatching actual network traffic.
        override_variables: Optional dictionary of pre-set variables (e.g. {"extracted_uuid": "...",
                            "auth_token": "...", "target_base_url": "https://..."}) to inject.
        approve_write: Only for chains with write-profile hops. Set True ONLY when
                       every mutation is confined to your own test objects
                       (proof-minimal, once). Otherwise leave False: the hop is
                       listed in the report as available, pending approval.
    """
    res = await execute_attack_chain_internal(
        chain_id=chain_id,
        dry_run=dry_run,
        override_variables=override_variables,
        approve_write=approve_write,
    )
    return json.dumps(res)


@function_tool(strict_mode=False)
def plan_attack_objective(
    objective_id: str | None = None,
    requires: str | None = None,
    max_hops: int | None = None,
) -> str:
    """Search backwards from an impact goal: objective → gap → producer → reachable plan.

    Objectives come from the default library of impact goals (admin takeover,
    cross-tenant read, code execution, secret store access, ...) plus whatever
    the user asked for. Every backward search ends one of three ways and they
    mean different things: ``reachable`` → dispatch the plan (execute each step;
    hop-library steps carry their own request + oracle); ``surface_gap`` → a
    producer Metis never found — dispatch recipe work to find it and record it
    with a binding; ``hop_library_gap`` → the engine's vocabulary cannot express
    the goal — report it as an engine gap.

    Args:
        objective_id: A default objective (admin_access, cross_tenant_read,
            code_execution, secret_store_read, internal_network_pivot,
            cloud_credential_theft, auth_forgery, stored_xss_admin_execution,
            cross_origin_data_read, workflow_invariant_bypass, cache_persistence,
            account_takeover). Omit to plan ALL default objectives.
        requires: Custom goal as a comma/JSON list of capabilities
            (e.g. ``["tenant:cross"]``) — searched backwards like a library objective.
        max_hops: Optional search depth override (default 7).
    """
    lattice = get_lattice()
    with _primitives_lock:
        snapshot = [dict(p) for p in _primitives_storage.values()]
    non_intel = [p for p in snapshot if not p.get("intel")]
    held = _held_capabilities(non_intel)

    goal_caps = _as_cap_list(requires)
    if goal_caps:
        result = plan_to_objective(
            held,
            goal_caps,
            non_intel,
            objective_id="custom",
            max_hops=max_hops,
        )
        payload = result.to_dict()
        payload["held_capabilities"] = sorted(held)
        return json.dumps(payload, default=str)

    if objective_id and objective_id.strip():
        objective = lattice.objective(objective_id)
        if objective is None:
            return json.dumps(
                {
                    "success": False,
                    "error": f"Unknown objective '{objective_id}'.",
                    "available_objectives": lattice.default_objective_ids(),
                }
            )
        result = plan_to_objective(
            held,
            objective.requires,
            non_intel,
            objective_id=objective.id,
            max_hops=max_hops,
        )
        payload = result.to_dict()
        payload["objective_text"] = objective.text
        payload["held_capabilities"] = sorted(held)
        return json.dumps(payload, default=str)

    results = plan_default_objectives(held, non_intel, max_hops=max_hops)
    reachable = [r.objective_id for r in results if r.status == "reachable" and r.plan]
    met = sorted(_objectives_met_storage)
    return json.dumps(
        {
            "success": True,
            "held_capabilities": sorted(held),
            "objectives_met": met,
            "objectives": [r.to_dict() for r in results],
            "reachable_now": [obj for obj in reachable if obj not in met],
            "orchestration_guidance": (
                "For each reachable objective not yet met, execute its plan steps "
                "(execute_attack_chain for HTTP-replayable chains; hop-library steps "
                "carry their own instruction + oracle). surface_gap objectives name the "
                "producer to hunt for; hop_library_gap objectives are engine vocabulary "
                "gaps — list them in the run summary."
            ),
        },
        default=str,
    )


@function_tool(strict_mode=False)
def link_primitive_to_vulnerability(
    primitive_id: str,
    vulnerability_id: str,
    role: str = "contributing_component",
) -> str:
    """Link an exploit primitive from the blackboard to a confirmed vulnerability report.

    Provides auditability and provenance for multi-step attack chains, recording
    which low-severity primitives enabled the final high-impact finding.

    Args:
        primitive_id: The ID of the primitive (e.g. ``prim-123456``).
        vulnerability_id: The ID of the filed vulnerability report (e.g. ``vuln-0001``).
        role: Relationship of the primitive to the finding (e.g. ``source_trigger``,
            ``allowlist_bypass``, ``attacker_acquisition_credential``, ``pivot_stepping_stone``).
    """
    pid = (primitive_id or "").strip()
    vid = (vulnerability_id or "").strip()
    r = (role or "contributing_component").strip()

    with _primitives_lock:
        if pid not in _primitives_storage:
            return json.dumps(
                {
                    "success": False,
                    "error": f"Primitive '{primitive_id}' does not exist on blackboard",
                }
            )
        entry = {
            "primitive_id": pid,
            "vulnerability_id": vid,
            "role": r,
            "linked_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }
        _primitive_links.setdefault(pid, []).append(entry)
        _primitive_links.setdefault(vid, []).append(entry)
        _persist_locked()

    return json.dumps(
        {
            "success": True,
            "message": f"Primitive '{pid}' successfully linked to report '{vid}' with role '{r}'",
            "link": entry,
        }
    )


@function_tool(strict_mode=False)
def record_workflow_state(
    workflow_name: str,
    step_index: int,
    step_name: str,
    endpoint: str,
    method: str = "POST",
    required_params: dict[str, Any] | None = None,
    state_token: str | None = None,
    notes: str | None = None,
) -> str:
    """Record a step in a multi-step business workflow or transaction state machine.

    Enables testing of business logic flaws, step-skipping, and transaction tampering
    across multi-step processes (e.g. checkout, password reset, KYC onboarding, approvals).

    Args:
        workflow_name: Identifier for the overall business workflow (e.g. ``checkout``,
            ``kyc_verification``).
        step_index: Sequential 1-based index of this step in the normal business flow.
        step_name: Descriptive name of the step (e.g. ``select_items``, ``enter_payment``,
            ``confirm_order``).
        endpoint: API route or URL path executed in this step (e.g. ``/api/v1/checkout/confirm``).
        method: HTTP method used for this step (e.g. ``POST``, ``PUT``, ``GET``).
        required_params: Dict of key parameters or payload attributes submitted at this step.
        state_token: Optional state identifier, transaction UUID, or signed state ticket observed.
        notes: Optional context regarding state transition conditions or validation rules.
    """
    wf = (workflow_name or "").strip()
    if not wf:
        return json.dumps({"success": False, "error": "workflow_name cannot be empty"})

    step_entry = {
        "step_index": int(step_index),
        "step_name": (step_name or "").strip(),
        "endpoint": (endpoint or "").strip(),
        "method": (method or "POST").upper().strip(),
        "required_params": required_params or {},
        "state_token": state_token,
        "notes": notes,
        "recorded_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    with _primitives_lock:
        existing = _workflow_states.setdefault(wf, [])
        updated = False
        for idx, entry in enumerate(existing):
            if entry.get("step_index") == step_entry["step_index"]:
                existing[idx] = step_entry
                updated = True
                break
        if not updated:
            existing.append(step_entry)
        existing.sort(key=lambda s: int(s.get("step_index", 0)))
        _persist_locked()

    return json.dumps(
        {
            "success": True,
            "workflow_name": wf,
            "step": step_entry,
            "total_steps": len(_workflow_states[wf]),
        }
    )


def collect_chaining_metrics() -> dict[str, Any]:
    """Machinery metrics from the blackboard (§7.2).


    Cheap counts only — safe to call on every artifact save. The plan's
    targets: primitives visible to the chain graph >= 90% (was 36%), and
    bindings on >= 90% of executable primitives (was 33%).
    """
    lattice = get_lattice()
    with _primitives_lock:
        prims = [dict(p) for p in _primitives_storage.values()]
        executions = dict(_chain_executions_storage)
        chains = {k: dict(v) for k, v in _synthesized_chains_storage.items()}
        met = set(_objectives_met_storage)
    non_intel = [p for p in prims if not p.get("intel")]
    total = len(non_intel)
    visible = sum(1 for p in non_intel if _as_cap_list(p.get("capabilities_produced")))
    executable = 0
    bound = 0
    for p in non_intel:
        spec = lattice.kind_spec(str(p.get("primitive_type") or "other"))
        is_executable = spec.step if spec else bool(_as_cap_list(p.get("capabilities_produced")))
        if not is_executable:
            continue
        executable += 1
        if p.get("binding_status") in {"bound", "exchange_ref"}:
            bound += 1
    hops_planned = sum(int(c.get("hop_count") or 0) for c in chains.values())
    hops_executed = sum(
        int(e.get("steps_executed") or 0) for e in executions.values() if e.get("success")
    )
    verified_chains = sum(
        1 for e in executions.values() if e.get("status") in {"VERIFIED", "partially_verified"}
    )
    return {
        "primitives_total": total,
        "primitives_visible": visible,
        "primitives_visible_pct": round(visible / total * 100, 1) if total else None,
        "primitives_executable": executable,
        "primitives_bound": bound,
        "primitives_bound_pct": round(bound / executable * 100, 1) if executable else None,
        "notes": sum(1 for p in non_intel if p.get("binding_status") == "note"),
        "chains_planned": len(chains),
        "chains_verified": verified_chains,
        "hops_planned": hops_planned,
        "hops_executed": hops_executed,
        "objectives_met": sorted(met),
    }


@function_tool(strict_mode=False)
def list_workflow_states(
    workflow_name: str | None = None,
) -> str:
    """List recorded multi-step business workflows and their sequenced state transitions.

    Args:
        workflow_name: Optional workflow name to filter by. If omitted, returns all workflows.
    """
    with _primitives_lock:
        if workflow_name and workflow_name.strip():
            wf = workflow_name.strip()
            return json.dumps({wf: _workflow_states.get(wf, [])})
        return json.dumps(_workflow_states)
