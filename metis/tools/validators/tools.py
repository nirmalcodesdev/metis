"""Deterministic, non-AI vulnerability verification oracles (XBOW-style validators).

Provides mathematical, statistical, and structural verification tools so agents
can prove boolean-blind differentials, time-based side channels, SSTI/RCE math or
canary evaluation, and LFI/XXE/SSRF ground-truth file signatures without relying
on subjective LLM judgment.
"""

from __future__ import annotations

import difflib
import json
import math
import re
import secrets
from typing import Any

from agents import RunContextWrapper, function_tool

from metis.tools.proxy import caido_api
from metis.tools.proxy.tools import _call as _caido_call
from metis.tools.proxy.tools import _ctx_caido


_DYNAMIC_TOKEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # UUIDv4 / standard UUIDs
    (
        re.compile(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        ),
        "<UUID>",
    ),
    # ISO-8601 timestamps
    (
        re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"),
        "<TIMESTAMP>",
    ),
    # 10-digit or 13-digit Unix epoch timestamps
    (re.compile(r"\b1[6-9]\d{8}(?:\d{3})?\b"), "<EPOCH>"),
    # Long hex nonces / CSRF tokens / session hashes (>= 24 hex chars)
    (re.compile(r"\b[0-9a-fA-F]{24,128}\b"), "<HEX_TOKEN>"),
)

_GROUND_TRUTH_SIGNATURES: dict[str, tuple[re.Pattern[str], ...]] = {
    "etc_passwd": (
        re.compile(r"root:[x*!]:0:0:[^:\r\n]*:/[^:\r\n]*:/[^\r\n]+"),
        re.compile(r"(?:nobody|daemon|bin|sys):[x*!]:\d+:\d+:"),
    ),
    "win_ini": (
        re.compile(r"\[(?:fonts|extensions|mci extensions)\]", re.IGNORECASE),
        re.compile(r"for 16-bit app support", re.IGNORECASE),
    ),
    "proc_self_environ": (re.compile(r"(?:PATH|HOME|HOSTNAME|USER|PWD)=[^\x00\r\n]+"),),
    "cloud_metadata": (
        re.compile(
            r"(?:ami-id|instance-id|iam/security-credentials|computeMetadata|Metadata-Flavor|"
            r"AccessKeyId|SecretAccessKey|Token)"
        ),
    ),
    "private_key": (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),),
}

_VOLATILE_JSON_KEYS: frozenset[str] = frozenset(
    {
        "csrf",
        "csrf_token",
        "csrftoken",
        "_csrf",
        "authenticity_token",
        "token",
        "nonce",
        "timestamp",
        "time",
        "ts",
        "updated_at",
        "created_at",
        "request_id",
        "trace_id",
        "span_id",
        "elapsed_ms",
        "duration",
    }
)

_HTML_NONCE_PATTERN = re.compile(r"""\snonce=["'][^"']+["']""", re.IGNORECASE)
_HTML_CSRF_INPUT_PATTERN = re.compile(
    r"""<input[^>]+name=["'](?:csrf_token|_csrf|authenticity_token)["'][^>]*>""",
    re.IGNORECASE,
)


def _mask_json_ast(data: Any) -> Any:
    if isinstance(data, dict):
        masked: dict[str, Any] = {}
        for k in sorted(data.keys()):
            k_lower = str(k).lower()
            if any(vkey == k_lower or k_lower.endswith(f"_{vkey}") for vkey in _VOLATILE_JSON_KEYS):
                masked[k] = "<VOLATILE_KEY>"
            else:
                masked[k] = _mask_json_ast(data[k])
        return masked
    if isinstance(data, list):
        return [_mask_json_ast(item) for item in data]
    return data


def normalize_dynamic_response(body: str) -> str:
    """Strip volatile nonces, UUIDs, timestamps, and order discrepancies from response body."""
    raw = (body or "").strip()
    if not raw:
        return ""

    if raw.startswith(("{", "[")):
        try:
            parsed = json.loads(raw)
            canonical = _mask_json_ast(parsed)
            raw = json.dumps(canonical, sort_keys=True, ensure_ascii=False)
        except (json.JSONDecodeError, TypeError, ValueError):
            pass

    raw = _HTML_NONCE_PATTERN.sub("", raw)
    raw = _HTML_CSRF_INPUT_PATTERN.sub("<CSRF_INPUT>", raw)

    for pattern, placeholder in _DYNAMIC_TOKEN_PATTERNS:
        raw = pattern.sub(placeholder, raw)
    return raw.strip()


def _text_similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    return round(difflib.SequenceMatcher(None, a, b).ratio(), 4)


def _extract_differential_windows(
    baseline: str,
    true_resp: str,
    false_resp: str,
    *,
    context_chars: int = 12,
) -> tuple[str, str, str]:
    """Strip common prefix and suffix shared across large HTML/JSON templates."""
    min_len = min(len(baseline), len(true_resp), len(false_resp))
    prefix_len = 0
    while prefix_len < min_len and (
        baseline[prefix_len] == true_resp[prefix_len] == false_resp[prefix_len]
    ):
        prefix_len += 1

    max_suffix = min_len - prefix_len
    suffix_len = 0
    while suffix_len < max_suffix and (
        baseline[len(baseline) - 1 - suffix_len]
        == true_resp[len(true_resp) - 1 - suffix_len]
        == false_resp[len(false_resp) - 1 - suffix_len]
    ):
        suffix_len += 1

    start = max(0, prefix_len - context_chars)
    b_end = min(len(baseline), max(start, len(baseline) - suffix_len + context_chars))
    t_end = min(len(true_resp), max(start, len(true_resp) - suffix_len + context_chars))
    f_end = min(len(false_resp), max(start, len(false_resp) - suffix_len + context_chars))
    return baseline[start:b_end], true_resp[start:t_end], false_resp[start:f_end]


def evaluate_boolean_differential(
    *,
    baseline_status: int,
    baseline_body: str,
    true_status: int,
    true_body: str,
    false_status: int,
    false_body: str,
    injected_true_token: str | None = None,
    injected_false_token: str | None = None,
) -> dict[str, Any]:
    """Deterministically evaluate a 3-way boolean truth-table probe (Baseline vs True vs False)."""
    norm_base = normalize_dynamic_response(baseline_body)
    norm_true = normalize_dynamic_response(true_body)
    norm_false = normalize_dynamic_response(false_body)

    # Remove reflected payload substrings so mere input reflection doesn't skew similarity
    if injected_true_token and injected_true_token.strip():
        norm_true = norm_true.replace(injected_true_token.strip(), "")
    if injected_false_token and injected_false_token.strip():
        norm_false = norm_false.replace(injected_false_token.strip(), "")

    sim_base_true = _text_similarity(norm_base, norm_true)
    sim_base_false = _text_similarity(norm_base, norm_false)
    sim_true_false = _text_similarity(norm_true, norm_false)

    res_sim_true_false = sim_true_false
    residual_diverges = False
    if len(norm_base) >= 300:
        res_base, res_true, res_false = _extract_differential_windows(
            norm_base, norm_true, norm_false
        )
        res_sim_base_true = _text_similarity(res_base, res_true)
        res_sim_base_false = _text_similarity(res_base, res_false)
        res_sim_true_false = _text_similarity(res_true, res_false)
        residual_diverges = bool(
            sim_base_true >= 0.95
            and res_sim_base_true >= 0.80
            and res_sim_true_false <= 0.70
            and (res_sim_base_true - res_sim_base_false) >= 0.20
        )

    status_matches_true = baseline_status == true_status
    status_differs_false = true_status != false_status

    # True condition must align with baseline, while False condition must diverge
    body_diverges = (
        sim_base_true >= 0.85
        and sim_true_false <= 0.78
        and (sim_base_true - sim_base_false) >= 0.15
    ) or residual_diverges
    status_diverges = status_matches_true and status_differs_false and sim_base_true >= 0.70

    is_verified = bool(status_matches_true and (body_diverges or status_diverges))

    if is_verified:
        verdict = "verified_boolean_differential"
        reason = (
            f"3-way boolean oracle confirmed: Baseline ({baseline_status}) and "
            f"True ({true_status}) align (similarity={sim_base_true:.2f}), while "
            f"False ({false_status}) diverges (true_vs_false={sim_true_false:.2f}, "
            f"residual_true_vs_false={res_sim_true_false:.2f}, base_vs_false={sim_base_false:.2f})."
        )
    elif sim_true_false > 0.92 and not residual_diverges and true_status == false_status:
        verdict = "rejected_no_differential"
        reason = (
            f"True and False probes returned nearly identical responses "
            f"(status={true_status}, similarity={sim_true_false:.2f})."
        )
    else:
        verdict = "inconclusive_noisy_channel"
        reason = (
            f"True condition did not cleanly match baseline or separate from False "
            f"(sim_base_true={sim_base_true:.2f}, sim_base_false={sim_base_false:.2f}, "
            f"sim_true_vs_false={sim_true_false:.2f}, residual_true_vs_false={res_sim_true_false:.2f})."
        )

    return {
        "verdict": verdict,
        "is_verified": is_verified,
        "reason": reason,
        "metrics": {
            "baseline_status": baseline_status,
            "true_status": true_status,
            "false_status": false_status,
            "similarity_baseline_vs_true": sim_base_true,
            "similarity_baseline_vs_false": sim_base_false,
            "similarity_true_vs_false": sim_true_false,
            "residual_similarity_true_vs_false": res_sim_true_false,
            "normalized_lengths": {
                "baseline": len(norm_base),
                "true": len(norm_true),
                "false": len(norm_false),
            },
        },
    }


def evaluate_timing_differential(
    *,
    control_samples_ms: list[float],
    injected_samples_ms: list[float],
    expected_delay_ms: float,
) -> dict[str, Any]:
    """Statistically evaluate interleaved latency samples for time-based blind injection."""
    controls = [float(x) for x in control_samples_ms if float(x) >= 0]
    injected = [float(x) for x in injected_samples_ms if float(x) >= 0]
    delay = max(100.0, float(expected_delay_ms))

    if len(controls) < 3 or len(injected) < 3:
        return {
            "verdict": "insufficient_samples",
            "is_verified": False,
            "reason": (
                f"At least 3 control and 3 injected latency samples are required for "
                f"statistical validation (got {len(controls)} control, {len(injected)} injected)."
            ),
        }

    mean_c = sum(controls) / len(controls)
    mean_i = sum(injected) / len(injected)
    var_c = sum((x - mean_c) ** 2 for x in controls) / max(1, len(controls) - 1)
    var_i = sum((x - mean_i) ** 2 for x in injected) / max(1, len(injected) - 1)
    std_c = math.sqrt(var_c)
    std_i = math.sqrt(var_i)

    min_i = min(injected)
    max_c = max(controls)
    delta_mean = mean_i - mean_c
    z_score = delta_mean / max(std_c, 15.0)

    # Strict non-overlapping distribution check + expected delay proportionality
    non_overlapping = min_i >= (max_c + 0.60 * delay)
    proportional_mean = delta_mean >= (0.75 * delay)
    low_control_jitter = std_c <= (0.35 * delay)
    is_verified = bool(
        non_overlapping and proportional_mean and low_control_jitter and z_score >= 3.0
    )

    if is_verified:
        verdict = "verified_timing_differential"
        reason = (
            f"Time-based side channel confirmed across {len(controls)} control and {len(injected)} "
            f"injected trials: control={mean_c:.1f}ms (±{std_c:.1f}ms, max={max_c:.1f}ms) vs "
            f"injected={mean_i:.1f}ms (±{std_i:.1f}ms, min={min_i:.1f}ms), "
            f"delta={delta_mean:.1f}ms (z={z_score:.1f})."
        )
    else:
        verdict = "rejected_timing_noise"
        reason = (
            f"Latency distribution failed strict separation for expected delay {delay:.0f}ms: "
            f"control max={max_c:.1f}ms (mean={mean_c:.1f}±{std_c:.1f}ms) vs "
            f"injected min={min_i:.1f}ms (mean={mean_i:.1f}±{std_i:.1f}ms)."
        )

    return {
        "verdict": verdict,
        "is_verified": is_verified,
        "reason": reason,
        "metrics": {
            "control_mean_ms": round(mean_c, 2),
            "control_std_ms": round(std_c, 2),
            "control_max_ms": round(max_c, 2),
            "injected_mean_ms": round(mean_i, 2),
            "injected_std_ms": round(std_i, 2),
            "injected_min_ms": round(min_i, 2),
            "delta_mean_ms": round(delta_mean, 2),
            "z_score": round(z_score, 2),
            "expected_delay_ms": round(delay, 2),
        },
    }


def evaluate_canary_or_math(  # noqa: PLR0911
    *,
    probe_body: str,
    baseline_body: str = "",
    operand_a: int | None = None,
    operand_b: int | None = None,
    expected_canary: str | None = None,
    signature_type: str | None = None,
) -> dict[str, Any]:
    """Deterministically verify SSTI math evaluation, RCE canary output, or file signatures."""
    probe = probe_body or ""
    base = baseline_body or ""

    if operand_a is not None and operand_b is not None:
        product_str = str(int(operand_a) * int(operand_b))
        raw_expr = f"{int(operand_a)}*{int(operand_b)}"
        in_probe = product_str in probe
        in_base = product_str in base
        if in_probe and not in_base:
            return {
                "verdict": "verified_math_evaluation",
                "is_verified": True,
                "reason": (
                    f"Server evaluated expression {operand_a} * {operand_b} -> {product_str} "
                    "(present in probe response and absent from baseline)."
                ),
                "matched_artifact": product_str,
            }
        echo_note = (
            f" (raw expression '{raw_expr}' was echoed un-evaluated)." if raw_expr in probe else "."
        )
        return {
            "verdict": "rejected_math_not_evaluated",
            "is_verified": False,
            "reason": (
                f"Expected evaluated product '{product_str}' was "
                f"{'already in baseline' if in_base else 'not found in probe response'}" + echo_note
            ),
            "matched_artifact": None,
        }

    if expected_canary and expected_canary.strip():
        canary = expected_canary.strip()
        if canary in probe and canary not in base:
            return {
                "verdict": "verified_canary_execution",
                "is_verified": True,
                "reason": (
                    f"Expected canary '{canary}' appeared in probe response "
                    "and was absent from baseline."
                ),
                "matched_artifact": canary,
            }
        state_note = "already present in baseline" if canary in base else "not found in probe"
        return {
            "verdict": "rejected_canary_missing",
            "is_verified": False,
            "reason": f"Canary '{canary}' was {state_note}.",
            "matched_artifact": None,
        }

    if signature_type and signature_type.strip():
        sig_key = signature_type.strip().lower()
        patterns = _GROUND_TRUTH_SIGNATURES.get(sig_key)
        if not patterns:
            valid_sigs = sorted(_GROUND_TRUTH_SIGNATURES)
            return {
                "verdict": "invalid_signature_type",
                "is_verified": False,
                "reason": f"Unknown signature_type '{signature_type}'. Valid types: {valid_sigs}",
                "matched_artifact": None,
            }
        for pat in patterns:
            match = pat.search(probe)
            if match and not pat.search(base):
                return {
                    "verdict": "verified_ground_truth_signature",
                    "is_verified": True,
                    "reason": f"Matched ground-truth '{sig_key}' signature: {match.group(0)!r}",
                    "matched_artifact": match.group(0),
                }
        return {
            "verdict": "rejected_signature_missing",
            "is_verified": False,
            "reason": f"Probe response did not match ground-truth signature '{sig_key}'.",
            "matched_artifact": None,
        }

    # If called with no specific target, generate a fresh high-entropy probe pair for the agent
    rand_a = secrets.randbelow(80_000) + 19_000
    rand_b = secrets.randbelow(80_000) + 19_000
    fresh_canary = f"metis_{secrets.token_hex(6)}"
    return {
        "verdict": "generated_verification_challenge",
        "is_verified": False,
        "reason": "Generated fresh high-entropy math operands and canary token.",
        "challenge": {
            "operand_a": rand_a,
            "operand_b": rand_b,
            "expected_product": rand_a * rand_b,
            "canary": fresh_canary,
        },
    }


@function_tool(strict_mode=False)
async def verify_boolean_differential(
    ctx: RunContextWrapper,
    baseline_status: int | None = None,
    baseline_body: str | None = None,
    true_status: int | None = None,
    true_body: str | None = None,
    false_status: int | None = None,
    false_body: str | None = None,
    baseline_request_id: str | None = None,
    true_request_id: str | None = None,
    false_request_id: str | None = None,
    injected_true_token: str | None = None,
    injected_false_token: str | None = None,
) -> str:
    """Deterministically verify a 3-way boolean-blind differential (SQLi, NoSQLi, LDAP, XPath).

    Accepts either raw responses or Caido request IDs (``baseline_request_id``,
    ``true_request_id``, ``false_request_id``) directly to avoid context token bloat.
    Strips dynamic tokens (UUIDs, timestamps, hex nonces) and verifies that the
    True-condition response matches the Baseline response while the False-condition
    response diverges significantly.

    Args:
        ctx: Run context wrapper (injected automatically).
        baseline_status: Optional HTTP status code of the unmodified baseline request.
        baseline_body: Optional response body of the unmodified baseline request.
        true_status: Optional HTTP status code of the True-condition payload (e.g. ``AND 1=1``).
        true_body: Optional response body of the True-condition payload.
        false_status: Optional HTTP status code of the False-condition payload (e.g. ``AND 1=2``).
        false_body: Optional response body of the False-condition payload.
        baseline_request_id: Optional Caido request ID for baseline (fetched automatically).
        true_request_id: Optional Caido request ID for True probe (fetched automatically).
        false_request_id: Optional Caido request ID for False probe (fetched automatically).
        injected_true_token: Optional raw True payload string to strip before comparison.
        injected_false_token: Optional raw False payload string to strip before comparison.
    """
    caido = await _ctx_caido(ctx) if ctx is not None else None

    async def _fetch_req(c: Any, rid: str) -> tuple[int, str]:
        r = await caido_api.get_request_with_client(c, rid, part="response")
        if r is None or getattr(r, "response", None) is None:
            return 0, ""
        parsed = caido_api.parse_raw_response(r.response.raw) or {}
        return int(parsed.get("status_code") or 0), str(parsed.get("body") or "")

    b_stat, b_body = baseline_status, baseline_body
    t_stat, t_body = true_status, true_body
    f_stat, f_body = false_status, false_body

    if caido:
        if baseline_request_id and (b_stat is None or b_body is None):
            b_stat, b_body = await _caido_call(caido, lambda c: _fetch_req(c, baseline_request_id))
        if true_request_id and (t_stat is None or t_body is None):
            t_stat, t_body = await _caido_call(caido, lambda c: _fetch_req(c, true_request_id))
        if false_request_id and (f_stat is None or f_body is None):
            f_stat, f_body = await _caido_call(caido, lambda c: _fetch_req(c, false_request_id))

    if b_stat is None or t_stat is None or f_stat is None:
        return json.dumps(
            {
                "success": False,
                "error": (
                    "Missing baseline, true, or false response data. Provide either "
                    "request IDs or status/body arguments."
                ),
            }
        )

    result = evaluate_boolean_differential(
        baseline_status=int(b_stat),
        baseline_body=b_body or "",
        true_status=int(t_stat),
        true_body=t_body or "",
        false_status=int(f_stat),
        false_body=f_body or "",
        injected_true_token=injected_true_token,
        injected_false_token=injected_false_token,
    )
    return json.dumps({"success": True, **result})


@function_tool(strict_mode=False)
async def verify_timing_differential(
    ctx: RunContextWrapper,
    control_samples_ms: list[float] | None = None,
    injected_samples_ms: list[float] | None = None,
    control_request_ids: list[str] | None = None,
    injected_request_ids: list[str] | None = None,
    expected_delay_ms: float = 3000.0,
) -> str:
    """Deterministically verify a time-based blind injection using interleaved latency samples.

    Accepts either raw latency sample arrays or Caido request IDs (``control_request_ids``,
    ``injected_request_ids``). Checks that at least 3 control (``sleep(0)``) and 3 injected
    (``sleep(T)``) samples exhibit non-overlapping latency distributions, low control jitter,
    and a mean delta proportional to ``expected_delay_ms`` with >= 3-sigma separation.

    Args:
        ctx: Run context wrapper (injected automatically).
        control_samples_ms: Response times in ms for control/baseline requests (at least 3).
        injected_samples_ms: Response times in ms for delay-injected requests (at least 3).
        control_request_ids: Optional Caido request IDs for control requests.
        injected_request_ids: Optional Caido request IDs for injected requests.
        expected_delay_ms: Target delay injected by the payload in ms (e.g. ``3000``).
    """
    caido = await _ctx_caido(ctx) if ctx is not None else None
    c_samples = list(control_samples_ms or [])
    i_samples = list(injected_samples_ms or [])

    if caido:

        async def _fetch_latencies(c: Any, rids: list[str]) -> list[float]:
            lats: list[float] = []
            for rid in rids:
                r = await caido_api.get_request_with_client(c, rid, part="response")
                if r is not None and getattr(r, "response", None) is not None:
                    rt = getattr(r.response, "roundtrip_time", None)
                    if rt is not None and float(rt) >= 0:
                        lats.append(float(rt))
            return lats

        if control_request_ids:
            fetched_c = await _caido_call(caido, lambda c: _fetch_latencies(c, control_request_ids))
            c_samples.extend(fetched_c)
        if injected_request_ids:
            fetched_i = await _caido_call(
                caido, lambda c: _fetch_latencies(c, injected_request_ids)
            )
            i_samples.extend(fetched_i)

    result = evaluate_timing_differential(
        control_samples_ms=c_samples,
        injected_samples_ms=i_samples,
        expected_delay_ms=float(expected_delay_ms),
    )
    return json.dumps({"success": True, **result})


@function_tool(strict_mode=False)
async def verify_canary_or_math(
    ctx: RunContextWrapper,
    probe_body: str | None = None,
    baseline_body: str = "",
    probe_request_id: str | None = None,
    baseline_request_id: str | None = None,
    operand_a: int | None = None,
    operand_b: int | None = None,
    expected_canary: str | None = None,
    signature_type: str | None = None,
) -> str:
    """Deterministically verify SSTI math evaluation, RCE canary output, or file signatures.

    Pass ``probe_request_id`` and ``baseline_request_id`` to load bodies directly from Caido,
    or supply ``probe_body`` and ``baseline_body`` as strings. Pass ``operand_a`` and
    ``operand_b`` for arithmetic proof, ``expected_canary`` for execution output, or
    ``signature_type`` (``etc_passwd``, ``win_ini``, ``proc_self_environ``, ``cloud_metadata``,
    ``private_key``) for ground-truth disclosures. Omit all to generate a challenge.

    Args:
        ctx: Run context wrapper (injected automatically).
        probe_body: Response body from the exploit probe (or ``None`` if using request ID).
        baseline_body: Response body from the benign baseline request.
        probe_request_id: Optional Caido request ID for probe response.
        baseline_request_id: Optional Caido request ID for baseline response.
        operand_a: First integer operand for SSTI/RCE multiplication proof (e.g. ``94817``).
        operand_b: Second integer operand for SSTI/RCE multiplication proof (e.g. ``83719``).
        expected_canary: High-entropy canary string expected in probe body.
        signature_type: Ground-truth signature to match (``etc_passwd``, ``win_ini``,
            ``proc_self_environ``, ``cloud_metadata``, or ``private_key``).
    """
    caido = await _ctx_caido(ctx) if ctx is not None else None
    p_body = probe_body
    b_body = baseline_body

    if caido:

        async def _fetch_body(c: Any, rid: str) -> str:
            r = await caido_api.get_request_with_client(c, rid, part="response")
            if r is None or getattr(r, "response", None) is None:
                return ""
            parsed = caido_api.parse_raw_response(r.response.raw) or {}
            return str(parsed.get("body") or "")

        if probe_request_id and not p_body:
            p_body = await _caido_call(caido, lambda c: _fetch_body(c, probe_request_id))
        if baseline_request_id and not b_body:
            b_body = await _caido_call(caido, lambda c: _fetch_body(c, baseline_request_id))

    result = evaluate_canary_or_math(
        probe_body=p_body or "",
        baseline_body=b_body or "",
        operand_a=operand_a,
        operand_b=operand_b,
        expected_canary=expected_canary,
        signature_type=signature_type,
    )
    return json.dumps({"success": True, **result})
