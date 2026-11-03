"""LLM-assisted and heuristic scope resolution for in-scope vs out-of-scope targets."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any

from agents.models.interface import ModelTracing

from metis.config.loader import load_settings
from metis.config.models import MetisProvider, configure_sdk_model_defaults
from metis.core.inputs import extract_duration_from_instructions, make_model_settings


logger = logging.getLogger(__name__)

# Pattern matching URLs, hostnames/domains, IPv4 addresses, and paths
URL_PATTERN = re.compile(
    r"""(?xi)
    (?:https?://[^\s,;"'<>]+)
    | (?:\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b)
    | (?:\b[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?
        \.(?:com|org|net|io|dev|app|ai|local|internal|corp|edu|gov|co|uk|de|eu|info|biz)
        (?::\d+)?(?:/[^\s,;"'<>]*)?\b)
    | (?:/(?:[a-zA-Z0-9_\-\.]+/?)+)
    | (?:\./(?:[a-zA-Z0-9_\-\.]+/?)+)
    """
)

OUT_OF_SCOPE_KEYWORDS = (
    "out of scope",
    "out-of-scope",
    "not in scope",
    "exclude",
    "excluding",
    "excluded",
    "do not test",
    "do not scan",
    "do not touch",
    "don't test",
    "don't scan",
    "don't touch",
    "avoid",
    "skip",
    "forbidden",
    "disallowed",
    "off limits",
    "off-limits",
    "never touch",
    "never scan",
    "ignore",
    "third party",
    "third-party",
)


def _extract_all_candidates(text: str) -> list[str]:
    """Extract candidate URLs, paths, and hostnames from arbitrary text."""
    matches = URL_PATTERN.findall(text)
    seen: set[str] = set()
    ordered: list[str] = []
    for m in matches:
        clean = m.strip().rstrip(".,;:'\"")
        if clean and clean not in seen:
            seen.add(clean)
            ordered.append(clean)
    return ordered


def _is_candidate_excluded(candidate: str, prompt: str, clauses: list[str]) -> bool:
    cand_lower = candidate.lower()
    for clause in clauses:
        clause_lower = clause.lower()
        if cand_lower in clause_lower and any(kw in clause_lower for kw in OUT_OF_SCOPE_KEYWORDS):
            return True

    pos = prompt.lower().find(cand_lower)
    if pos != -1:
        preceding = prompt[max(0, pos - 100):pos].lower()
        if any(kw in preceding for kw in OUT_OF_SCOPE_KEYWORDS):
            return True
    return False


def parse_scope_heuristics(
    prompt: str,
    candidate_targets: list[str] | None = None,
) -> dict[str, Any]:
    """Deterministic rule-based scope classifier separating in-scope vs out-of-scope targets."""
    candidates = list(candidate_targets or [])
    for t in _extract_all_candidates(prompt):
        if t not in candidates:
            candidates.append(t)

    in_scope: list[str] = []
    out_of_scope: list[str] = []
    clauses = re.split(
        r"\n+|\.\s+|\;\s+|\bbut\b|\bhowever\b|\bexcept\b",
        prompt,
        flags=re.IGNORECASE,
    )

    for candidate in candidates:
        if _is_candidate_excluded(candidate, prompt, clauses):
            if candidate not in out_of_scope:
                out_of_scope.append(candidate)
        elif candidate not in in_scope:
            in_scope.append(candidate)

    final_in_scope = [t for t in in_scope if t not in out_of_scope]
    hunt_sec = extract_duration_from_instructions(prompt)

    return {
        "in_scope_targets": final_in_scope,
        "out_of_scope_targets": out_of_scope,
        "clean_instruction": prompt.strip(),
        "hunt_duration_seconds": hunt_sec,
    }


def _extract_text_from_response(response: Any) -> str:
    parts: list[str] = []
    output_items = getattr(response, "output", []) or []
    for item in output_items:
        content = getattr(item, "content", None)
        if isinstance(content, list):
            for chunk in content:
                text = getattr(chunk, "text", None)
                if text:
                    parts.append(str(text))
                elif isinstance(chunk, dict) and "text" in chunk:
                    parts.append(str(chunk["text"]))
        elif isinstance(content, str):
            parts.append(content)
    return "".join(parts).strip()


async def resolve_scope_and_targets_with_llm(
    prompt: str,
    candidate_targets: list[str] | None = None,
    model_name: str | None = None,
    *,
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Use configured LLM to classify in-scope targets vs out-of-scope exclusions."""
    settings = load_settings()
    resolved_model = (model_name or settings.llm.model or "").strip()
    heuristic_result = parse_scope_heuristics(prompt, candidate_targets)

    if not resolved_model:
        return heuristic_result

    system_instructions = (
        "You are an expert cybersecurity scope and target analyzer for an "
        "authorized pentest tool.\n"
        "Analyze the user's prompt and candidate targets to determine the exact attack scope.\n\n"
        "RULES:\n"
        "1. 'in_scope_targets': ONLY URLs, domains, hostnames, IPs, or local code directories that "
        "the user explicitly wants to scan or test.\n"
        "2. 'out_of_scope_targets': ANY URLs, domains, hostnames, or endpoints that the user "
        "explicitly excludes, forbids, or marks as out-of-scope, avoid, do-not-touch, or skip.\n"
        "3. ZERO FALSE IN-SCOPE: NEVER put an out-of-scope target into 'in_scope_targets'.\n"
        "4. 'clean_instruction': Testing instructions with explicit out-of-scope warnings noted.\n"
        "5. 'hunt_duration_seconds': Integer seconds if the prompt specifies duration, or null.\n\n"
        "OUTPUT FORMAT: Return pure JSON ONLY matching:\n"
        '{"in_scope_targets": ["string"], "out_of_scope_targets": ["string"], '
        '"clean_instruction": "string", "hunt_duration_seconds": integer or null}'
    )

    user_msg = (
        f"Candidate target tokens detected: {json.dumps(candidate_targets or [])}\n"
        f'User prompt and instructions:\n"""{prompt}"""\n\n'
        "Analyze the scope and return the JSON object."
    )

    try:
        configure_sdk_model_defaults(settings)
        model = MetisProvider().get_model(resolved_model)
        request_settings = make_model_settings(
            None,
            model_name=resolved_model,
            request_timeout=int(timeout),
            prompt_cache=False,
            extra_headers=settings.llm.extra_headers,
            extra_body=settings.llm.extra_body,
            has_tools=False,
        )

        response = await asyncio.wait_for(
            model.get_response(
                system_instructions=system_instructions,
                input=user_msg,
                model_settings=request_settings,
                tools=[],
                output_schema=None,
                handoffs=[],
                tracing=ModelTracing.DISABLED,
                previous_response_id=None,
                conversation_id=None,
                prompt=None,
            ),
            timeout=timeout,
        )

        raw_text = _extract_text_from_response(response)
        if not raw_text:
            return heuristic_result

        clean_json = raw_text
        if "```" in clean_json:
            matches = re.findall(r"```(?:json)?\s*([\s\S]*?)\s*```", clean_json)
            if matches:
                clean_json = matches[0]

        parsed = json.loads(clean_json)
        if not isinstance(parsed, dict):
            return heuristic_result

        in_scope = [str(t).strip() for t in parsed.get("in_scope_targets", []) if str(t).strip()]
        out_of_scope = [
            str(t).strip() for t in parsed.get("out_of_scope_targets", []) if str(t).strip()
        ]
        in_scope_final = [t for t in in_scope if t not in out_of_scope]

        hunt_sec = parsed.get("hunt_duration_seconds")
        if hunt_sec is not None:
            try:
                hunt_sec = float(hunt_sec)
            except (ValueError, TypeError):
                hunt_sec = heuristic_result.get("hunt_duration_seconds")
        else:
            hunt_sec = heuristic_result.get("hunt_duration_seconds")

        clean_inst = str(parsed.get("clean_instruction") or prompt).strip()

        logger.info(
            "LLM scope resolution: in_scope=%s, out_of_scope=%s, duration=%s",
            in_scope_final,
            out_of_scope,
            hunt_sec,
        )

    except Exception as exc:  # noqa: BLE001
        logger.debug("LLM scope resolution failed; using heuristics: %s", exc)
        return heuristic_result
    else:
        return {
            "in_scope_targets": in_scope_final,
            "out_of_scope_targets": out_of_scope,
            "clean_instruction": clean_inst,
            "hunt_duration_seconds": hunt_sec,
        }
