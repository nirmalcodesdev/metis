"""Jinja-based system-prompt renderer."""

from __future__ import annotations

import logging
import os
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from metis.skills import get_available_skills, load_skills, skill_search_dirs
from metis.skills.applicability import evaluate_scan_applicability
from metis.skills.registry import risk_class_registry
from metis.utils.resource_paths import get_metis_resource_path


logger = logging.getLogger(__name__)


_PROMPT_DIRNAME = "prompts"


def browser_gateway_hint() -> str:
    """How an agent should hand the interactive desktop to the operator.

    Locally the gateway listens on loopback and the URL the tool prints works
    as-is. On a hosted console the container port is unreachable from the
    operator's browser — the console proxies the desktop through an
    authenticated per-run ticket surfaced by the run page's Browser panel, and
    the gateway sets ``METIS_CONSOLE_ORIGIN`` so the prompt can say so instead
    of hardcoding a loopback URL that only the server itself can open.
    """
    origin = (os.environ.get("METIS_CONSOLE_ORIGIN") or "").strip().rstrip("/")
    if origin:
        return (
            f"the interactive desktop surface on the hosted console at {origin} — the "
            "operator opens it through the run page's **Browser** panel, which proxies "
            "the sandbox desktop over an authenticated per-run ticket; the raw gateway "
            "URL returned by the tool is reachable only from the server itself and must "
            "not be handed to the operator"
        )
    return "`http://127.0.0.1:6080/vnc.html?autoconnect=true&resize=scale`"

# Marks where the system prompt is split so the part before it can be cached.
# Removed before the prompt is sent.
CACHE_POINT = "<cache_point>"


def _resolve_skills(
    *,
    requested: list[str] | None,
    scan_mode: str = "deep",
    is_whitebox: bool = False,
    is_root: bool = False,
    is_diff_scoped: bool = False,
) -> list[str]:
    """Build the deduped, ordered skills list for the prompt render.

    Order:

    1. Whatever the caller asked for, in order.
    2. ``scan_modes/<mode>`` (always), plus ``scan_modes/diff`` when the
       run is scoped to a change set — diff scope overlays the depth
       mode rather than replacing it.
    3. ``tooling/agent_browser`` (always — every agent has shell + the
       agent-browser CLI).
    4. ``tooling/python`` (always — Python runs through ``exec_command``;
       sandbox scripts can import ``caido_api`` for Caido automation).
    5. ``analysis/counterevidence`` and ``analysis/severity_calibration``
       (always — closure discipline and severity rubric apply to every
       agent that can open or close a candidate, or file a report).
    6. ``coordination/root_agent`` for the root agent only — orchestration
       guidance for delegating to specialist subagents.
    7. Whitebox-specific skills if applicable, including
       ``analysis/fix_verification`` (only whitebox agents can attach an
       applyable ``fix_after``) and ``analysis/source_aware_discovery``.
    """
    ordered: list[str] = list(requested or [])
    ordered.append(f"scan_modes/{scan_mode}")
    if is_diff_scoped:
        ordered.append("scan_modes/diff")
    ordered.append("tooling/agent_browser")
    ordered.append("tooling/python")
    ordered.append("analysis/counterevidence")
    ordered.append("analysis/severity_calibration")
    if is_root:
        ordered.append("coordination/root_agent")
    if is_whitebox:
        ordered.append("coordination/source_aware_whitebox")
        ordered.append("custom/source_aware_sast")
        ordered.append("analysis/source_aware_discovery")
        ordered.append("analysis/fix_verification")

    deduped: list[str] = []
    seen: set[str] = set()
    for skill in ordered:
        if skill and skill not in seen:
            deduped.append(skill)
            seen.add(skill)
    return deduped


def _risk_catalog_for_prompt() -> dict[str, dict[str, str]] | None:
    """Skill name -> prompt-facing registry facts (tier + trigger summary).

    ``None`` when the registry cannot be built: catalog failure degrades to the
    plain skill list instead of breaking prompt rendering.
    """
    try:
        registry = risk_class_registry()
    except Exception:  # noqa: BLE001
        logger.debug("risk catalog unavailable for prompt", exc_info=True)
        return None
    return {
        spec.skill: {
            "tier": spec.tier,
            "display_name": spec.display_name,
            "triggers": ", ".join(spec.triggers[:8]),
        }
        for spec in registry.values()
    }


def _applicable_classes_for_prompt() -> list[dict[str, str]] | None:
    """Applicable risk classes for this render (core first, then conditionals).

    Recomputed on every agent spawn so late recon discoveries (a CDN note, a
    JWT in the threat model) promote their classes while the scan runs.
    """
    try:
        applicable = evaluate_scan_applicability()
        registry = risk_class_registry()
    except Exception:  # noqa: BLE001
        logger.debug("applicable risk classes unavailable for prompt", exc_info=True)
        return None
    ordered: list[dict[str, str]] = []
    for spec in sorted(
        registry.values(),
        key=lambda s: (0 if s.tier == "core" else 1, s.display_name),
    ):
        reason = applicable.get(spec.key)
        if reason is None:
            continue
        ordered.append(
            {
                "key": spec.key,
                "skill": spec.skill,
                "display_name": spec.display_name,
                "tier": spec.tier,
                "reason": reason,
                "closure": spec.closure,
                "requires": "; ".join(spec.requires),
            }
        )
    return ordered


def render_system_prompt(
    *,
    skills: list[str] | None = None,
    scan_mode: str = "deep",
    is_whitebox: bool = False,
    is_root: bool = False,
    is_diff_scoped: bool = False,
    interactive: bool = False,
    system_prompt_context: dict[str, Any] | None = None,
    include_scope: bool = True,
    supports_images: bool = True,
    report_tool: str = "create_vulnerability_report",
) -> str:
    """Render the system prompt. Returns empty string on template failure.

    The per-run scope (targets, MCP connections) goes last so the rest of the
    prompt is an identical prefix across runs and can be served from cache.
    """
    try:
        prompt_dir = get_metis_resource_path("agents", _PROMPT_DIRNAME)
        loader_dirs = [prompt_dir, *skill_search_dirs()]
        env = Environment(
            loader=FileSystemLoader(loader_dirs),
            autoescape=select_autoescape(
                enabled_extensions=(),
                default_for_string=False,
            ),
        )

        shared = {
            name.split("/")[-1]
            for name in _resolve_skills(
                requested=None,
                scan_mode=scan_mode,
                is_whitebox=is_whitebox,
                is_root=is_root,
                is_diff_scoped=is_diff_scoped,
            )
        }
        skills_to_load = _resolve_skills(
            requested=skills,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_root=is_root,
            is_diff_scoped=is_diff_scoped,
        )
        skill_content = load_skills(skills_to_load, supports_images=supports_images)
        env.globals["get_skill"] = lambda name: skill_content.get(name, "")

        # Skills every agent of this kind loads come first, so siblings share them
        # as a cached prefix; the ones the caller asked for vary and go after.
        rendered = env.get_template("system_prompt.jinja").render(
            shared_skill_names=[name for name in skill_content if name in shared],
            requested_skill_names=[name for name in skill_content if name not in shared],
            available_skills=get_available_skills(),
            risk_catalog=_risk_catalog_for_prompt(),
            applicable_classes=_applicable_classes_for_prompt(),
            interactive=interactive,
            is_root=is_root,
            system_prompt_context=system_prompt_context or {},
            include_scope=include_scope,
            report_tool=report_tool,
            browser_gateway_hint=browser_gateway_hint(),
            **skill_content,
        )
    except Exception:
        logger.exception("render_system_prompt failed; returning empty prompt")
        return ""
    else:
        logger.debug(
            "render_system_prompt: scan_mode=%s root=%s whitebox=%s skills=%d prompt_len=%d",
            scan_mode,
            is_root,
            is_whitebox,
            len(skill_content),
            len(rendered),
        )
        return str(rendered)


def render_scope_prompt(system_prompt_context: dict[str, Any] | None) -> str:
    """Render only the per-run scope block that ends the system prompt."""
    prompt_dir = get_metis_resource_path("agents", _PROMPT_DIRNAME)
    env = Environment(
        loader=FileSystemLoader(prompt_dir),
        autoescape=select_autoescape(enabled_extensions=(), default_for_string=False),
    )
    rendered = env.get_template("scope.jinja").render(
        system_prompt_context=system_prompt_context or {},
    )
    return str(rendered).strip()
