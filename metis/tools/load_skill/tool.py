"""``load_skill`` — fetch skill reference material into the conversation."""

from __future__ import annotations

from agents import RunContextWrapper, function_tool

from metis.skills import (
    load_skills,
    normalize_skill_name,
    resolve_related_skills,
    validate_requested_skills,
)
from metis.skills.recipes.runtime import recipe_brief_for_skill


@function_tool(timeout=10)
async def load_skill(ctx: RunContextWrapper, skills: list[str]) -> str:
    """Return the markdown body of one or more skills as reference material.

    Use this when you need exact syntax / workflow / payload guidance
    right before acting on a technology that wasn't preloaded for your
    agent. The skill content lands inline as a tool result — no
    permanent prompt change, just in-conversation reference.

    For permanent skill assignment, pass ``skills=[…]`` to
    ``create_agent`` when spawning a specialist child instead.

    Args:
        skills: List of skill names (e.g. ``["xss", "sql_injection"]``).
            Max 5. Names match the bare files under
            ``metis/skills/<category>/<name>.md``.
    """
    requested = list(skills or [])
    err = validate_requested_skills(requested)
    if err:
        return f"load_skill: {err}"
    normalized = [normalize_skill_name(s) or s for s in requested]
    expanded = resolve_related_skills(normalized, max_skills=3)
    context = ctx.context if isinstance(ctx.context, dict) else {}
    contents = load_skills(expanded, supports_images=context.get("supports_images", True))
    if not contents:
        return "load_skill: no content loaded for requested skills."
    coordinator = context.get("coordinator")
    agent_id = context.get("agent_id")
    if coordinator is not None and isinstance(agent_id, str) and hasattr(coordinator, "metadata"):
        meta = coordinator.metadata.setdefault(agent_id, {})
        existing = list(meta.get("skills") or [])
        for name in contents:
            if name not in existing:
                existing.append(name)
        meta["skills"] = existing
    sections = [
        f"## Skill: {name}\n\n{body}{recipe_brief_for_skill(name)}"
        for name, body in contents.items()
    ]
    return "\n\n---\n\n".join(sections)
