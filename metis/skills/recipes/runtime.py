"""Recipe runtime: turns recipe documents into enforced behavior (§4.6).

Around each recipe sits a small runtime — ``where``, the hypothesis ledger and
the differ. This module is that runtime:

- Per-class stage state: which stages reached, what observations exist, what
  the current stage is — persisted to ``{state_dir}/recipes.json`` so resume
  keeps recipe progress.
- ``record_recipe_observation`` evaluates the stage's gate against runtime
  state (never prose), auto-branches, runs the declared ``on_fail`` action,
  and at ``capture`` emits the primitive — with capabilities declared by the
  recipe, not typed by the agent (§3.3) — into the chain engine's blackboard.
- Hypothesis-first (law 2): every ``where`` row is a hypothesis; a probe
  result recorded without a hypothesis behind it is refused — or counted in
  shadow mode, until enforcement is switched on.
- A kill ends a line; a positive freezes new surface for the class until it
  is proven or the freeze expires (§4.6).
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents import function_tool

from metis.skills.recipes.gates import evaluate_gate
from metis.skills.recipes.schema import Recipe, Stage, get_recipe, load_recipes
from metis.skills.recipes.tables import (
    DEFAULT_SLICE,
    MAX_TABLE_ROWS,
    table_slice_for,
)


logger = logging.getLogger(__name__)

#: When true, probes without a backing hypothesis are refused outright;
#: default is shadow mode — count what would have been refused (§4.6).
_ENFORCE_ENV = "METIS_PROBE_GATE_ENFORCE"

VALID_OBSERVATION_VALUE_TYPES = (str, int, float, bool, list, dict, type(None))

_recipes_state: dict[str, dict[str, Any]] = {}
_probe_gate_state: dict[str, Any] = {
    "enforced": False,
    "backed": 0,
    "would_refuse": 0,
    "refused": 0,
}
_recipes_lock = threading.RLock()
_recipes_path: Path | None = None


def probe_gate_enforced() -> bool:
    return os.getenv(_ENFORCE_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def clear_recipes() -> None:
    with _recipes_lock:
        _recipes_state.clear()
        _probe_gate_state.update({"backed": 0, "would_refuse": 0, "refused": 0})


def hydrate_recipes_from_disk(state_dir: Path) -> None:
    """Point the recipe runtime at ``state_dir/recipes.json`` and load progress."""
    global _recipes_path  # noqa: PLW0603
    _recipes_path = state_dir / "recipes.json"
    with _recipes_lock:
        _recipes_state.clear()
        if not _recipes_path.exists():
            return
        try:
            data = json.loads(_recipes_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception("recipes.json at %s is unreadable; starting empty", _recipes_path)
            return
        if isinstance(data, dict):
            classes = data.get("classes", data)
            if isinstance(classes, dict):
                _recipes_state.update(
                    {k: v for k, v in classes.items() if isinstance(k, str) and isinstance(v, dict)}
                )
            probe = data.get("probe_gate")
            if isinstance(probe, dict):
                for key in ("backed", "would_refuse", "refused"):
                    if isinstance(probe.get(key), int):
                        _probe_gate_state[key] = probe[key]
        logger.info(
            "recipe state hydrated from %s (%d class(es))", _recipes_path, len(_recipes_state)
        )


def _persist_locked() -> None:
    path = _recipes_path
    if path is None:
        return
    try:
        payload = json.dumps(
            {
                "classes": _recipes_state,
                "probe_gate": {
                    "enforced": _probe_gate_state["enforced"],
                    "backed": _probe_gate_state["backed"],
                    "would_refuse": _probe_gate_state["would_refuse"],
                    "refused": _probe_gate_state["refused"],
                },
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
        logger.exception("recipes persist to %s failed", path)


def get_recipes_snapshot() -> dict[str, Any]:
    with _recipes_lock:
        return {
            "classes": {k: dict(v) for k, v in _recipes_state.items()},
            "probe_gate": dict(_probe_gate_state),
        }


def restore_recipes_snapshot(snapshot: dict[str, Any] | None) -> None:
    with _recipes_lock:
        _recipes_state.clear()
        if snapshot and isinstance(snapshot, dict):
            classes = snapshot.get("classes", {})
            if isinstance(classes, dict):
                _recipes_state.update(
                    {k: v for k, v in classes.items() if isinstance(k, str) and isinstance(v, dict)}
                )
            probe = snapshot.get("probe_gate")
            if isinstance(probe, dict):
                for key in ("backed", "would_refuse", "refused"):
                    if isinstance(probe.get(key), int):
                        _probe_gate_state[key] = probe[key]
        _persist_locked()


def _class_state(cls: str) -> dict[str, Any]:
    return _recipes_state.setdefault(
        cls,
        {
            "current_stage": "surface",
            "stage_reached": {},
            "observations": {},
            "kills": [],
            "positives": [],
            "surface_frozen_until": None,
            "on_fail_history": [],
            "updated_at": None,
            #: Per-surface progress: {surface: {...same shape...}}. A gate reads
            #: this bag by default so evidence gathered on one endpoint cannot
            #: satisfy another endpoint's stage.
            "surfaces_state": {},
        },
    )


def _surface_key(surface: str) -> str:
    """Stable bucket key for a surface: URL minus query, lower-cased.

    Query strings vary per probe (`?q=a` / `?q=b`), so keying on the raw URL
    would scatter one endpoint's evidence across dozens of buckets and make
    every gate unsatisfiable. The path is the surface; the parameter is part of
    the observation, not the identity.
    """
    key = " ".join((surface or "").strip().lower().split())
    if not key:
        return "__class__"
    cut = key.find("?")
    if cut > 0:
        key = key[:cut]
    return key.rstrip("/") or key


def _surface_state(cls: str, surface: str) -> dict[str, Any]:
    """The progress record for one surface of one class."""
    state = _class_state(cls)
    buckets = state.setdefault("surfaces_state", {})
    key = _surface_key(surface)
    return buckets.setdefault(
        key,
        {
            "current_stage": "surface",
            "stage_reached": {},
            "observations": {},
            "kills": [],
            "positives": [],
            "on_fail_history": [],
            "updated_at": None,
        },
    )


def _merge_observations(base: dict[str, Any], incoming: dict[str, Any]) -> None:
    for key, value in incoming.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge_observations(base[key], value)
        else:
            base[key] = value


def _hypothesis_exists(surface: str, cls: str) -> bool:
    """Law 2: is there a hypothesis keyed to this surface and class?"""
    try:
        from metis.tools.hypotheses.tools import _hypotheses_lock, _hypotheses_storage
    except ImportError:
        return True  # ledger unavailable — fail open (the gate logs instead)
    from metis.skills.registry import risk_class_registry

    registry = risk_class_registry()
    spec = registry.get(cls)
    surface_clean = " ".join((surface or "").lower().split())
    with _hypotheses_lock:
        for hyp in _hypotheses_storage.values():
            hyp_surface = " ".join(str(hyp.get("surface") or "").lower().split())
            if surface_clean and surface_clean and surface_clean in hyp_surface:
                if spec is None:
                    return True
                corpus = " ".join(
                    str(hyp.get(field) or "").lower()
                    for field in ("title", "cwe", "preconditions", "falsification_test")
                )
                for keyword in spec.keywords:
                    if keyword and keyword.lower() in corpus:
                        return True
                return any(cwe_num and cwe_num in corpus for cwe_num in spec.cwe_numbers)
    return False


def seed_where_hypotheses(cls: str, surface: str) -> list[str]:
    """Seed one hypothesis per ``where`` row matched to a surface (law 2).

    Hypotheses are keyed by surface, class and mistake — parallel agents share
    one line instead of opening five.
    """
    recipe = get_recipe(cls)
    if recipe is None or not surface.strip():
        return []
    from metis.tools.hypotheses.tools import seed_hypothesis_from_preflight

    seeded: list[str] = []
    for row in recipe.where:
        title = f"[{recipe.cls}] {row.mistake}"
        hyp_id = seed_hypothesis_from_preflight(
            title=title,
            surface=surface,
            cwe=recipe.cwe or "UNSPECIFIED",
            falsification_test=row.probe,
            priority_score=70,
            preconditions=row.situation,
        )
        if hyp_id:
            # Attach the kill row: closing this line as ruled_out must then name
            # the mechanism (see metis.skills.recipes.closure).
            _attach_kill_row(hyp_id, recipe.cls, row)
            seeded.append(hyp_id)
    return seeded


def _attach_kill_row(hyp_id: str, cls: str, row: Any) -> None:
    """Store the row's kill control and probe on the hypothesis record."""
    try:
        from metis.tools.hypotheses.tools import _hypotheses_lock, _hypotheses_storage
    except ImportError:
        return
    kill = row.kill
    payload = {
        "class": cls,
        "situation": row.situation,
        "mistake": row.mistake,
        "probe": row.probe,
        "kill": kill.to_dict() if hasattr(kill, "to_dict") else {"observation": str(kill)},
    }
    with _hypotheses_lock:
        record = _hypotheses_storage.get(hyp_id)
        if record is not None:
            record["seed_row"] = payload


def register_probe(surface: str, cls: str, *, hypothesis_id: str | None = None) -> dict[str, Any]:
    """The gate where every test probe passes (§4.6).

    Covers test probes only — navigation, login and recon are not probes and
    never reach this gate. Backed probes pass; unbacked probes are refused in
    enforce mode and counted in shadow mode.
    """
    enforced = probe_gate_enforced()
    backed = bool(hypothesis_id) or _hypothesis_exists(surface, cls)
    with _recipes_lock:
        if backed:
            _probe_gate_state["backed"] += 1
            verdict = "allowed"
        elif enforced:
            _probe_gate_state["refused"] += 1
            verdict = "refused"
        else:
            _probe_gate_state["would_refuse"] += 1
            verdict = "shadow_would_refuse"
        _persist_locked()
    result = {
        "verdict": verdict,
        "backed": backed,
        "enforced": enforced,
        "surface": surface,
        "class": cls,
        "shadow_counts": {
            "backed": _probe_gate_state["backed"],
            "would_refuse": _probe_gate_state["would_refuse"],
            "refused": _probe_gate_state["refused"],
        },
    }
    if verdict != "allowed":
        result["guidance"] = (
            "Hypothesis-first (law 2): every test probe needs a stated expectation. "
            "Call get_recipe_playbook to see this class's where rows and record a "
            "hypothesis (create_hypothesis) for this surface before probing — "
            "an unusual hypothesis is welcome, a probe with none is not."
        )
    return result


def _evaluate_stage_gate(recipe: Recipe, stage: Stage, state: dict[str, Any]) -> dict[str, Any]:
    observations = state.get("observations", {})
    eval_state = dict(observations)
    try:
        from metis.tools.hypotheses.tools import _hypotheses_lock, _hypotheses_storage

        with _hypotheses_lock:
            hyp_count = len(_hypotheses_storage)
        eval_state.setdefault("hypotheses", {"count": hyp_count})
    except ImportError:
        eval_state.setdefault("hypotheses", {"count": 0})
    gate_passed = evaluate_gate(stage.gate.require, eval_state)
    branch_taken: str | None = None
    if gate_passed:
        for branch in stage.branches:
            try:
                if evaluate_gate(branch.when, eval_state):
                    branch_taken = branch.goto
                    break
            except Exception:
                logger.exception("branch evaluation failed for %s/%s", recipe.cls, stage.id)
    return {"gate_passed": gate_passed, "branch_taken": branch_taken, "eval_state": eval_state}


def record_observation(  # noqa: PLR0912, PLR0915 - one linear procedure, split hurts readability
    cls: str,
    stage_id: str,
    observations: dict[str, Any],
    *,
    surface: str = "",
    hypothesis_id: str | None = None,
) -> dict[str, Any]:
    """Record stage observations, evaluate the gate, advance or act on_fail."""
    recipe = get_recipe(cls)
    if recipe is None:
        return {
            "success": False,
            "error": (
                f"No recipe for class '{cls}'. "
                f"Classes with recipes: {', '.join(sorted(load_recipes()))}"
            ),
        }
    stage = recipe.stage(stage_id)
    if stage is None:
        return {
            "success": False,
            "error": (
                f"Stage '{stage_id}' is not in recipe '{cls}'. "
                f"Stages: {', '.join(recipe.stage_ids())}"
            ),
        }
    observations = dict(observations) if isinstance(observations, dict) else {}

    # Law 2 enforcement: probe results without a hypothesis are refused (or
    # counted in shadow mode). Navigation/login/recon never reach this gate.
    if surface and stage_id not in {"surface"}:
        gate_result = register_probe(surface, cls, hypothesis_id=hypothesis_id)
        if gate_result["verdict"] == "refused":
            return {
                "success": False,
                "error": "PROBE_WITHOUT_HYPOTHESIS",
                "guidance": gate_result["guidance"],
                "probe_gate": gate_result,
            }

    with _recipes_lock:
        class_state = _class_state(recipe.cls)
        now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        class_state["updated_at"] = now
        if surface:
            surfaces = class_state.setdefault("surfaces", [])
            if surface not in surfaces:
                surfaces.append(surface)

        # Two bags, and which one a gate reads is a property of the stage:
        # a role matrix or an ID-shape sweep spans routes and needs the class
        # aggregate, while a probe stage must only see its own surface. Reading
        # the aggregate everywhere let endpoint A's `forged_accepted` satisfy
        # endpoint B's gate, so B captured A's finding under B's URL.
        surface_state = _surface_state(recipe.cls, surface)
        _merge_observations(class_state["observations"], observations)
        _merge_observations(surface_state["observations"], observations)
        surface_state["updated_at"] = now
        scoped_state = class_state if stage.scope == "class" else surface_state

        verdict = _evaluate_stage_gate(recipe, stage, scoped_state)
        gate_passed = verdict["gate_passed"]
        response: dict[str, Any] = {
            "success": True,
            "class": recipe.cls,
            "stage": stage.id,
            "scope": stage.scope,
            "surface": surface,
            "gate": stage.gate.require,
            "gate_passed": gate_passed,
        }

        if gate_passed:
            if stage.id not in surface_state["stage_reached"]:
                surface_state["stage_reached"][stage.id] = {
                    "reached_at": now,
                    "surface": surface,
                }
            class_state["stage_reached"].setdefault(
                stage.id, {"reached_at": now, "surface": surface}
            )
            if stage.id == "surface" and surface:
                seeded = seed_where_hypotheses(recipe.cls, surface)
                if seeded:
                    response["hypotheses_seeded"] = seeded

            if stage.id == "capture":
                # Capture reads the surface bag: the binding that proves this
                # finding must be the binding recorded for this endpoint.
                emitted = _emit_capture_primitive(recipe, surface_state, surface)
                response["primitive_emitted"] = emitted
                _persist_locked()
                return response

            if verdict["branch_taken"]:
                target = verdict["branch_taken"]
                surface_state["current_stage"] = target
                response["branch_taken"] = target
                response["next_stage"] = target
            else:
                next_stage = _next_stage(recipe, stage.id)
                surface_state["current_stage"] = next_stage
                response["next_stage"] = next_stage
            class_state["current_stage"] = surface_state["current_stage"]
            # A positive freezes new surface for the class until proven.
            entry = {"stage": stage.id, "surface": surface, "at": now}
            surface_state["positives"].append(entry)
            class_state["positives"].append(entry)
        else:
            surface_state["on_fail_history"].append({"stage": stage.id, "at": now})
            class_state["on_fail_history"].append({"stage": stage.id, "at": now})
            response["on_fail"] = stage.on_fail
            response["guidance"] = _on_fail_guidance(stage.on_fail, stage)
        _persist_locked()

    response["current_stage"] = surface_state.get("current_stage")
    response["stage_reached"] = sorted(surface_state.get("stage_reached", {}).keys())
    return response


def _next_stage(recipe: Recipe, stage_id: str) -> str:
    ids = recipe.stage_ids()
    try:
        idx = ids.index(stage_id)
    except ValueError:
        return ids[-1]
    return ids[min(idx + 1, len(ids) - 1)]


def _on_fail_guidance(action: str, _stage: Stage) -> str:
    guidance = {
        "STOP_AND_RECORD_NO_SURFACE": (
            "No surface matched this class's where rows. Record coverage "
            "(record_coverage outcome='no_issue_found') naming the class — do not "
            "probe blind."
        ),
        "RECORD_INCONCLUSIVE": (
            "The fingerprint is incomplete: the result is inconclusive, not negative. "
            "Record it (update_hypothesis status='open_proof_gap') and move on."
        ),
        "DEMOTE_TO_SUSPECTED_NOT_FILED": (
            "No proof artifact — the candidate is suspected, not confirmed. Do not "
            "file; keep the evidence with the hypothesis."
        ),
        "RECORD_AS_NOTE": (
            "Record the observation as a note or intel primitive — without a binding "
            "it cannot contribute to a chain."
        ),
        "FILE_AT_EXECUTION_ONLY": (
            "Execution proven but no impact step — file at execution-only severity "
            "and state what one more hop would prove."
        ),
        "next_ladder_rung": "Advance to the next rung of the ladder table — cheapest first.",
        "next_channel_rung": "Advance to the next detection channel — cheapest first.",
        "next_branch": "Take the next branch-table row for this situation.",
        "back_to_fingerprint": (
            "Re-fingerprint: the branch you took does not fit the observed defense."
        ),
        "broaden_surface": (
            "Widen the surface search - the situation was not matched where you looked."
        ),
        "narrow_to_route": "Narrow to the specific route the situation names.",
        "switch_principal": "Repeat the probe as the second principal (law 3) before concluding.",
    }
    return guidance.get(
        action,
        f"Gate failed — apply the recipe's on_fail action: {action}.",
    )


def _emit_capture_primitive(recipe: Recipe, state: dict[str, Any], surface: str) -> dict[str, Any]:
    """Capture hands the capability to the chain engine (§5)."""
    from metis.tools.primitives.tools import add_primitive

    emits = recipe.capture_stage.emits_primitive if recipe.capture_stage else {}
    observations = state.get("observations", {})
    binding = observations.get("binding")
    if not isinstance(binding, dict) and isinstance(binding, str):
        try:
            binding = json.loads(binding)
        except (json.JSONDecodeError, TypeError):
            binding = None
    second_order = observations.get("second_order")
    answered = bool(isinstance(second_order, dict) and second_order.get("answered"))
    kind = (
        str(emits.get("kind") or observations.get("primitive_kind") or recipe.cls).strip().lower()
    )
    value = str(observations.get("value") or (binding or {}).get("url") or surface or recipe.cls)
    hints = emits.get("next_hop_hints") or []
    hint_text = " ".join(str(h) for h in hints)
    description_parts = [
        str(observations.get("description") or f"Captured by {recipe.cls} recipe at {surface}"),
    ]
    if hints:
        description_parts.append(f"next-hop hints: {hint_text}")
    result = add_primitive(
        primitive_type=kind,
        value=value,
        source_surface=surface or value,
        description=". ".join(description_parts),
        produces=_as_caps(emits.get("capabilities_produced")),
        binding=binding,
        oracle=observations.get("oracle"),
        cost_profile=recipe.cost_profile,
        auth_principal=(binding or {}).get("auth_principal") if isinstance(binding, dict) else None,
    )
    return {
        "success": bool(result.get("success")),
        "primitive_id": result.get("primitive_id"),
        "second_order_answered": answered,
        "capabilities": _as_caps(emits.get("capabilities_produced")),
        "next_hop_hints": hints,
        "chain_guidance": (
            "Call synthesize_attack_chains to plan what this capability unlocks — "
            "the planner searches backwards from the impact objectives."
            if result.get("success")
            else result.get("error")
        ),
    }


def _as_caps(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if str(v).strip()]
    return []


def collect_recipe_metrics() -> dict[str, Any]:
    """Recipe metrics for run.json (§7.2): stage coverage + probe discipline."""
    status = recipe_runtime_status()
    classes = status.get("classes", {})
    capture_reached = sum(1 for c in classes.values() if c.get("capture_reached"))
    try:
        from metis.tools.hypotheses.tools import _hypotheses_lock, _hypotheses_storage

        with _hypotheses_lock:
            hypotheses = len(_hypotheses_storage)
    except ImportError:
        hypotheses = 0
    probe_gate = status.get("probe_gate", {})
    probe_events = (
        probe_gate.get("backed", 0)
        + probe_gate.get("would_refuse", 0)
        + probe_gate.get("refused", 0)
    )
    return {
        "classes_with_recipe": len(classes),
        "classes_capture_reached": capture_reached,
        "classes_in_progress": sum(
            1 for c in classes.values() if c.get("stages_reached") and not c.get("capture_reached")
        ),
        "hypotheses_total": hypotheses,
        "probe_events": probe_events,
        "probes_backed": probe_gate.get("backed", 0),
        "probes_would_refuse": probe_gate.get("would_refuse", 0),
        "probes_refused": probe_gate.get("refused", 0),
        "probes_per_hypothesis": round(probe_events / hypotheses, 2) if hypotheses else None,
        "probe_gate_enforced": probe_gate.get("enforced", False),
    }


def recipe_runtime_status() -> dict[str, Any]:
    """Per-class status for the finish gate and run metrics (§7.1)."""
    recipes = load_recipes()
    with _recipes_lock:
        classes: dict[str, Any] = {}
        for cls, recipe in recipes.items():
            state = _recipes_state.get(cls) or {}
            reached = sorted((state.get("stage_reached") or {}).keys())
            classes[cls] = {
                "archetype": recipe.archetype,
                "current_stage": state.get("current_stage") or "surface",
                "stages_total": len(recipe.stages),
                "stages_reached": reached,
                "capture_reached": "capture" in reached,
                "on_fail_count": len(state.get("on_fail_history") or []),
                "kills": len(state.get("kills") or []),
                "positives": len(state.get("positives") or []),
                "surfaces": state.get("surfaces") or [],
                "decisive_failures": [
                    entry
                    for entry in (state.get("on_fail_history") or [])
                    if entry.get("stage") in {"surface"}
                ]
                and any(
                    entry.get("stage") == "surface"
                    and entry.get("action") == "STOP_AND_RECORD_NO_SURFACE"
                    for entry in (state.get("on_fail_history") or [])
                ),
            }
        return {
            "classes": classes,
            "probe_gate": {
                "enforced": bool(_probe_gate_state["enforced"] or probe_gate_enforced()),
                "backed": _probe_gate_state["backed"],
                "would_refuse": _probe_gate_state["would_refuse"],
                "refused": _probe_gate_state["refused"],
            },
        }


# ------------------------------------------------------------------- tools


def _where_row_payload(row: Any) -> dict[str, Any]:
    """One where-row as JSON: the kill control is expanded, not stringified."""
    kill = row.kill
    return {
        "situation": row.situation,
        "mistake": row.mistake,
        "probe": row.probe,
        "kill": kill.to_dict() if hasattr(kill, "to_dict") else {"observation": str(kill)},
        "kill_summary": kill.summary() if hasattr(kill, "summary") else str(kill),
        "classes": list(row.classes),
    }


def recipe_playbook(
    class_name: str,
    *,
    table_limit: int | None = None,
    table_offset: int = 0,
) -> dict[str, Any]:
    """Raw playbook payload served by the ``get_recipe_playbook`` tool."""
    recipe = get_recipe(class_name)
    if recipe is None:
        return {
            "success": False,
            "error": f"No recipe for class '{class_name}'.",
            "available_classes": sorted(load_recipes()),
        }
    with _recipes_lock:
        state = _recipes_state.get(recipe.cls) or {}
        current = state.get("current_stage") or "surface"
        reached = sorted((state.get("stage_reached") or {}).keys())
        observations = state.get("observations") or {}
    stage = recipe.stage(current) or recipe.stages[0]

    payload: dict[str, Any] = {
        "success": True,
        "class": recipe.cls,
        "archetype": recipe.archetype,
        "display_name": recipe.display_name,
        "principals": list(recipe.principals),
        "cost_profile": recipe.cost_profile,
        "where": [_where_row_payload(row) for row in recipe.where],
        "stage_order": list(recipe.stage_ids()),
        "stages_completed": reached,
        "current_stage": {
            "id": stage.id,
            "scope": stage.scope,
            "gate": stage.gate.require,
            "on_fail": stage.on_fail,
            "branches": [{"when": b.when, "goto": b.goto} for b in stage.branches],
            "probes": stage.probes,
            "classify_each": list(stage.classify_each),
            "mode": list(stage.mode),
            "ladder": list(stage.ladder),
            "table_ref": stage.table_ref,
            "reference_sections": _reference_sections(recipe, stage),
        },
        "observations_so_far": observations,
    }
    if stage.table_ref:
        # The stage names a decision table; serve its rows or say it is missing.
        # A pointer without rows is the failure this whole layer exists to stop:
        # the agent is told a table exists, receives a filename, and stalls.
        payload["current_stage"]["table"] = table_slice_for(
            stage.table_ref,
            observations=observations,
            limit=table_limit if table_limit and table_limit > 0 else DEFAULT_SLICE,
            offset=max(0, table_offset),
        )
    if stage.id == "capture":
        payload["current_stage"]["emits_primitive"] = stage.emits_primitive
        payload["current_stage"]["second_order"] = stage.second_order
    return payload


@function_tool(strict_mode=False)
def get_recipe_playbook(class_name: str, max_rows: int = 0, row_offset: int = 0) -> str:
    """Get the gated recipe playbook for a vulnerability class (§4.7, sliced).

    Returns the class's recipe: its where rows (where this class hides, the
    mistake each situation attracts, the one probe that exposes it, and the
    signal that kills it), the CURRENT stage with its machine-checkable gate,
    the branch table, and only the reference sections this stage points to —
    never the whole playbook. Work the current stage, record its observations
    via record_recipe_observation, and the runtime advances or tells you the
    on_fail action.

    A stage's decision table is a ladder, not a page. The payload reports
    ``rows_total``, ``rows_served``, ``has_more`` and ``next_offset``; when
    ``has_more`` is true the rest of the ladder is one call away. Do not
    conclude a stage from a truncated slice — a rung you never saw is a rung
    you never tried.

    Args:
        class_name: Vulnerability class (e.g. ``xss``, ``idor``, ``ssrf``).
        max_rows: Rows of the stage's table to return. 0 (default) = 8; hard
            maximum 50. Ask for more only when the payload says ``has_more``.
        row_offset: Where to start in the table's ranked order (promoted rows
            first, then the author's ladder). Pass the payload's
            ``next_offset`` to continue.
    """
    limit = DEFAULT_SLICE if max_rows <= 0 else min(int(max_rows), MAX_TABLE_ROWS)
    return json.dumps(
        recipe_playbook(class_name, table_limit=limit, table_offset=row_offset),
        default=str,
    )


def _reference_sections(recipe: Recipe, stage: Stage) -> dict[str, str]:
    """§4.7 rule 3: feed the agent only the reference sections this stage uses."""
    if not stage.reference:
        return {}
    try:
        from metis.skills import load_skills

        bodies = load_skills([recipe.skill])
    except Exception:  # noqa: BLE001
        return {}
    content = bodies.get(recipe.skill) or bodies.get(f"vulnerabilities/{recipe.skill}") or ""
    if not content:
        return {}
    sections: dict[str, str] = {}
    lines = content.splitlines()
    for heading in stage.reference:
        needle = heading.strip().lower()
        start = None
        for i, line in enumerate(lines):
            if line.strip().startswith("#") and needle in line.strip().lower():
                start = i
                break
        if start is None:
            continue
        level = len(lines[start]) - len(lines[start].lstrip("#"))
        end = len(lines)
        for j in range(start + 1, len(lines)):
            line = lines[j]
            if line.strip().startswith("#"):
                level_j = len(line) - len(line.lstrip("#"))
                if 0 < level_j <= level:
                    end = j
                    break
        sections[heading] = "\n".join(lines[start:end]).strip()
    return sections


@function_tool(strict_mode=False)
def record_recipe_observation(
    class_name: str,
    stage: str,
    observations: dict[str, Any] | str,
    surface: str = "",
    hypothesis_id: str = "",
) -> str:
    """Record a recipe stage's observations; the runtime evaluates the gate.

    The recipe's gates are evaluated by the runtime against what you observed —
    never by your prose (§4.6). On a pass, the stage is marked reached and the
    runtime advances (or branches per the branch table). On a fail, the
    recipe's on_fail action comes back with guidance. At ``capture`` the
    primitive is emitted into the chain engine with the capabilities the
    recipe declared — you do not type them.

    Args:
        class_name: Vulnerability class (e.g. ``xss``).
        stage: The recipe stage you worked (see get_recipe_playbook).
        observations: What you observed, as an object using the stage's
            expected keys — e.g. {"profile": {"<": "raw"},
            "encoding_profile": {"complete": true}} or, at capture,
            {"binding": {...}, "second_order": {"answered": true,
            "route": "..."}, "value": "...", "oracle": {...}}.
            A JSON string is also accepted.
        surface: The endpoint/URL/file:line the observations belong to. A
            probe-backed stage without a hypothesis on this surface is
            refused (hypothesis-first, law 2) in enforce mode.
        hypothesis_id: Optional hypothesis id backing this observation.
    """
    try:
        parsed = json.loads(observations) if isinstance(observations, str) else observations
    except json.JSONDecodeError as exc:
        return json.dumps({"success": False, "error": f"observations is not valid JSON: {exc}"})
    result = record_observation(
        class_name,
        stage,
        parsed if isinstance(parsed, dict) else {},
        surface=surface,
        hypothesis_id=hypothesis_id or None,
    )
    return json.dumps(result, default=str)


def _recipe_for_skill(skill_name: str) -> Recipe | None:
    """Resolve the recipe a skill carries, by the skill it declares (not by class)."""
    wanted = _normalize_skill_key(skill_name)
    if not wanted:
        return None
    for recipe in load_recipes().values():
        if _normalize_skill_key(recipe.skill) == wanted:
            return recipe
    return None


def _normalize_skill_key(name: str) -> str:
    """Compare ``mass-assignment``, ``mass_assignment`` and paths alike."""
    last = (name or "").strip().lower().replace("\\", "/").rsplit("/", 1)[-1]
    return last.replace("-", "_")


def recipe_brief_for_skill(skill_name: str) -> str:
    """A 4-line pointer telling the agent its class has a gated recipe.

    Returns "" when the skill carries no recipe, or on any failure: a prompt
    render must never break because the recipe layer is unavailable.
    """
    try:
        recipe = _recipe_for_skill(skill_name)
        if recipe is None:
            return ""
        stages = recipe.stage_ids()
        if not stages:
            return ""
        first = recipe.stages[0]
        gate = first.gate.require if first.gate else ""
        # Current stage reflects progress already made in this run.
        with _recipes_lock:
            state = _recipes_state.get(recipe.cls) or {}
        current = state.get("current_stage") or stages[0]
        lines = [
            "",
            f"### GATED RECIPE — `{recipe.cls}`",
            "",
            f"This class carries a recipe of {len(stages)} stages "
            f'({" → ".join(stages)}). Call `get_recipe_playbook("{recipe.cls}")` '
            "before your first probe and work the current stage.",
            f"Current stage: `{current}`.",
        ]
        if gate:
            lines.append(f"Its gate passes only on observed facts: `{gate}`.")
        lines.extend(
            [
                f'Advance with `record_recipe_observation("{recipe.cls}", "<stage>", '
                "{...})`: the runtime evaluates the gate against what you observed, never "
                "your prose. A failed stage returns the recipe's `on_fail` action — follow it "
                "instead of repeating the probe.",
                "",
            ]
        )
        return "\n".join(lines)
    except Exception:  # noqa: BLE001
        logger.debug("recipe brief unavailable for %s", skill_name, exc_info=True)
        return ""


def augment_skill_bodies(bodies: dict[str, str]) -> dict[str, str]:
    """Append each skill's recipe pointer, leaving skills without one untouched."""
    return {name: body + recipe_brief_for_skill(name) for name, body in bodies.items()}
