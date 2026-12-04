"""Open-world capability lattice, hop library and objective planner.

The chaining engine's reasoning core (METIS_MASTER_PLAN §3.1-3.2):

- Capabilities are namespaced strings, never a closed enum. A primitive
  declares what it consumes and produces; the implication lattice says what a
  capability *gives you*; the hop library says what *gets you* one.
- ``plan_to_objective`` searches backwards from a goal: objective → gap → what
  produces that capability → which of those is reachable from what we hold.
  Every backward search ends one of three ways: ``reachable`` (dispatch), a
  ``surface_gap`` (a producer Metis never found — feedback for the playbooks),
  or a ``hop_library_gap`` (no producer in the vocabulary at all — the
  engine's fault).

All knowledge lives in versioned data files under ``data/`` so a bad table is
a revert, not a prompt edit.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml


if TYPE_CHECKING:
    from collections.abc import Mapping


logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent / "data"

#: Capabilities every run holds by default: unauthenticated access, and the
#: registered low-privilege test principal (law 3 — two identities before any
#: authorization test).
BASE_HELD_CAPABILITIES: frozenset[str] = frozenset({"auth:anonymous", "auth:user"})

#: Objective a plan pursues when no specific one is given.
DEFAULT_OBJECTIVE_ID = "cross_tenant_read"

#: Backward search depth. The plan: ``max_hops=4`` hardcoded structurally
#: unproposable every 5-7 hop target; seven is the measured ceiling.
DEFAULT_MAX_HOPS = 7
_MAX_HOPS_ENV = "METIS_CHAIN_MAX_HOPS"


@dataclass(frozen=True)
class KindSpec:
    """What a primitive of one kind consumes, produces, and how it behaves."""

    key: str
    consumes: frozenset[str] = frozenset()
    produces: frozenset[str] = frozenset()
    action: str = ""
    cost_profile: str = "read"
    terminal_severity: str | None = None
    step: bool = True


@dataclass(frozen=True)
class Hop:
    """One thing an operator does with a foothold (§3.1)."""

    id: str
    produces: frozenset[str]
    requires: frozenset[str]
    do: str
    oracle: str
    cost_profile: str = "read"
    service: bool = False


@dataclass(frozen=True)
class Objective:
    """An impact goal searched backwards (§3.2). Names access, never exfiltration."""

    id: str
    text: str
    requires: frozenset[str]


@dataclass(frozen=True)
class PlanStep:
    """One hop of a backward plan — a primitive to re-execute or a library hop."""

    via: str  # "primitive" | "hop"
    capabilities_produced: frozenset[str]
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "via": self.via,
            "capabilities_produced": sorted(self.capabilities_produced),
            **self.detail,
        }


@dataclass(frozen=True)
class PlanResult:
    """The three endings of a backward search, plus the plan itself (§3.2)."""

    status: str  # reachable | surface_gap | hop_library_gap
    objective_id: str
    requires: frozenset[str]
    plan: tuple[PlanStep, ...] = ()
    missing: tuple[str, ...] = ()
    gap_detail: dict[str, Any] = field(default_factory=dict)
    #: Primitives whose recorded capabilities the plan consumes but which are
    #: not plan steps (no binding — prose, never trusted): they are replayed
    #: first so the chain re-establishes its own evidence and variables.
    provenance: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "objective_id": self.objective_id,
            "requires": sorted(self.requires),
            "plan": [step.to_dict() for step in self.plan],
            "hop_count": len(self.plan),
            "missing_capabilities": sorted(self.missing),
            "gap_detail": self.gap_detail,
            "provenance": list(self.provenance),
        }


def _load_yaml(name: str) -> dict[str, Any]:
    path = DATA_DIR / name
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        logger.exception("chaining data file %s is unreadable", path)
        return {}
    return data if isinstance(data, dict) else {}


def _caps(value: Any) -> frozenset[str]:
    if not value:
        return frozenset()
    if isinstance(value, str):
        value = [value]
    return frozenset(str(v).strip() for v in value if str(v).strip())


class Lattice:
    """Implication lattice + kind catalog + hop library + objective library."""

    def __init__(
        self,
        *,
        aliases: Mapping[str, Any] | None = None,
        implications: Mapping[str, Any] | None = None,
        kinds: Mapping[str, Any] | None = None,
        hops: Mapping[str, Any] | None = None,
        objectives: Mapping[str, Any] | None = None,
    ) -> None:
        self.aliases: dict[str, str] = {
            str(k): str(v) for k, v in dict(aliases or {}).items() if str(k).strip()
        }
        self.implications: dict[str, frozenset[str]] = {}
        for key, raw in dict(implications or {}).items():
            if not str(key).strip():
                continue
            implies = raw.get("implies") if isinstance(raw, dict) else raw
            self.implications[str(key).strip()] = _caps(implies)
        self.kinds: dict[str, KindSpec] = {}
        for key, raw_spec in dict(kinds or {}).items():
            if not isinstance(raw_spec, dict):
                continue
            spec: dict[str, Any] = raw_spec
            self.kinds[str(key).strip()] = KindSpec(
                key=str(key).strip(),
                consumes=_caps(spec.get("consumes")),
                produces=_caps(spec.get("produces")),
                action=str(spec.get("action") or ""),
                cost_profile=str(spec.get("cost_profile") or "read"),
                terminal_severity=(
                    str(spec["terminal_severity"]) if spec.get("terminal_severity") else None
                ),
                step=bool(spec.get("step", True)),
            )
        self.hops: dict[str, Hop] = {}
        for hop_id, raw_hop in dict(hops or {}).items():
            if not isinstance(raw_hop, dict):
                continue
            hop: dict[str, Any] = raw_hop
            self.hops[str(hop_id).strip()] = Hop(
                id=str(hop_id).strip(),
                produces=_caps(hop.get("produces")),
                requires=_caps(hop.get("requires")),
                do=str(hop.get("do") or "").strip(),
                oracle=str(hop.get("oracle") or "").strip(),
                cost_profile=str(hop.get("cost_profile") or "read"),
                service=bool(hop.get("service", False)),
            )
        self.objectives: dict[str, Objective] = {}
        for obj_id, raw_obj in dict(objectives or {}).items():
            if not isinstance(raw_obj, dict):
                continue
            obj: dict[str, Any] = raw_obj
            self.objectives[str(obj_id).strip()] = Objective(
                id=str(obj_id).strip(),
                text=str(obj.get("text") or "").strip(),
                requires=_caps(obj.get("requires")),
            )

    # ------------------------------------------------------------------ caps

    def canonical(self, cap: str) -> str:
        """Resolve a legacy alias to its canonical namespaced capability."""
        seen: set[str] = set()
        current = (cap or "").strip()
        while current in self.aliases and current not in seen:
            seen.add(current)
            current = self.aliases[current]
        return current

    def expand(self, caps: Any) -> frozenset[str]:
        """Closure over the implication lattice: what the held set gives you."""
        result: set[str] = set()
        queue = [self.canonical(str(c)) for c in (caps or []) if str(c).strip()]
        while queue:
            cap = queue.pop()
            if not cap or cap in result:
                continue
            result.add(cap)
            for implied in self.implications.get(cap, ()):
                queue.append(self.canonical(implied))  # noqa: PERF401
        return frozenset(result)

    # ----------------------------------------------------------------- kinds

    def kind_spec(self, kind: str) -> KindSpec | None:
        return self.kinds.get((kind or "").strip().lower())

    def kind_action(self, kind: str) -> str:
        spec = self.kind_spec(kind)
        if spec and spec.action:
            return spec.action
        return f"Exploit {kind}"

    def kind_cost_profile(self, kind: str) -> str:
        spec = self.kind_spec(kind)
        return spec.cost_profile if spec else "read"

    # ----------------------------------------------------------------- hops

    def producers_of(self, cap: str) -> dict[str, list[str]]:
        """Vocabulary entries that can produce ``cap`` — used to classify gaps."""
        target = self.canonical(cap)
        hop_ids = sorted(h for h, spec in self.hops.items() if target in self.expand(spec.produces))
        kind_names = sorted(
            k for k, spec in self.kinds.items() if target in self.expand(spec.produces)
        )
        return {"hops": hop_ids, "kinds": kind_names}

    # ------------------------------------------------------------ objectives

    def objective(self, objective_id: str) -> Objective | None:
        return self.objectives.get((objective_id or "").strip().lower())

    def default_objective_ids(self) -> list[str]:
        return list(self.objectives)


_lattice: Lattice | None = None
_lattice_lock = threading.RLock()


def get_lattice() -> Lattice:
    """Load the lattice from the versioned data files (cached)."""
    global _lattice  # noqa: PLW0603
    with _lattice_lock:
        if _lattice is None:
            lattice_yaml = _load_yaml("capability_lattice.yaml")
            kinds_yaml = _load_yaml("primitive_kinds.yaml")
            hops_yaml = _load_yaml("hop_library.yaml")
            objectives_yaml = _load_yaml("objectives.yaml")
            _lattice = Lattice(
                aliases=lattice_yaml.get("aliases"),
                implications=lattice_yaml.get("implications"),
                kinds=kinds_yaml.get("kinds"),
                hops=hops_yaml.get("hops"),
                objectives=objectives_yaml.get("objectives"),
            )
        return _lattice


def reset_lattice_cache() -> None:
    """Drop the cached lattice (tests register alternative data)."""
    global _lattice  # noqa: PLW0603
    with _lattice_lock:
        _lattice = None


def configured_max_hops() -> int:
    """Search depth: env-overridable, default 7 (§3.1 — 4 was the old ceiling)."""
    raw = os.getenv(_MAX_HOPS_ENV, "")
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MAX_HOPS
    return max(2, min(16, value))


def _primitive_caps(primitive: dict[str, Any]) -> tuple[frozenset[str], frozenset[str]]:
    """Capabilities a primitive consumes and produces, from the catalog unless declared."""
    lattice = get_lattice()
    kind = str(primitive.get("primitive_type") or "other")
    spec = lattice.kind_spec(kind)
    produces = _caps(primitive.get("capabilities_produced")) or (
        spec.produces if spec else frozenset()
    )
    consumes = _caps(primitive.get("capabilities_consumed")) or (
        spec.consumes if spec else frozenset()
    )
    return consumes, produces


def _primitive_is_verified(primitive: dict[str, Any]) -> bool:
    """Bound primitives and material facts count as held; executable claims do not.

    A bound primitive carries the exchange that proved it (§3.3); a material
    kind's value IS the artifact. An executable primitive without a binding is
    a note — its capabilities are claims the plan must re-establish.
    """
    if primitive.get("binding_status") == "bound":
        return True
    spec = get_lattice().kind_spec(str(primitive.get("primitive_type") or "other"))
    return spec is not None and not spec.step


def _primitive_usable(consumes: frozenset[str], state: frozenset[str]) -> bool:
    """Kind consumes are acquisition alternatives (any one met), not all-of."""
    if not consumes:
        return True
    return any(cap in state for cap in consumes)


def _seed_state(held: Any) -> frozenset[str]:
    caps = {str(c).strip() for c in (held or []) if str(c).strip()}
    return get_lattice().expand(caps | BASE_HELD_CAPABILITIES)


def plan_to_objective(
    held_caps: Any,
    requires: Any,
    primitives: list[dict[str, Any]] | None = None,
    *,
    objective_id: str = "custom",
    max_hops: int | None = None,
) -> PlanResult:
    """Search backwards from a goal over the lattice, hop library and blackboard.

    The start state holds what is proven: bound primitives, material facts and
    the caller's capabilities. Executable primitives without bindings are
    claims — they enter as plan steps whose execution re-establishes them
    (§3.3: a hop is re-executed, prose is never trusted). Kind consumes are
    acquisition alternatives; hop requires are all-of. Breadth-first, so the
    returned plan is the shortest one found within ``max_hops``.
    """
    lattice = get_lattice()
    limit = max_hops if max_hops is not None else configured_max_hops()
    goal = lattice.expand(requires)
    rows: list[dict[str, Any]] = [dict(p) for p in (primitives or []) if isinstance(p, dict)]
    primitives = rows

    def _goal_reached(state: frozenset[str]) -> bool:
        return goal.issubset(state)

    start = _seed_state(held_caps)
    cap_source: dict[str, str] = {}
    for p in rows:
        _, produced = _primitive_caps(p)
        pid = str(p.get("id") or "")
        if pid and _primitive_is_verified(p):
            for cap in lattice.expand(produced):
                cap_source.setdefault(cap, pid)

    if _goal_reached(start):
        return PlanResult(
            status="reachable",
            objective_id=objective_id,
            requires=goal,
            plan=(),
        )

    # BFS over capability states; sources track which primitive produced a cap.
    visited: set[frozenset[str]] = {start}
    frontier: list[tuple[frozenset[str], tuple[PlanStep, ...], tuple[str, ...], dict[str, str]]] = [
        (start, (), (), dict(cap_source))
    ]
    found: tuple[frozenset[str], tuple[PlanStep, ...], tuple[str, ...], dict[str, str]] | None = (
        None
    )

    while frontier and not found:
        next_frontier: list[
            tuple[frozenset[str], tuple[PlanStep, ...], tuple[str, ...], dict[str, str]]
        ] = []
        for state, path, used_ids, sources in frontier:
            if found is not None:
                break
            if len(path) >= limit:
                continue
            edges: list[tuple[str, PlanStep, frozenset[str], dict[str, str], frozenset[str]]] = []

            for row in rows:
                spec_consumes, spec_produces = _primitive_caps(row)
                raw_id = str(row.get("id") or "")
                if not spec_produces or not raw_id or raw_id in used_ids:
                    continue
                if not _primitive_usable(lattice.expand(spec_consumes), state):
                    continue
                new_caps = lattice.expand(spec_produces)
                new_state = frozenset(set(state) | new_caps)
                step = PlanStep(
                    via="primitive",
                    capabilities_produced=new_caps,
                    detail={
                        "primitive_id": raw_id,
                        "primitive_kind": str(row.get("primitive_type") or "other"),
                        "surface": str(row.get("source_surface") or ""),
                        "binding_status": str(row.get("binding_status") or "note"),
                        "action": lattice.kind_action(str(row.get("primitive_type") or "other")),
                        "note": (
                            "re-execute this primitive before trusting it — prose is never trusted"
                            if row.get("binding_status") != "bound"
                            else "replay the bound exchange"
                        ),
                    },
                )
                new_sources = dict(sources)
                for cap in new_caps:
                    new_sources.setdefault(cap, raw_id)
                edges.append(
                    (f"prim:{raw_id}", step, new_state, new_sources, lattice.expand(spec_consumes))
                )

            for hop_id, hop in lattice.hops.items():
                required = lattice.expand(hop.requires)
                if not required.issubset(state) or f"hop:{hop_id}" in used_ids:
                    continue
                step = PlanStep(
                    via="hop",
                    capabilities_produced=lattice.expand(hop.produces),
                    detail={
                        "hop_id": hop_id,
                        "do": hop.do,
                        "oracle": hop.oracle,
                        "cost_profile": hop.cost_profile,
                        "service": hop.service,
                    },
                )
                new_state = frozenset(set(state) | lattice.expand(hop.produces))
                edges.append((f"hop:{hop_id}", step, new_state, dict(sources), required))

            for edge_key, step, new_state, new_sources, _ in edges:
                if _goal_reached(new_state):
                    found = (new_state, (*path, step), (*used_ids, edge_key), new_sources)
                    break
                if new_state in visited:
                    continue
                visited.add(new_state)
                next_frontier.append((new_state, (*path, step), (*used_ids, edge_key), new_sources))
        frontier = next_frontier

    if found:
        _state, plan, _used, final_sources = found
        # Provenance: primitives whose recorded caps the plan consumes but that
        # are not plan steps — replayed first so evidence and variables are
        # re-established end to end (§3.3).
        path_prim_ids = {
            str(step.detail.get("primitive_id")) for step in plan if step.via == "primitive"
        }
        needed_caps: set[str] = set()
        for step in plan:
            if step.via == "primitive":
                prim = next(
                    (p for p in primitives if str(p.get("id")) == step.detail.get("primitive_id")),
                    None,
                )
                if prim is not None:
                    needed_caps |= lattice.expand(_primitive_caps(prim)[0])
            else:
                hop_spec = lattice.hops.get(str(step.detail.get("hop_id") or ""))
                if hop_spec is not None:
                    needed_caps |= lattice.expand(hop_spec.requires)
        provenance: list[str] = []
        for cap in sorted(needed_caps):
            source = final_sources.get(cap)
            if source and source not in path_prim_ids and source not in provenance:
                source_prim = next((p for p in primitives if str(p.get("id")) == source), None)
                # Any unbound primitive whose evidence the plan consumes is
                # replayed first — bound exchanges are already proven, but an
                # unbound record is a claim whose acquisition re-binds the
                # variables later steps interpolate (§3.3).
                if source_prim is not None and source_prim.get("binding_status") != "bound":
                    provenance.append(source)
        return PlanResult(
            status="reachable",
            objective_id=objective_id,
            requires=goal,
            plan=plan,
            provenance=tuple(provenance),
        )

    # Classify the ending: surface gap (a producer exists but no path from
    # what we hold) or hop-library gap (no producer in the vocabulary at all).
    missing = sorted(goal - lattice.expand(set(start)))
    no_producer: list[str] = []
    blocked_by: dict[str, dict[str, Any]] = {}
    for cap in missing:
        producers = lattice.producers_of(cap)
        if not producers["hops"] and not producers["kinds"]:
            no_producer.append(cap)
            continue
        requirements: set[str] = set()
        for hop_id in producers["hops"]:
            hop = lattice.hops[hop_id]
            requirements |= set(lattice.expand(hop.requires))
        for kind_name in producers["kinds"]:
            spec = lattice.kinds[kind_name]
            requirements |= set(lattice.expand(spec.consumes))
        unresolved = sorted(lattice.expand(requirements) - lattice.expand(set(start)))
        blocked_by[cap] = {
            "producer_hops": producers["hops"],
            "producer_kinds": producers["kinds"],
            "still_needed": unresolved,
        }

    if no_producer:
        return PlanResult(
            status="hop_library_gap",
            objective_id=objective_id,
            requires=goal,
            missing=tuple(missing),
            gap_detail={
                "capabilities_with_no_producer": no_producer,
                "meaning": (
                    "no hop or primitive kind in the vocabulary produces these capabilities; "
                    "the engine's vocabulary needs a new entry"
                ),
            },
        )
    return PlanResult(
        status="surface_gap",
        objective_id=objective_id,
        requires=goal,
        missing=tuple(missing),
        gap_detail={
            "producers_blocked": blocked_by,
            "meaning": (
                "the vocabulary can produce these capabilities but no recorded primitive "
                "or reachable hop supplies them yet — go find them on the surface"
            ),
        },
    )


def plan_default_objectives(
    held_caps: Any,
    primitives: list[dict[str, Any]] | None = None,
    *,
    max_hops: int | None = None,
    objective_ids: list[str] | None = None,
) -> list[PlanResult]:
    """Plan every default objective (or the listed subset) from the held set."""
    lattice = get_lattice()
    ids = objective_ids if objective_ids is not None else lattice.default_objective_ids()
    results: list[PlanResult] = []
    for obj_id in ids:
        objective = lattice.objective(obj_id)
        if objective is None:
            continue
        results.append(
            plan_to_objective(
                held_caps,
                objective.requires,
                primitives,
                objective_id=objective.id,
                max_hops=max_hops,
            )
        )
    return results


def results_to_json(results: list[PlanResult]) -> str:
    return json.dumps([r.to_dict() for r in results], indent=2, default=str)
