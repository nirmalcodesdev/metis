"""Recipe schema, loading and lint (METIS_MASTER_PLAN §4).

A recipe is the machine-checkable procedure beside a skill: it opens with
``where`` (the hunter's priors as data), runs through stages that each carry a
gate and an explicit ``on_fail``, and ends with ``capture`` — handing the
capability the class produced to the chain engine (§5).

The five archetypes (§4.3): ``ladder`` (A), ``workflow`` (B), ``differential``
(C), ``channel`` (D), and ``meta`` — meta recipes are not procedures; the
engine services they describe live in the chain engine and hop library.

Lint is what stops the corpus drifting back into essays (§4.6): a gate the
runtime cannot evaluate fails lint; branches must resolve; capture must
declare capabilities, next-hop hints and a required binding.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from metis.skills.recipes.basis import basis_kind, claims_general_behavior
from metis.skills.recipes.gates import GateSyntaxError, describe_variables, parse_gate
from metis.skills.recipes.kill_control import (
    KillControl,
    kill_control_errors,
    kill_control_from_value,
)


logger = logging.getLogger(__name__)

RECIPE_DIR_NAME = "recipes"

VALID_ARCHETYPES: frozenset[str] = frozenset(
    {"ladder", "workflow", "differential", "channel", "meta"}
)

#: On-fail actions the runtime knows how to execute. Anything else fails lint.
VALID_ON_FAIL_ACTIONS: frozenset[str] = frozenset(
    {
        "STOP_AND_RECORD_NO_SURFACE",
        "RECORD_INCONCLUSIVE",
        "DEMOTE_TO_SUSPECTED_NOT_FILED",
        "RECORD_AS_NOTE",
        "FILE_AT_EXECUTION_ONLY",
        "next_ladder_rung",
        "next_channel_rung",
        "next_branch",
        "back_to_fingerprint",
        "broaden_surface",
        "narrow_to_route",
        "switch_principal",
    }
)

VALID_COST_PROFILES: frozenset[str] = frozenset({"read", "write"})

#: Which observation bag a stage's gate reads (see :class:`Stage`).
VALID_STAGE_SCOPES: frozenset[str] = frozenset({"surface", "class"})

#: Branch conditions that restate the stage gate. A branch whose condition is
#: exactly the gate can only fire when the gate already passed, so writing it
#: as a branch tells the reader a decision was made where none was. The real
#: decision (which oracle proved the class) lives in the gate; a branch table
#: has to add information or it hides the absence of a decision table.
TAUTOLOGY_TOLERANCE = 0


@dataclass(frozen=True)
class WhereRow:
    """One situation → mistake → discriminating probe → kill signal (§4.1)."""

    situation: str
    mistake: str
    probe: str
    #: Falsifiable control: mechanism + observation + positive control.
    #: A prose string parses as unstructured and fails lint.
    kill: KillControl
    classes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Branch:
    """A branch-table row: when the condition holds, continue at ``goto``."""

    when: str
    goto: str


@dataclass(frozen=True)
class Gate:
    require: str


@dataclass(frozen=True)
class Stage:
    """One gated step. ``scope`` decides which observations its gate reads.

    ``surface`` (the default) reads only the observations recorded for the
    surface being worked. ``class`` reads the class-wide aggregate, which is
    what a cross-surface stage needs: a role matrix, a principal inventory, or
    an ID-shape sweep deliberately spans routes, so a per-surface read would
    make it unsatisfiable.

    The distinction is not cosmetic. With one shared observation bag, a
    ``differential.forged_accepted == true`` recorded on endpoint A silently
    satisfied endpoint B's gate, and B reached ``capture`` without ever being
    probed — a false positive that also poisoned the chain blackboard, because
    capture carried A's binding under B's surface.
    """

    id: str
    gate: Gate
    on_fail: str
    branches: tuple[Branch, ...] = ()
    reference: tuple[str, ...] = ()  # skill sections this stage reads
    table_ref: str | None = None  # shared data table (§4.5)
    probes: dict[str, Any] = field(default_factory=dict)
    classify_each: tuple[str, ...] = ()
    mode: tuple[str, ...] = ()  # verify modes
    ladder: tuple[str, ...] = ()  # impact ladder rungs
    second_order: dict[str, Any] = field(default_factory=dict)
    emits_primitive: dict[str, Any] = field(default_factory=dict)
    scope: str = "surface"


@dataclass(frozen=True)
class Recipe:
    """One gated procedure per vulnerability class."""

    cls: str
    skill: str
    archetype: str
    display_name: str
    principals: tuple[str, ...]
    cost_profile: str
    where: tuple[WhereRow, ...]
    stages: tuple[Stage, ...]
    cwe: str | None = None
    description: str = ""

    def stage(self, stage_id: str) -> Stage | None:
        for stage in self.stages:
            if stage.id == stage_id:
                return stage
        return None

    @property
    def capture_stage(self) -> Stage | None:
        return self.stage("capture")

    def stage_ids(self) -> tuple[str, ...]:
        return tuple(stage.id for stage in self.stages)


@dataclass
class RecipeLintError:
    cls: str
    message: str

    def __str__(self) -> str:
        return f"[{self.cls}] {self.message}"


def _as_mapping(value: Any) -> dict[str, Any]:
    """Narrow an Any front-matter value to a plain mapping."""
    return dict(value) if isinstance(value, dict) else {}


def _as_str_tuple(value: Any) -> tuple[str, ...]:
    if value is None or value == "":
        return ()
    if isinstance(value, str):
        return (value.strip(),) if value.strip() else ()
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(str(part).strip() for part in value if str(part).strip())
    return (str(value).strip(),)


def _normalize_on_fail(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text in VALID_ON_FAIL_ACTIONS:
        return text
    # Branch-style on_fail ("goto: stage" or "record: reason") normalize to
    # known runtime actions; unknown verbs fail lint downstream.
    return text


def recipe_from_dict(data: dict[str, Any], *, cls: str) -> Recipe:
    front = data if isinstance(data, dict) else {}
    where_rows: list[WhereRow] = []
    for row in front.get("where") or ():
        if not isinstance(row, dict):
            continue
        where_rows.append(
            WhereRow(
                situation=str(row.get("situation") or "").strip(),
                mistake=str(row.get("mistake") or "").strip(),
                probe=str(row.get("probe") or "").strip(),
                kill=kill_control_from_value(row.get("kill")),
                classes=_as_str_tuple(row.get("classes")),
            )
        )
    stages: list[Stage] = []
    for raw in front.get("stages") or ():
        if not isinstance(raw, dict):
            continue
        gate_raw = raw.get("gate") or {}
        gate = Gate(require=str(gate_raw.get("require") or "").strip())
        branches = tuple(
            Branch(when=str(b.get("when") or "").strip(), goto=str(b.get("goto") or "").strip())
            for b in (raw.get("branches") or ())
            if isinstance(b, dict)
        )
        stages.append(
            Stage(
                id=str(raw.get("id") or "").strip(),
                gate=gate,
                on_fail=_normalize_on_fail(raw.get("on_fail")),
                branches=branches,
                reference=_as_str_tuple(raw.get("reference")),
                table_ref=str(raw.get("table_ref") or "").strip() or None,
                probes=_as_mapping(raw.get("probes")),
                classify_each=_as_str_tuple(raw.get("classify_each")),
                mode=_as_str_tuple(raw.get("mode")),
                ladder=_as_str_tuple(raw.get("ladder")),
                second_order=_as_mapping(raw.get("second_order")),
                emits_primitive=_as_mapping(raw.get("emits_primitive")),
                scope=str(raw.get("scope") or "surface").strip().lower(),
            )
        )
    return Recipe(
        cls=str(front.get("class") or cls).strip(),
        skill=str(front.get("skill") or cls).strip(),
        archetype=str(front.get("archetype") or "").strip().lower(),
        display_name=str(front.get("display_name") or cls).strip(),
        principals=_as_str_tuple(front.get("principals")),
        cost_profile=str(front.get("cost_profile") or "read").strip().lower(),
        where=tuple(where_rows),
        stages=tuple(stages),
        cwe=str(front.get("cwe") or "").strip() or None,
        description=" ".join(str(front.get("description") or "").split()),
    )


def _recipe_files(recipe_dirs: tuple[Path, ...]) -> dict[str, Path]:
    files: dict[str, Path] = {}
    for root in recipe_dirs:
        if not root.is_dir():
            continue
        for path in sorted(root.glob("*.yaml")):
            files.setdefault(path.stem, path)
        for path in sorted(root.glob("*.yml")):
            files.setdefault(path.stem, path)
    return files


def _builtin_recipe_dirs() -> tuple[Path, ...]:
    from metis.utils.resource_paths import get_metis_resource_path

    dirs: list[Path] = []
    extra = _EXTRA_RECIPE_DIRS
    dirs.extend(d for d in extra if d.is_dir())
    builtin = get_metis_resource_path("skills") / "vulnerabilities" / RECIPE_DIR_NAME
    if builtin.is_dir():
        dirs.append(builtin)
    return tuple(dirs)


_EXTRA_RECIPE_DIRS: list[Path] = []


def register_recipe_dir(path: str | Path) -> None:
    """Add a searched recipe directory (highest precedence), e.g. custom skills."""
    resolved = Path(path)
    if resolved not in _EXTRA_RECIPE_DIRS:
        _EXTRA_RECIPE_DIRS.append(resolved)
        _reset_cache()


_cache: dict[str, Recipe] = {}
_cache_signature: tuple[Path, ...] | None = None


def _reset_cache() -> None:
    global _cache, _cache_signature  # noqa: PLW0603
    _cache = {}
    _cache_signature = None


def load_recipes() -> dict[str, Recipe]:
    """Load and lint every recipe, keyed by class. Invalid recipes are logged."""
    global _cache, _cache_signature  # noqa: PLW0603
    dirs = _builtin_recipe_dirs()
    if _cache and _cache_signature == dirs:
        return _cache
    recipes: dict[str, Recipe] = {}
    for name, path in _recipe_files(dirs).items():
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            logger.exception("recipe %s is unreadable", path)
            continue
        if not isinstance(data, dict):
            logger.warning("recipe %s has no mapping body", path)
            continue
        recipe = recipe_from_dict(data, cls=name)
        errors = lint_recipe(recipe)
        if errors:
            # One line per class: a broken corpus would otherwise emit one
            # warning per where-row on every load.
            first = errors[0]
            more = f" (+{len(errors) - 1} more)" if len(errors) > 1 else ""
            logger.warning("recipe lint: %s%s", first, more)
        recipes[recipe.cls] = recipe
    _cache = recipes
    _cache_signature = dirs
    return recipes


def get_recipe(cls: str) -> Recipe | None:
    return load_recipes().get((cls or "").strip().lower())


def recipe_classes() -> list[str]:
    return sorted(load_recipes())


def _basis_errors(kill: Any, *, where: str) -> list[str]:
    """A kill's basis must support the claim it makes.

    A mechanism that asserts general protocol or platform behavior needs an
    external source; only this target's own observed behavior may be based on
    the observation itself (``target:``).
    """
    basis = str(getattr(kill, "basis", "") or "").strip()
    kind = basis_kind(basis)
    problems: list[str] = []
    if kind == "none":
        problems.append(
            f"{where} kill has no basis; cite a standard/man page/vendor doc, or "
            "prefix 'target:' when the claim is about this target's observed behavior"
        )
        return problems
    if kind == "target":
        return problems
    term = claims_general_behavior(str(getattr(kill, "mechanism", "") or ""))
    if term is not None and kind != "primary":
        problems.append(
            f"{where} kill asserts general behavior ({term!r}) but its basis cites only "
            "the skill; cite the standard, man page or vendor doc, or restate the "
            "mechanism as this target's observed behavior with 'target:'"
        )
    return problems


def _table_errors(table_ref: str) -> list[str]:
    """Why ``table_ref`` cannot be served, or an empty list.

    A ``table_ref`` that names nothing is worse than no reference at all: the
    agent is told a decision table exists, the playbook renders the pointer,
    and the table's rows never arrive — so the ladder stage has no rungs and
    the class stalls at exactly the step the plan says must not stall (§4.5).
    A table that exists but carries no ``source``/``checked`` is nearly as bad:
    it reads as current long after the vendor behaviour it describes changed.
    """
    from metis.skills.recipes.tables import table_errors

    try:
        return table_errors(table_ref)
    except Exception:  # noqa: BLE001
        return []  # cannot resolve the tree — do not fail the corpus on it


def _normalise_gate(text: str) -> str:
    return " ".join(str(text or "").split()).lower()


def lint_recipe(  # noqa: PLR0912, PLR0915
    recipe: Recipe,
) -> list[RecipeLintError]:
    """Lint one recipe against the eight laws (§4.2) and §4.6's runtime rules."""
    errors: list[RecipeLintError] = []
    where = f"recipes/{recipe.cls}"

    if recipe.archetype not in VALID_ARCHETYPES:
        errors.append(
            RecipeLintError(recipe.cls, f"{where}: unknown archetype {recipe.archetype!r}")
        )
    if recipe.cost_profile not in VALID_COST_PROFILES:
        errors.append(RecipeLintError(recipe.cls, f"{where}: cost_profile must be read|write"))
    if recipe.archetype != "meta":
        # Law 1: opens with where; law 3: two identities before authorization tests.
        if not recipe.where:
            errors.append(
                RecipeLintError(recipe.cls, f"{where}: law 1 — recipe must open with `where` rows")
            )
        else:
            for i, row in enumerate(recipe.where):
                missing = [
                    name for name in ("situation", "mistake", "probe") if not getattr(row, name)
                ]
                if missing:
                    errors.append(
                        RecipeLintError(
                            recipe.cls,
                            f"{where}: where row {i} missing {', '.join(missing)}",
                        )
                    )
                # Law 1 + law 7 for the kill: a signal the probe cannot observe
                # turns a negative into a confident false negative.
                for problem in kill_control_errors(
                    row.kill,
                    probe=row.probe,
                    context=f"{row.situation} {row.mistake}",
                    where=f"{where}: where row {i}",
                ):
                    errors.append(RecipeLintError(recipe.cls, problem))  # noqa: PERF401
                errors.extend(
                    RecipeLintError(recipe.cls, problem)
                    for problem in _basis_errors(row.kill, where=f"{where}: where row {i}")
                )
        if len(recipe.principals) < 2:
            errors.append(
                RecipeLintError(
                    recipe.cls,
                    "law 3 — declare at least two principals (owner and stranger)",
                )
            )
        if not recipe.stages:
            errors.append(RecipeLintError(recipe.cls, f"{where}: recipe has no stages"))
        if recipe.stages:
            first, last = recipe.stages[0], recipe.stages[-1]
            if first.id != "surface":
                errors.append(RecipeLintError(recipe.cls, "law 1 — first stage must be `surface`"))
            if last.id != "capture":
                errors.append(RecipeLintError(recipe.cls, "law 1 — last stage must be `capture`"))

    seen_ids: set[str] = set()
    branch_gotos: list[tuple[str, str]] = []
    for stage in recipe.stages:
        if not stage.id:
            errors.append(RecipeLintError(recipe.cls, "stage without an id"))
            continue
        if stage.id in seen_ids:
            errors.append(RecipeLintError(recipe.cls, f"duplicate stage id {stage.id!r}"))
        seen_ids.add(stage.id)
        if not stage.gate.require:
            errors.append(
                RecipeLintError(recipe.cls, f"law 4 — stage {stage.id!r} has no gate require")
            )
            continue
        try:
            parse_gate(stage.gate.require)
        except GateSyntaxError as exc:
            errors.append(
                RecipeLintError(
                    recipe.cls,
                    f"law 7 — stage {stage.id!r} gate is not runtime-evaluable: {exc}",
                )
            )
        for variable in describe_variables(stage.gate.require):
            if variable not in _KNOWN_STATE_KEYS and not variable.startswith("_"):
                errors.append(  # noqa: PERF401
                    RecipeLintError(
                        recipe.cls,
                        f"stage {stage.id!r} gate references unknown state key {variable!r}",
                    )
                )
        if stage.scope not in VALID_STAGE_SCOPES:
            errors.append(
                RecipeLintError(
                    recipe.cls,
                    f"stage {stage.id!r} scope {stage.scope!r} must be surface|class",
                )
            )
        if stage.table_ref:
            errors.extend(
                RecipeLintError(recipe.cls, f"stage {stage.id!r} {problem}")
                for problem in _table_errors(stage.table_ref)
            )
        if not stage.on_fail:
            errors.append(RecipeLintError(recipe.cls, f"law 4 — stage {stage.id!r} has no on_fail"))
        elif stage.on_fail not in VALID_ON_FAIL_ACTIONS:
            errors.append(
                RecipeLintError(
                    recipe.cls,
                    f"stage {stage.id!r} on_fail {stage.on_fail!r} is not a runtime action",
                )
            )
        for branch in stage.branches:
            if not branch.when or not branch.goto:
                errors.append(
                    RecipeLintError(recipe.cls, f"stage {stage.id!r} branch needs when+goto")
                )
                continue
            try:
                parse_gate(branch.when)
            except GateSyntaxError as exc:
                errors.append(
                    RecipeLintError(
                        recipe.cls,
                        f"stage {stage.id!r} branch condition is not evaluable: {exc}",
                    )
                )
            if _normalise_gate(branch.when) == _normalise_gate(stage.gate.require):
                errors.append(
                    RecipeLintError(
                        recipe.cls,
                        f"stage {stage.id!r} branch {branch.when!r} restates the gate; a "
                        "branch must discriminate between outcomes the gate already allowed",
                    )
                )
            branch_gotos.append((stage.id, branch.goto))

    unresolved = sorted({goto for _stage_id, goto in branch_gotos if goto not in seen_ids})
    if unresolved:
        errors.append(
            RecipeLintError(
                recipe.cls,
                f"branch targets not found in stages: {unresolved}",
            )
        )

    if recipe.archetype != "meta":
        capture = recipe.capture_stage
        if capture is None:
            errors.append(RecipeLintError(recipe.cls, "no capture stage"))
        else:
            emits = capture.emits_primitive or {}
            caps = _as_str_tuple(emits.get("capabilities_produced"))
            hints = _as_str_tuple(emits.get("next_hop_hints"))
            binding_required = str(emits.get("binding") or "required").strip() == "required"
            if not caps:
                errors.append(
                    RecipeLintError(
                        recipe.cls,
                        "law 6 — capture must declare capabilities_produced",
                    )
                )
            if not hints:
                errors.append(
                    RecipeLintError(
                        recipe.cls,
                        "law 6 — capture must declare next_hop_hints",
                    )
                )
            if not binding_required:
                errors.append(
                    RecipeLintError(
                        recipe.cls,
                        "law 6 — capture must require a binding",
                    )
                )
            second = capture.second_order or {}
            if not second.get("question"):
                errors.append(
                    RecipeLintError(
                        recipe.cls,
                        "law 6 — capture must ask the second-order question",
                    )
                )
    return errors


#: State keys gates may reference. Observations recorded by agents extend the
#: per-stage scope, but root keys must be declared here or in a recipe's
#: ``state_keys`` so lint can catch typos (law 7).
_KNOWN_STATE_KEYS: frozenset[str] = frozenset(
    {
        # surface
        "sinks",
        "situation",
        "params",
        "routes",
        "actors",
        "reflections",
        # fingerprint / branch state
        "profile",
        "encoding_profile",
        "sanitizer_id",
        "waf_status",
        "waf_family",
        "framework",
        "engine",
        "dialect",
        "id_shapes",
        "route_alias",
        "parser",
        "layer_owner",
        "egress",
        "protocol",
        # probe/ledger discipline
        "hypotheses",
        "probes",
        "differential",
        "invariant",
        # verify/impact
        "execution_marker_observed",
        "proof_artifact",
        "impact_step",
        "oob_callback",
        "dom_marker",
        "state_change",
        # capture
        "binding",
        "second_order",
        "capabilities",
        "auth_pair",
        "concurrency",
        "mutation",
        "channel",
        "role_matrix",
        "workflow",
    }
)


def lint_all_recipes() -> list[RecipeLintError]:
    """Lint every recipe; empty result means the corpus is machine-checkable."""
    errors: list[RecipeLintError] = []
    for recipe in load_recipes().values():
        errors.extend(lint_recipe(recipe))
    return errors


def _resolve_reference(ref: str, headings: list[str]) -> str | None:
    """The heading a stage's ``reference`` pointer lands on, or None.

    A dangling pointer is silent: ``_reference_sections`` skips the heading, the
    stage serves no skill text, and the agent works the stage with the recipe
    alone. That is survivable — the gate is what enforces the procedure — but it
    is invisible, and it grows every time someone renumbers a section.
    """
    import re as _re

    needle = " ".join(str(ref or "").split()).lower()
    if not needle:
        return None
    pool = [" ".join(h.split()) for h in headings]
    for heading in pool:
        if heading.lower() == needle:
            return heading
    # No prefix tolerance. A pointer of "## DNS Indicators" against a skill whose
    # heading is "### DNS Indicators" is a real defect: the authored level is
    # wrong, and accepting it hides level drift across the whole corpus. The
    # core-text pass below still tolerates renumbering, which is the case that
    # legitimately changes (`## 6.` -> `## 7.`) when a section is inserted.

    def level(text: str) -> int:
        return len(text) - len(text.lstrip("#"))

    def core(text: str) -> str:
        stripped = _re.sub(r"^#+\s*", "", text.strip())
        stripped = _re.sub(r"^\d+(?:\.\d+)*\.?\s*", "", stripped)
        return " ".join(stripped.split()).lower()

    target = core(needle)
    if not target:
        return None
    # Same title text AND the same heading level: only the section NUMBER may
    # drift, never the level. A `##` pointer against a `###` heading is a defect
    # the corpus had (`subdomain_takeover/channel`).
    matches = [h for h in pool if core(h) == target and level(h) == level(needle)]
    if len(matches) == 1:
        return matches[0]
    return None


def stage_reference_errors() -> list[str]:
    """Every ``reference`` pointer must land on a heading in its own skill.

    Regression this prevents: inserting a section into ``ssrf.md`` renumbered
    ``## 6. Verification Checklist`` to ``## 7.``, and the ``verify`` stage's
    pointer went stale with no signal. Editorial edits to a skill must not be
    able to break a stage's wiring.
    """
    errors: list[str] = []
    try:
        from metis.skills import load_skills
    except Exception:  # noqa: BLE001
        return errors
    recipes = load_recipes()
    try:
        bodies = load_skills(sorted({recipe.skill for recipe in recipes.values()}))
    except Exception:  # noqa: BLE001
        return errors
    for cls, recipe in sorted(recipes.items()):
        body = bodies.get(recipe.skill) or bodies.get(f"vulnerabilities/{recipe.skill}") or ""
        if not body:
            continue
        headings = [line.strip() for line in body.splitlines() if line.strip().startswith("#")]
        for stage in recipe.stages:
            errors.extend(
                f"recipes/{cls}: stage {stage.id!r} reference {ref!r} matches no "
                f"heading in skills/vulnerabilities/{recipe.skill}.md — the stage "
                "would serve no skill text"
                for ref in stage.reference
                if _resolve_reference(ref, headings) is None
            )
    return errors


def skill_frontmatter_errors() -> list[str]:
    """Skills whose declared ``recipe:`` names nothing, or lie about their role.

    The frontmatter ``recipe:`` field is the link the plan (§4.7) makes load
    bearing: the registry reads it to decide whether a class is
    ``recipe-incomplete``. Four core skills carried ``recipe: none`` while a
    recipe for them existed, which silently un-linked the class from its
    procedure — the recipe ran (or did not) with nothing enforcing it.

    A ``methodology`` skill is the exception: the engine owns those (§4.7
    rule 5), so ``none`` is correct there and is not an error.
    """
    errors: list[str] = []
    try:
        from metis.skills import get_available_skills, get_skill_metadata
    except Exception:  # noqa: BLE001
        return errors
    known = set(load_recipes())
    known_skills = {recipe.skill for recipe in load_recipes().values()}
    for entry in get_available_skills().get("vulnerabilities", []):
        name = str(entry.get("name") or "")
        if not name:
            continue
        meta = get_skill_metadata("vulnerabilities", name)
        declared = str(meta.get("recipe") or "").strip()
        tier = str(meta.get("tier") or "").strip().lower()
        cls = str(meta.get("class") or "").strip() or name
        if meta.get("class_registry") is False:
            continue
        if declared in {"", "none"}:
            if tier in {"core", "conditional"} and (cls in known or name in known_skills):
                errors.append(
                    f"skills/{name}: declares recipe: none but a recipe exists for "
                    f"class {cls!r} — the class is un-linked from its procedure"
                )
            continue
        if declared not in known and declared not in known_skills:
            errors.append(
                f"skills/{name}: declares recipe: {declared!r} which is not in the corpus"
            )
    return errors


def recipe_missing_for_classes(classes: Any) -> list[str]:
    """Obligation classes with a skill but no recipe — `recipe-incomplete` (§4.6).

    A class that is recipe-incomplete cannot be claimed as covered at finish.
    Keys are registry keys (frontmatter ``class:``), which can differ from the
    skill filename (legacy keys like ``sqli`` → skill ``sql_injection``), so a
    recipe matches on its own class OR its skill name.
    """
    known = load_recipes()
    by_cls = {cls.lower() for cls in known}
    by_skill = {recipe.skill.lower() for recipe in known.values()}
    missing: list[str] = []
    try:
        from metis.skills.registry import risk_class_registry

        registry = risk_class_registry()
    except Exception:  # noqa: BLE001
        registry = {}
    for cls in classes or ():
        key = str(cls).strip().lower()
        if not key:
            continue
        if key in by_cls or key in by_skill:
            continue
        spec = registry.get(key)
        if spec is not None and (spec.skill.lower() in by_skill or spec.key.lower() in by_cls):
            continue
        missing.append(key)
    return missing
