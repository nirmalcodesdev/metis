"""Shared data tables: the decision layer a recipe stage looks things up in.

A recipe names a ``table_ref``; this module turns that pointer into rows an
agent can act on. Before it existed, ``table_ref`` was dead: 43 of the 46
references named files that were never written, and nothing read the four that
did exist. The playbook rendered a pointer, the agent got no data, and the
ladder stage stalled at exactly the step METIS_MASTER_PLAN section 4.5 says must
not stall — which is indistinguishable, from the outside, from "no findings".

Two rules keep a table from rotting into prose:

- **Every row carries a source and the date it was checked.** A row whose
  vendor behaviour changed silently is worse than a missing row: it still reads
  as current. :func:`table_errors` fails a row that inherits neither.
- **Rows are selected, not dumped.** Each ``when`` is a condition the
  fingerprint stage decided; the runtime serves matching rows first, cheapest
  first, bounded by ``limit``. An agent that receives 200 rows reads none.

Canonical shape (YAML)::

    table: payloads/sqli_ladders
    class: sql_injection
    kind: ladder            # ladder | fingerprint | matrix | channel
    checked: "2026-11-27"
    source: "..."           # default for rows that carry none
    rows:
      - id: mysql-boolean
        when: "dialect == mysql"
        do: "' AND 1=1-- - / ' AND 1=2-- -"
        oracle: "two distinct row counts for the same request"
        control: "the same pair on a bound parameter returns equal counts"

Legacy shapes (``wafs:``, ``invariants:``, ``ladders:`` as a mapping, ...) are
still read, because their content is curated and a schema migration that
orphans it would be a net loss. Legacy rows inherit the table's top-level
``source`` and ``updated``/``checked``, which is exactly what the hand-written
tables already carry.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path  # noqa: TC003 - used at runtime for rglob
from typing import Any

import yaml

from metis.skills.recipes.paths import tables_dir


logger = logging.getLogger(__name__)

#: Table kinds mirror the recipe archetypes (schema.VALID_ARCHETYPES), so a
#: differential recipe's table can honestly say ``differential`` instead of being
#: relabelled as a fingerprint to satisfy the linter. A table's kind describes the
#: shape of its decision, and the archetypes are exactly those shapes.
VALID_TABLE_KINDS: frozenset[str] = frozenset(
    {"ladder", "fingerprint", "matrix", "channel", "differential"}
)

#: Fields every row must end up with, whatever the kind.
REQUIRED_ROW_FIELDS: tuple[str, ...] = ("id", "do", "oracle", "source", "checked")

#: Rows served to an agent in one slice. Enough for a decision, few enough to
#: read: the point of a table is to pick a rung, not to enumerate the space.
DEFAULT_SLICE = 8
#: Hard ceiling for an agent-requested slice. A ladder table is ~16 rows; the cap
#: exists so a malformed ``max_rows`` cannot paste a whole corpus into context.
MAX_TABLE_ROWS = 50

#: Keys under which a legacy table keeps its list of entries.
LEGACY_LIST_KEYS: tuple[str, ...] = (
    "rows",
    "wafs",
    "invariants",
    "id_shapes",
    "sanitizers",
    "servers",
    "differentials",
    "encodings",
    "engines",
    "flows",
    "oracles",
    "escalation",
    "ci_paths",
    "rubrics",
    "situations",
    "metadata",
    "egress_probes",
    "dialects",
    "ladders",
)

#: Candidate source keys for the human-readable "what to do" field.
DO_KEYS: tuple[str, ...] = (
    "do",
    "payload",
    "probe",
    "probes",
    "bypass_rows",
    "first_fingerprint",
    "action",
    "statement",
    "markers",
)
#: Candidate source keys for the oracle field.
ORACLE_KEYS: tuple[str, ...] = ("oracle", "proves", "violation_signal", "risk", "signal", "detect")
#: Candidate source keys for the row id.
ID_KEYS: tuple[str, ...] = ("id", "rung", "family", "shape", "name", "class", "kind", "situation")
#: Candidate source keys for the selector.
WHEN_KEYS: tuple[str, ...] = ("when", "situation", "context", "dialect", "engine", "applies")


@dataclass(frozen=True)
class TableRow:
    id: str
    do: str
    oracle: str
    source: str
    checked: str
    when: str = ""
    control: str = ""
    proves: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "id": self.id,
            "when": self.when,
            "do": self.do,
            "oracle": self.oracle,
            "control": self.control,
            "proves": self.proves,
            "source": self.source,
            "checked": self.checked,
        }
        return {key: value for key, value in payload.items() if value}


@dataclass(frozen=True)
class Table:
    name: str
    kind: str
    cls: str
    checked: str
    rows: tuple[TableRow, ...]
    note: str = ""

    def slice(
        self,
        *,
        decided: dict[str, Any] | None = None,
        limit: int = DEFAULT_SLICE,
        offset: int = 0,
    ) -> list[TableRow]:
        """Rows worth serving now: matching rows first, then the cheapest rest.

        A row whose ``when`` names a value the fingerprint decided is promoted;
        when nothing matches, the table's own order is the author's ranking
        (cheapest first), so the head of the table is always served.

        ``offset`` walks that ranked order, so paging a table hands out the
        promoted rows first and then continues down the author's ladder — the
        caller never sees a rung twice and never loses one it has not seen.
        """
        start = max(0, offset)
        decided = decided or {}
        if not decided:
            return list(self.rows[start : start + limit])
        matched: list[TableRow] = []
        rest: list[TableRow] = []
        for row in self.rows:
            (matched if _row_matches(row, decided) else rest).append(row)
        return (matched + rest)[start : start + limit]


def _row_matches(row: TableRow, decided: dict[str, Any]) -> bool:
    """True when the row's selector names a decided key/value pair.

    Deliberately loose: a ``when`` is a human-readable selector
    (``dialect == mysql``), not a gate expression, and a false promote costs one
    extra row while a missed promote hides the row that mattered.
    """
    haystack = f"{row.when} {row.id} {row.raw.get('dialect', '')}".lower()
    if not haystack.strip():
        return False
    for value in decided.values():
        if isinstance(value, (dict, list, tuple, set)):
            continue
        text = str(value).strip().lower()
        if len(text) < 2 or text in {"true", "false"}:
            continue
        if text in haystack:
            return True
    return False


def tables_root() -> Path:
    return tables_dir()


def _first_str(data: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, (list, tuple)) and value:
            return "; ".join(str(part).strip() for part in value if str(part).strip())
    return ""


def _coerce_row(
    raw: Any,
    index: int,
    *,
    default_source: str,
    default_checked: str,
) -> TableRow:
    if isinstance(raw, str):
        return TableRow(
            id=f"row-{index}",
            do=raw.strip(),
            oracle="",
            source=default_source,
            checked=default_checked,
            raw={"do": raw},
        )
    data = raw if isinstance(raw, dict) else {}
    row_id = _first_str(data, ID_KEYS) or f"row-{index}"
    do = _first_str(data, DO_KEYS)
    if not do:
        # A mapping row (``html_text: [rungs]``) still has content worth showing.
        leftovers = [
            f"{key}: {value}"
            for key, value in data.items()
            if key not in REQUIRED_ROW_FIELDS and isinstance(value, (str, int, float))
        ]
        do = "; ".join(leftovers)
    return TableRow(
        id=row_id,
        do=do,
        oracle=_first_str(data, ORACLE_KEYS),
        source=_first_str(data, ("source", "sources")) or default_source,
        checked=_first_str(data, ("checked", "date_checked", "updated")) or default_checked,
        when=_first_str(data, WHEN_KEYS),
        control=_first_str(data, ("control", "positive_control", "negative_control")),
        proves=_first_str(data, ("proves",)),
        raw=dict(data),
    )


def _flatten_legacy(value: Any) -> list[Any]:
    """Flatten a mapping-of-lists table (``ladders: {context: [rungs]}``).

    The mapping's KEY is the context the rungs apply to, so it travels into the
    row as a ``when`` selector — that is what lets ``slice`` promote the rungs for
    the context the fingerprint actually decided.
    """
    if isinstance(value, list):
        return list(value)
    if isinstance(value, dict):
        flat: list[Any] = []
        for key, inner in value.items():
            if isinstance(inner, list):
                flat.extend(
                    {"when": str(key), **entry}
                    if isinstance(entry, dict)
                    else {"when": str(key), "do": str(entry)}
                    for entry in inner
                )
            elif isinstance(inner, dict):
                flat.append({"id": str(key), **inner})
            else:
                flat.append({"when": str(key), "do": str(inner)})
        return flat
    if isinstance(value, str):
        return [{"do": value}]
    return []


def _raw_entries(data: dict[str, Any]) -> tuple[list[Any], str, str]:
    """Find the row list in a table document, canonical or legacy."""
    if isinstance(data.get("rows"), list):
        return list(data["rows"]), str(data.get("source") or "").strip(), str(
        data.get("checked") or data.get("updated") or ""
    ).strip()
    for key in LEGACY_LIST_KEYS:
        if key in data:
            entries = _flatten_legacy(data[key])
            if entries:
                return entries, str(data.get("source") or "").strip(), str(
                    data.get("checked") or data.get("updated") or ""
                ).strip()
    return [], str(data.get("source") or "").strip(), str(
        data.get("checked") or data.get("updated") or ""
    ).strip()


def load_table(table_ref: str) -> Table | None:
    """Load one table by its ``table_ref`` (path under ``skills/data``, no suffix)."""
    ref = (table_ref or "").strip().strip("/")
    if not ref:
        return None
    path = tables_root() / f"{ref}.yaml"
    if not path.is_file():
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        logger.exception("data table %s is unreadable", path)
        return None
    if not isinstance(data, dict):
        logger.warning("data table %s has no mapping body", path)
        return None
    entries, source, checked = _raw_entries(data)
    rows = tuple(
        _coerce_row(raw, index, default_source=source, default_checked=checked)
        for index, raw in enumerate(entries)
    )
    return Table(
        name=str(data.get("table") or ref).strip(),
        kind=str(data.get("kind") or "ladder").strip().lower(),
        cls=str(data.get("class") or "").strip(),
        checked=checked,
        rows=rows,
        note=" ".join(str(data.get("note") or data.get("description") or "").split()),
    )


def table_errors(table_ref: str) -> list[str]:
    """Problems that make a table unusable or quietly stale."""
    ref = (table_ref or "").strip()
    path = tables_root() / f"{ref}.yaml"
    if not path.is_file():
        return [f"table_ref {ref!r} names no file at skills/data/{ref}.yaml"]
    table = load_table(ref)
    if table is None:
        return [f"table_ref {ref!r} is unreadable or has no mapping body"]
    errors: list[str] = []
    if table.kind not in VALID_TABLE_KINDS:
        errors.append(
            f"table {ref!r} kind {table.kind!r} must be one of {sorted(VALID_TABLE_KINDS)}"
        )
    if not table.rows:
        errors.append(f"table {ref!r} has no rows; a pointer to an empty table stalls the stage")
    if not table.checked:
        errors.append(f"table {ref!r} declares no `checked`/`updated` date")
    seen: set[str] = set()
    for row in table.rows:
        if row.id in seen:
            errors.append(f"table {ref!r} repeats row id {row.id!r}")
        seen.add(row.id)
        errors.extend(
            f"table {ref!r} row {row.id!r} is missing `{name}`"
            for name in REQUIRED_ROW_FIELDS
            if not getattr(row, name)
        )
    return errors


def _decided_from_observations(observations: dict[str, Any]) -> dict[str, Any]:
    """Flatten recorded observations to the scalars a selector can name."""
    decided: dict[str, Any] = {}
    for key, value in (observations or {}).items():
        if isinstance(value, dict):
            for inner_key, inner_value in value.items():
                if isinstance(inner_value, (str, int, float, bool)):
                    decided[f"{key}.{inner_key}"] = inner_value
                    decided.setdefault(inner_key, inner_value)
        elif isinstance(value, (str, int, float, bool)):
            decided[key] = value
    return decided


def table_slice_for(
    table_ref: str,
    *,
    observations: dict[str, Any] | None = None,
    limit: int = DEFAULT_SLICE,
    offset: int = 0,
) -> dict[str, Any]:
    """The payload a playbook embeds for a stage's ``table_ref``.

    A table is a ladder, not a page: the caller must be able to walk past the
    first slice. Every payload therefore reports where the slice sits
    (``offset``/``next_offset``/``has_more``) and, when truncated, says so in
    words the agent cannot mistake for "this is the whole table".
    """
    ref = (table_ref or "").strip()
    table = load_table(ref)
    if table is None:
        return {
            "table_ref": ref,
            "available": False,
            "error": f"no data table at skills/data/{ref}.yaml",
        }
    start = max(0, offset)
    decided = _decided_from_observations(observations or {})
    total = len(table.rows)
    rows = table.slice(decided=decided, limit=limit, offset=start)
    served = len(rows)
    has_more = start + served < total
    payload: dict[str, Any] = {
        "table_ref": ref,
        "available": True,
        "kind": table.kind,
        "table": table.name,
        "checked": table.checked,
        "note": table.note,
        "rows_total": total,
        "rows_served": served,
        "offset": start,
        "has_more": has_more,
        "next_offset": start + served if has_more else None,
        "rows": [row.to_dict() for row in rows],
    }
    if has_more:
        payload["paging_hint"] = (
            f"rows {start + 1}-{start + served} of {total}. This stage's table continues: "
            f"call get_recipe_playbook(<class>, row_offset={start + served}) before "
            "concluding the stage — a rung you never saw is a rung you never tried."
        )
    elif total and start >= total:
        payload["paging_hint"] = f"row_offset {start} is past the last of {total} rows."
    return payload


def lint_all_tables() -> list[str]:
    """Every table under ``skills/data``, validated."""
    errors: list[str] = []
    root = tables_root()
    if not root.is_dir():
        return [f"no data table directory at {root}"]
    for path in sorted(root.rglob("*.yaml")):
        ref = str(path.relative_to(root)).replace("\\", "/")[: -len(".yaml")]
        errors.extend(table_errors(ref))
    return errors


def referenced_tables() -> dict[str, list[str]]:
    """``table_ref`` -> stages that use it, from the recipe corpus."""
    # schema imports this module, so the import stays local to avoid a cycle.
    from metis.skills.recipes.schema import load_recipes  # noqa: PLC0415

    used: dict[str, list[str]] = {}
    for cls, recipe in sorted(load_recipes().items()):
        for stage in recipe.stages:
            if stage.table_ref:
                used.setdefault(stage.table_ref, []).append(f"{cls}/{stage.id}")
    return used


#: Tables consumed by a layer other than a recipe stage, with the consumer.
#: These are not orphans: the chain engine's hop library, the finding pipeline's
#: severity rubric, and the program-level situation index read them directly.
#: Naming the consumer is the point — a table with no named consumer is the thing
#: the orphan check exists to catch.
SUPPORT_TABLES: dict[str, str] = {
    "crypto/oracles": "hop library: crypto padding/timing oracle primitives",
    "k8s/escalation": "hop library: capability -> k8s escalation rows",
    "pipelines/ci_paths": "hop library: foothold -> CI pipeline compromise",
    "severity/rubrics": "report pipeline: impact ladder per class (impact stage)",
    "situations/index": "surface stage: program-level situation -> class routing",
}


def orphan_tables() -> list[str]:
    """Tables nothing consumes - dead weight that still reads as authority."""
    root = tables_root()
    if not root.is_dir():
        return []
    refs = referenced_tables()
    orphans: list[str] = []
    for path in sorted(root.rglob("*.yaml")):
        ref = str(path.relative_to(root)).replace("\\", "/")[: -len(".yaml")]
        if ref not in refs and ref not in SUPPORT_TABLES:
            orphans.append(ref)
    return orphans
