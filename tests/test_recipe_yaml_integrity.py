"""Tests: a recipe or table that fails to parse is the worst kind of failure.

A recipe with a broken YAML scalar does not crash the scan. It disappears: a
stray apostrophe can split a single-quoted `kill` field, the loader logs one line,
and the class silently has no procedure — so the finish gate reports the class as
closed by coverage rows that were never written against a recipe.

Two assertions, because there are two ways to get it wrong:

- **Parse.** A file that does not load loses its whole class. Loud, cheap.
- **Round-trip.** A file whose single-quoted scalar was split by an apostrophe can
  still parse, with a truncated value. Comparing the parsed field to the raw
  source catches that, where a heuristic on trailing quotes does not: real
  payloads legitimately end in a quote (`?id=1' OR '1'='1'`).
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from metis.skills.recipes.tables import REQUIRED_ROW_FIELDS, load_table, tables_root


RECIPE_DIR = Path("metis/skills/vulnerabilities/recipes")
DATA_DIR = tables_root()

#: Scalar keys whose text is load-bearing and must round-trip exactly.
SCALAR_KEYS: tuple[str, ...] = (
    "mechanism",
    "observation",
    "control",
    "basis",
    "do",
    "oracle",
    "proves",
    "note",
    "situation",
    "mistake",
    "probe",
)


def _recipe_files() -> list[Path]:
    return sorted(RECIPE_DIR.glob("*.yaml"))


def _table_files() -> list[Path]:
    return sorted(DATA_DIR.rglob("*.yaml"))


@pytest.mark.parametrize("path", _recipe_files(), ids=lambda p: p.stem)
def test_recipe_parses_and_keeps_its_shape(path: Path) -> None:
    """A recipe must parse, and every where row must survive as a structured kill."""
    body = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(body, dict), f"{path.name}: no mapping body"
    for field in ("class", "archetype", "principals", "cost_profile", "where", "stages"):
        assert body.get(field), f"{path.name}: missing {field}"
    for index, row in enumerate(body["where"]):
        assert isinstance(row, dict), f"{path.name}: where row {index} is not a mapping"
        kill = row.get("kill")
        assert isinstance(kill, dict), (
            f"{path.name}: where row {index} kill is not a mapping — an apostrophe inside a "
            "single-quoted scalar splits the line and silently drops the row"
        )
        for field in ("mechanism", "observation", "control"):
            value = kill.get(field)
            assert isinstance(value, str) and value.strip(), (
                f"{path.name}: where row {index} kill lacks a usable {field}"
            )


@pytest.mark.parametrize("path", _table_files(), ids=lambda p: p.stem)
def test_table_parses_and_keeps_its_shape(path: Path) -> None:
    """A table must parse and expose rows the loader can coerce, with every field."""
    body = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(body, dict), f"{path.name}: no mapping body"
    ref = str(path.relative_to(DATA_DIR)).replace("\\", "/")[: -len(".yaml")]
    table = load_table(ref)
    assert table is not None, f"{ref}: loader could not coerce the table"
    assert table.rows, f"{ref}: no rows after coercion"
    for row in table.rows:
        for field in REQUIRED_ROW_FIELDS:
            assert getattr(row, field), f"{ref} row {row.id!r}: missing {field}"


def test_single_quoted_scalars_round_trip_without_truncation() -> None:
    """A quoted scalar must load to exactly the text between its quotes.

    This is the check a trailing-quote heuristic cannot make. `?id=1' OR '1'='1'`
    is a legitimate value that ends in a quote; `'the worker's builder'` is a
    corrupted one that still parses, truncated at the apostrophe. Comparing the
    loaded value to the raw slice separates them.
    """
    problems: list[str] = []
    for path in [*_recipe_files(), *_table_files()]:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            for key in SCALAR_KEYS:
                prefix = f"{key}: "
                if not stripped.startswith(prefix):
                    continue
                value = stripped[len(prefix) :].strip()
                if not value.startswith("'") or not value.endswith("'") or len(value) < 2:
                    continue
                inner = value[1:-1]
                # YAML single-quote escaping: '' is a literal quote.
                expected = inner.replace("''", "'")
                try:
                    loaded = yaml.safe_load(f"k: {value}")["k"]
                except yaml.YAMLError as exc:
                    problems.append(f"{path.name}:{number} {key} does not parse: {exc}")
                    continue
                if loaded != expected:
                    problems.append(
                        f"{path.name}:{number} {key} round-trips to a different value "
                        f"(loaded {loaded[-40:]!r} vs expected {expected[-40:]!r})"
                    )
    assert not problems, "truncated or escaped scalars:\n" + "\n".join(problems)
