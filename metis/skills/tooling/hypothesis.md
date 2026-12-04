---
name: hypothesis
description: Property-based local differential testing with Hypothesis for parsers, canonicalizers, serializers, validators, routers, and other pure functions, emphasizing explicit invariants, shrinking, reproducibility, and bounded resource use
---

# Hypothesis Differential Testing

**Reach for Hypothesis** when a security property can be expressed over local code and failures hide in combinations of encoding, normalization, structure, or parser recovery — comparing two implementations, or checking that validation and consumption preserve the same meaning. Do not point unrestricted generators at a live service: Hypothesis is safest and most useful against pure local adapters with no network, subprocess, filesystem, or persistent-state side effects.

Install pinned in an isolated venv: `python -m pip install 'hypothesis==<reviewed-version>'`.

## Start From an Invariant

Write the security relationship before the strategies:

```text
allowlist(raw) implies sink(canonicalize(raw)) remains inside the allowed origin/path
validator(raw) accepts implies consumer(raw) assigns the same media type/structure
parse_A(raw) and parse_B(raw) agree on message boundaries and authoritative fields
serialize(parse(raw)) cannot introduce a delimiter, wildcard, traversal, or new field
```

A test that only checks "does not crash" finds robustness bugs but establishes no security differential.

## Minimal Differential Harness

```python
from hypothesis import given, settings, strategies as st


def outcome(parser, raw):
    try:
        return ("accept", parser(raw))
    except ExpectedParseError as exc:
        return ("reject", type(exc).__name__)


@settings(max_examples=250, deadline=500)
@given(st.text(max_size=128))
def test_security_boundary(raw: str) -> None:
    checked = outcome(security_parser, raw)
    consumed = outcome(sink_parser, raw)
    assert equivalent_security_meaning(checked, consumed)
```

- Bound sizes, recursion, examples, deadline. Build structured inputs from the target's real tokens (`st.one_of`, `st.sampled_from`, `st.lists`, `st.binary`, composite strategies) — cartesian payload spraying obscures causality.
- Normalize accept/reject/error outcomes explicitly so ordinary parser rejection is not mistaken for failure.
- Add `@example` seeds for known delimiters and regressions. Let Hypothesis shrink — the minimal counterexample is usually the clearest explanation of the disagreement.

## High-Value Strategy Axes

percent/double encoding and malformed escapes · Unicode normalization, surrogates, case folding, IDNA · dot segments, slash/backslash, path collisions · duplicate/empty/reordered fields · declared length vs actual bytes, truncation, terminators · nested depth, unknown keys, parser error recovery · serialize/deserialize round trips. Generate only axes the target's transformation graph actually exercises.

## Reproducibility

- Keep the minimized failing example as a normal regression test; preserve code revision, dependency lock, and parser/library versions.
- Keep the Hypothesis example database in a task-specific artifact directory when cross-run replay matters; for CI, stored explicit regressions are the backbone, randomized discovery supplements them.
- Classify nondeterminism before suppressing health checks — timing, global state, shared caches create flaky false differentials.

## Safety and Resource Controls

- Adapt target functions so tests cannot reach the network or execute commands; native parsers run in a disposable networkless process with CPU/memory/file-size/process ceilings.
- Do not disable deadlines globally to hide hangs; bound intentionally slow examples deliberately.
- A crash, timeout, or excessive allocation is a robustness result — prove the security boundary and exploitability separately.
- Never reuse captured credentials, customer content, or production requests as generative corpora without sanitization.

## Validation Deliverable

1. stated invariant and why it protects a security boundary
2. adapters and exact component/version pair compared
3. bounded strategies and resource settings
4. minimized counterexample and both interpretations
5. stable explicit regression test
6. impact trace from disagreement to privileged consumer
7. fixed-version or corrected-invariant result
