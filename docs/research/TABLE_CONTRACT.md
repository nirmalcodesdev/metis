# Metis data-table authoring contract

You are writing ONE YAML data table for the Metis pentest engine. The file lives at
`metis/skills/data/<path>.yaml` and is served verbatim to a hunting agent that reads
one row and then writes one HTTP request.

## Exact file shape

```yaml
# <one or two lines: what decision this table makes, and which recipe stage uses it>
table: <the same path you were given, without .yaml>
class: <the recipe class>
kind: ladder            # ladder | fingerprint | matrix | channel  (as instructed)
checked: "2026-11-27"
note: >-
  <2-4 lines: the single most important correction this table makes to older
  playbooks, and the false negative the agent would otherwise commit.>
source: "<the primary sources this whole table rests on, semicolon-separated>"
rows:
  - id: <short-kebab-id, unique in the file>
    when: "<a selector the fingerprint stage could have decided, e.g. provider == aws; leave \"\" if none>"
    do: "<the literal probe: payload string, header, URL, path. No prose. This is what the agent sends.>"
    oracle: "<what the response must show for this row to have succeeded: status, header, body substring, callback, diff>"
    control: "<the positive control: what a KNOWN-WEAK target returns for this same probe, proving the probe can detect the flaw at all>"
    proves: "<optional, one line: what capability or fact this row establishes>"
    source: "<URL or RFC/CVE/vendor doc for THIS row>"
    checked: "2026-11-27"
```

## Hard rules — the linter will reject the file otherwise

1. Every row needs `id`, `do`, `oracle`, `source`, `checked`. No exceptions.
2. `do` must be sendable. Bad: "test for injection". Good: `' OR 1=1-- -` or
   `GET /api/v2/users/<>?include=role`.
3. `oracle` must be readable off a real response. "accessible" and "works" are not
   oracles. Name the status, the header, the body substring, the callback, the row count,
   or the state you re-read afterwards.
4. `control` must describe a *different* observation from `oracle`, produced by a target
   that is known to be weak. If you cannot state a control, say what would settle it.
5. `checked` is the date you verified the source. Use `"2026-11-27"` for anything you read
   today.
6. Row ids are unique within the file.
7. Do not invent CVEs, version numbers, header names or URLs. If a claim is unverified,
   write `UNVERIFIED` inside the row's `proves` or `oracle` field rather than presenting
   it as fact.
8. 8-16 rows per table. Dense beats long: every row must change a decision.
9. ASCII only, except where a payload genuinely needs a non-ASCII character (then explain
   it in `proves`).

## What makes a row good

A row earns its place only if an agent reading it would do something *different* from what
it would have done anyway. "Try XSS payloads" earns nothing. "A `<script>` inserted via
innerHTML never executes, so assert window.__metis_xss and never the node count" changes
the oracle and earns its place.

Prefer: second-order paths, async/worker/export paths, version cutoffs, framework binder
behaviour, parser differentials, and oracles that survive headless browsers and error-body
dropping. Those are where the current corpus is blind.
