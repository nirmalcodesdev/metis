# How skills and recipes load (plain-language walkthrough)

For a reader who wants to know what an agent actually receives, when, and how big it is.
Verified against the code on 2026-11-27.

---

## The one-sentence version

**The skill is a book the agent is handed; the recipe is a checklist the runtime enforces.**
All 87 skill files are pre-loaded as a catalogue; one skill's full text is pasted into a
specialist's prompt when it is spawned; the recipe is fetched one stage at a time, and each
stage hands back only the prose for *that* step plus the rows of a decision table.

---

## Layer 0 — the catalogue (always in every prompt)

At startup, `get_available_skills()` reads every `metis/skills/<category>/<name>.md` and takes
its frontmatter. The system prompt then lists them like this:

```
- vulnerabilities/xss: Cross-Site Scripting (XSS) testing covering reflected, stored, DOM-based...
- vulnerabilities/idor: IDOR testing covering two-principal discipline, GraphQL BOLA...
  [core]
- vulnerabilities/cache_poisoning: ...
  [conditional; triggers: cdn, cache-control header, surrogate key]
```

Only name, description and tier/triggers go in this list — **not the body**. That is what
keeps it cheap: 87 skills fit in a few hundred lines.

The triggers matter. A `conditional` class becomes *mandatory* for this scan when its trigger
words show up in recon notes, a threat model, or findings. So "cache-control header" appearing
in a note is what makes cache poisoning a class the agent must either test or explicitly rule
out.

---

## Layer 1 — a skill's body goes into the prompt (when an agent is created)

When a coordinator spawns a worker:

```python
create_agent(name="XSS specialist", role="solver", skills=["xss"])
```

`load_skills(["xss"])` finds `metis/skills/vulnerabilities/xss.md`, **strips the frontmatter**,
and the prompt template wraps the body in a tag:

```jinja
<specialized_knowledge>
<xss>
...the full markdown of xss.md...
</xss>
</specialized_knowledge>
```

The agent is told: *your skills are preloaded in `<specialized_knowledge>`; if the task needs a
class that isn't there, call `load_skill` first.*

**Measured cost** — this is bigger than it looks:

| Request | Becomes | Prompt cost |
|---|---|---|
| `skills=["xss"]` | `xss` + `browser_security` + `prototype_pollution` | **43,622 chars** |

`resolve_related_skills(..., max_skills=3)` silently **expands** one request into up to three
related skills. So asking for `xss` costs about 44 KB of prompt — roughly 11k tokens — before
the agent has read its task.

---

## Layer 2 — `load_skill` (the on-demand pull)

If the agent needs a class it was not given, it calls the tool:

```python
load_skill(skills=["ssrf"])
```

The tool returns the markdown body **as a tool result**, not as a permanent prompt change, so
it lands in the conversation and can be pushed out of context naturally later. Max 5 names,
same expansion to 3 related. The coordinator records which skills an agent pulled, so the
graph knows what each worker was armed with.

---

## The recipe pointer — why an agent finds the recipe at all

The recipe layer exists, but for a while **no real run ever called it**. The tools were
registered, the tables were written, and the gates worked; the agent simply had no reason to
look. Two defects caused that, both now fixed:

1. **Nothing advertised the recipe where the agent reads.** The only instruction lived in one
   paragraph of a ~170k-character system prompt, and that paragraph renders only when
   `applicable_classes` is non-empty. No vulnerability skill mentioned recipes at all — grep
   `recipe` across `metis/skills/vulnerabilities/*.md` and you got zero hits.
2. **The advance call rejected the documented shape.** `record_recipe_observation` declared
   `observations: str`, so the SDK's validation refused the object that every instruction tells
   the agent to send. The first attempt errored before the function ran.

Now every skill body carries a generated pointer, appended at render time by
`augment_skill_bodies()` in both load paths (the preloaded `<specialized_knowledge>` block and
the on-demand `load_skill` tool), so it appears exactly where the agent is reading:

```
### GATED RECIPE — `xss`

This class carries a recipe of 10 stages (surface → fingerprint → context → mxss → waf_bypass → ...).
Call `get_recipe_playbook("xss")` before your first probe and work the current stage.
Current stage: `surface`.
Its gate passes only on observed facts: `sinks.count >= 1 and situation.matched >= 1`.
Advance with `record_recipe_observation("xss", "<stage>", {...})`: the runtime evaluates the gate
against what you observed, never your prose.
```

Rule 17 (`RECIPE-FIRST`) repeats the requirement outside the applicability block, so it survives
even when the class registry fails to render.

| Skill | Pointer |
|---|---|
| 35 of 39 vulnerability skills | yes — one per class that owns a recipe |
| `attack_chaining`, `403_waf_bypass`, `crypto_timing_oracles`, `browser_security` | no — they are techniques, not classes |
| `reconnaissance`, `frameworks`, `tooling`, `protocols`, `cloud`, `custom`, `technologies` | no — reference material |

Coverage is asserted in `tests/test_recipe_skill_wiring.py`, which also pins both argument
shapes for `record_recipe_observation` and the presence of both tools in the shared tool list.

## Layer 3 — the recipe: one stage at a time (this is the part that changed)

The skill is prose the agent reads. The recipe is a procedure the runtime **checks**.

```python
get_recipe_playbook("xss")
```

returns, all at once:

1. **`where` rows** — the priors as data. Each row is *situation → mistake → probe → kill*,
   where `kill` is a mapping of `mechanism` / `observation` / `control` / `basis`. This is the
   "we reject prose" part: a kill that cannot be falsified fails lint.
2. **the CURRENT stage only** — its gate, its `on_fail` action, its branch table.
3. **the prose slice for that stage only** — `reference: ["## 2. Modern Bug Bounty XSS Vectors"]`
   resolves to *just that section* of `xss.md`.
4. **the decision table slice for that stage** — `table_ref: payloads/xss_ladders` is served as
   real rows, promoted by what the fingerprint already decided, capped at 8.

Then the agent works the stage and reports what it saw:

```python
record_recipe_observation("xss", "fingerprint",
    '{"encoding_profile":{"complete":true}, "profile":{"<":"raw"}}',
    surface="https://target/a?q=1")
```

The runtime — not the agent — evaluates the gate expression against those observations, and
answers with one of three things: *advanced to stage X*, *branch to Y*, or *the on_fail action
plus guidance*. At `capture`, the runtime emits the primitive and its capabilities into the
chain engine; the agent does not type capabilities.

**Nothing advances on a claim.** "I checked it" is not an observation; `encoding_profile.complete
== true` is.

### Worked example (actually run)

```
surface    -> gate passed, next_stage=fingerprint, 6 hypotheses seeded
fingerprint-> gate passed, branch_taken=context
now stage  -> context | prose: 1,406 chars | table: none
capture    -> gate passed, primitive emitted: True
```

Note the sizes: 1,406 chars of prose for the `context` stage, versus 43,622 chars for the
whole skill body it was preloaded with.

---

## Why stages and tables exist at all

Two failure modes they fix, both of which look like "no findings" from outside:

- **Stalling on a pointer.** A stage used to name a table that was never written, so the agent
  got a filename and no rows. Now `table_ref` is served as rows, and a missing table fails the
  build instead of the scan.
- **Evidence leaking between endpoints.** Recipe state is per-surface. A positive on `/a` no
  longer satisfies `/b`'s gate, so `/b` cannot "capture" with `/a`'s proof attached.

---

## What the TUI shows when the agent calls these tools

Before this change, `get_recipe_playbook` and `record_recipe_observation` fell through to
the **generic** tool widget, which deliberately hides the result ("a multi-kilobyte JSON
payload is noise" — true for a database tool, wrong here, because the result *is* the
decision). So an operator watching a run saw only a tool name and `✓ Done`.

Both now have dedicated renderers in `metis/interface/tui/internal/render/recipe.go`,
dispatched from `registry.go`. Output for a played-back XSS playbook:

```
⚙ recipe xss  (ladder)
  XSS (Cross-Site Scripting - Reflected, Stored, DOM)
  ✓surface › ✓fingerprint ›  context  › mxss › ladder › verify › impact › capture

  ▸ context
    gate   profile.context_identified == true
    on fail back_to_fingerprint
    scope  surface
    branches
      if profile.context == 'script_block' → ladder
      if profile.context == 'attribute'    → ladder
    table  payloads/xss_ladders  3 of 10 rows
      html_text · html_attribute_quoted · script_block
    prose  ## 1. Modern Syntactic Contexts & Non-Destructive Probes (5 chars)
    priors 5 where-row(s) — each seeds a hypothesis
```

And the runtime's verdict when a stage is recorded:

```
⚑ recipe xss / fingerprint
  ✓ gate passed  branch → context
    gate encoding_profile.complete == true   scope surface
```

```
⚑ recipe xss / capture
  ✓ gate passed
  ◆ primitive captured  id prim-1
    capabilities: browser:js_exec:dom, browser:js_exec:stored
```

```
⚑ recipe xss / fingerprint
  ✗ PROBE_WITHOUT_HYPOTHESIS
    every test probe needs a stated expectation for this surface
```

What each element is for:

| Element | Why it is on screen |
|---|---|
| Stage strip with `✓` and a highlight | how far the class has progressed, without opening the run log |
| `gate` verbatim | the contract the agent must satisfy — prose cannot satisfy it |
| `on fail` | the runtime's next action when the gate is not met |
| `branches` | where the gate can send the agent; shows a decision was actually taken |
| `table … 3 of 10 rows  +7 more` | the table was served as a page; `+N more` means page it |
| `prose …` | which section of the playbook this stage is reading |
| `priors N where-row(s)` | how thick this class's priors are |
| `✗ PROBE_WITHOUT_HYPOTHESIS` | the hypothesis-first gate refused a probe with no stated expectation |

12 Go tests cover the renderers (`internal/render/recipe_test.go`): the payload is dated to
the real Python shape, the gate and on_fail appear verbatim, no raw JSON leaks, a missing
table is called out, an unknown class lists the alternatives, and each of passed / not-met /
refused / capture is rendered. `go build ./...`, `go vet`, and the full Go suite pass.

---

## `metis/skills/data` — who reads it, and how

**Short answer: agents never call these files. There is no `get_table` tool.** A table is
read by one Python function on the agent's behalf, and the rows arrive attached to a recipe
stage. If a table has no `table_ref` on some stage, nothing reads it.

### The single call path

```
agent calls get_recipe_playbook("xss")
        │
        ├─ stage "ladder" has table_ref: payloads/xss_ladders
        │        │
        │        ├─ table_slice_for("payloads/xss_ladders", observations={...},
        │        │                  limit=8, offset=0)
        │        │        ├─ load_table()        reads metis/skills/data/payloads/xss_ladders.yaml
        │        │        ├─ validate           id / do / oracle / source / checked
        │        │        └─ slice(decided=..., offset=) promote rows whose `when` matches what
        │        │                               the fingerprint decided, then walk the ranking
        │        └─ attached to current_stage["table"] in the reply
        │
        └─ reply: where rows + current stage + its prose slice + a page of table rows
```

The agent sees the rows in the tool result. It never learns a filename and cannot request
"table X"; it gets a page. That is deliberate: 630 rows across 49 tables would swamp a context
window, and the point of a table is to pick a rung, not to enumerate the space.

**The page is not a wall.** A table is a ladder: 44 of 49 hold more rows than one slice, and
the 16-row ladders were the problem — after eight failed rungs the agent needed the rows it
could never see. Every slice therefore reports `rows_total`, `rows_served`, `offset`,
`has_more` and `next_offset`, and when rows remain the payload carries a `paging_hint`:
`rows 1-8 of 16 … call get_recipe_playbook(<class>, row_offset=8)`. The tool accepts
`max_rows` (default 8, hard cap 50) and `row_offset`; paging walks the *ranked* order, so
promoted rows come first and a page never repeats a rung or skips one. The TUI marks a
truncated table `+8 more`. Rule 17 tells the agent to page before concluding a stage.

### The four use cases, by what the stage needs

| Use case | Example table | Why it is a table and not prose |
|---|---|---|
| **Identify the target** | [fingerprints/wafs](<metis/skills/data/fingerprints/wafs.yaml#text=cloudflare>) | The answer depends on one fact the fingerprint just measured (`waf_family`). A table keyed on that fact serves the right row; prose makes the agent pick from all six families. |
| **Choose the next rung** | [payloads/sqli_ladders](<metis/skills/data/payloads/sqli_ladders.yaml#rows>) | Cheapest-first ordering with a per-row oracle. The order is the expertise: boolean before timing, error before UNION, no-RCE rungs before write rungs. |
| **Build a matrix** | [authz/role_matrix](<metis/skills/data/authz/role_matrix.yaml#rows>) | Role × endpoint × method is combinatorial. Rows keep the agent systematic instead of testing whatever it thought of. |
| **Order the channels** | [ssrf/egress_ladder](<metis/skills/data/ssrf/egress_ladder.yaml#rows>) | Cheap and non-destructive before expensive and blind. `S1` is a control that must run first, or a later negative means nothing. |

### What makes a row usable

Every row must carry five fields, and the lint fails the build without them:

```yaml
- id: cloudflare                       # unique in the file
  when: "waf_family == cloudflare"     # the selector the fingerprint decided
  do: "…"                              # a sendable probe: literal payload, header or URL
  oracle: "…"                          # readable off a real response
  control: "…"                         # what a known-weak target returns — proves the probe works
  source: "…"                          # RFC / CVE / vendor doc
  checked: "2026-11-27"                # when that source was read
```

The `control` field is the one that changes behaviour. Without it, "the payload was blocked"
and "the sink never received the payload" look identical, and both get recorded as clean.
With it, the agent knows whether its probe could have fired at all.

### Reachability, measured

- **49 of 54 tables** are served by at least one reachable recipe stage — verified by
  walking every recipe from `surface` through its linear and branch edges; zero
  unreachable refs.
- **5 tables have no reader at all.** They are listed in `SUPPORT_TABLES` in
  [tables.py](<metis/skills/recipes/tables.py#text=SUPPORT_TABLES>) as belonging to the hop
  library, the report pipeline or the surface stage — but **no code imports them**. They are
  inert data:

  | Table | Claimed consumer | Reality |
  |---|---|---|
  | [severity/rubrics](<metis/skills/data/severity/rubrics.yaml#rows>) | "report pipeline: impact ladder per class" | nothing reads it; impact ladders are hardcoded in each recipe's `impact` stage |
  | [situations/index](<metis/skills/data/situations/index.yaml#rows>) | "surface stage" | nothing reads it; `surface` gates on observations, not this file |
  | [crypto/oracles](<metis/skills/data/crypto/oracles.yaml#rows>) | "hop library" | the hop library is [primitives/data/hop_library.yaml](<metis/tools/primitives/data/hop_library.yaml>), a different file |
  | [k8s/escalation](<metis/skills/data/k8s/escalation.yaml#rows>) | "hop library" | same — `hop_library.yaml` owns this |
  | [pipelines/ci_paths](<metis/skills/data/pipelines/ci_paths.yaml#rows>) | "hop library" | same |

  They pass every lint because `SUPPORT_TABLES` was added to satisfy the orphan check, which
  was the wrong repair: it made the lint quiet without making the data reachable. Two honest
  options — wire them (an `impact` stage reading `severity/rubrics` by class; a `surface`
  stage reading `situations/index`) or delete them. Not decided here.

### Where it lives in code

| Concern | File |
|---|---|
| Load, validate, slice, orphandetect | [metis/skills/recipes/tables.py](<metis/skills/recipes/tables.py>) |
| Root resolution (packaged vs source) | [metis/skills/recipes/paths.py](<metis/skills/recipes/paths.py>) |
| `table_ref` → rows, attached to the stage | [metis/skills/recipes/runtime.py](<metis/skills/recipes/runtime.py#text=table_slice_for>) |
| Lint: the ref must resolve **and** satisfy the row contract | [schema.py](<metis/skills/recipes/schema.py#text=_table_errors>) |
| Authoring contract | [TABLE_CONTRACT.md](<docs/research/TABLE_CONTRACT.md>) |
| TUI: how the served slice is shown | `get_recipe_playbook` renderer, [recipe.go](<metis/interface/tui/internal/render/recipe.go>) |

---

## Full loading audit (2026-11-27)

Prompted by "make sure the others all load — you may be missing something". I audited every
loading surface rather than the ones I had touched. One real defect was found and fixed; one
apparent defect was **not** a defect and is documented so nobody "fixes" it later.

### What is on disk vs what agents can see

| | Count | Notes |
|---|---|---|
| Skill `.md` files | **86** | excludes `README.md` |
| Agent-facing | **76** | the 8 public categories; all catalogued, all load |
| Internal | **10** | `analysis/`, `coordination/`, `scan_modes/` |
| Distinct stems | 86 | no ambiguity: every bare name is unique |

The 10 internal skills are excluded on purpose:

```python
_INTERNAL_SKILL_CATEGORIES: frozenset[str] = frozenset({"scan_modes", "coordination", "analysis"})
```

`_bare_skill_files()` skips those directories, so they never appear in
`<available_skills>` and cannot be discovered by an agent. That is correct — they are system
playbooks (the scan-mode procedures, the root orchestrator, the closure discipline), injected
by [metis/agents/prompt.py](<metis/agents/prompt.py#text=_INTERNAL_SKILL_CATEGORIES>) using
**qualified** names. All 10 load correctly by qualified path:

| Skill | Chars |
|---|---|
| coordination/root_agent | 22,273 |
| analysis/counterevidence | 24,172 |
| analysis/source_aware_discovery | 10,504 |
| scan_modes/deep | 8,576 |
| analysis/severity_calibration | 8,267 |
| analysis/fix_verification | 5,787 |
| scan_modes/standard | 3,888 |
| scan_modes/diff | 3,656 |
| scan_modes/quick | 2,993 |
| coordination/source_aware_whitebox | 2,001 |

> If you are auditing this and see "10 skills fail to load", check whether you tested them by
> **bare name**. That failure is by design. My own first audit script reported exactly this
> and was wrong — the lesson is worth keeping.

### The defect that was real: separator drift

**35 of 86 skills declare a hyphenated `name:` in frontmatter while the file is
snake_case.** The catalogue advertises the *filename*, and `load_skills` resolved by
filename, so nothing bridged the two:

| Frontmatter declares | File on disk | `load_skill([...])` before |
|---|---|---|
| `mass-assignment` | `mass_assignment.md` | **returned nothing** |
| `information-disclosure` | `information_disclosure.md` | **returned nothing** |
| `race-conditions` | `race_conditions.md` | **returned nothing** |
| `shadow-api` | `shadow_api.md` | **returned nothing** |
| `llm-prompt-injection` | `llm_prompt_injection.md` | **returned nothing** |
| `analysis/severity-calibration` | `analysis/severity_calibration.md` | **returned nothing** |
| `scan-modes/quick` | `scan_modes/quick.md` | **returned nothing** |

This is the dangerous kind of bug: `load_skills` logs a warning and returns `{}`, so the
**agent proceeds without the playbook and nothing in the run record says so.** An agent that
read `name: mass-assignment` off a skill and asked for it by that spelling got silence.

Fixed in two places:

1. `normalize_skill_name()` now tries the sibling separator spelling before giving up.
2. `load_skills()` retries via `_separator_variants()` when the first resolution fails, so
   internal categories benefit too.

`_separator_variants()` varies **either side** of a path independently, because the drift
happens on both: `scan-modes/quick` drifts in the category, `analysis/source-aware-whitebox`
drifts in the leaf. My first attempt varied only the leaf and silently returned no candidate
for the category case — caught by testing both shapes.

### Verified clean

| Contract | Result |
|---|---|
| Every catalogue name loads | 76/76 |
| Every internal skill loads by qualified path | 10/10 |
| Every hyphenated frontmatter name resolves | 35/35 |
| No ambiguous stems | 0 |
| No skill loads empty or under 200 chars | 0 |
| Every recipe's `skill:` loads | 35/35 |
| Every registry entry resolves to a skill + recipe | 35/35 |
| Every referenced table serves rows | 49/49 |
| Every stage reference lands on a heading | 0 dangling |
| 9 repo-root consumer `skills/*/SKILL.md` | present, frontmattered, not part of `load_skills()` |

Ten regression tests in
[tests/test_skill_loading_integrity.py](<tests/test_skill_loading_integrity.py>) pin the
above, including one that asserts a genuinely wrong name still fails rather than resolving to
something adjacent.

### Remaining known-inert data

5 of 54 tables have no reader (see the `skills/data` section above). Everything else is
reachable.

---

## Recap table

| Layer | What loads | When | Size |
|---|---|---|---|
| Catalogue | name + description + tier/triggers, all 87 skills | always, every prompt | a few hundred lines |
| Skill body | full markdown of 1–3 skills | `create_agent(skills=[...])` | ~15–44 KB |
| `load_skill` | full markdown, as a tool result | on demand, mid-task | ~10–20 KB |
| Recipe playbook | where rows + current stage + its prose slice + its table slice | `get_recipe_playbook(class)` | ~5–30 KB |
| Stage prose | one `##` section | inside the playbook | ~0.5–2 KB |
| Stage table | a page of 8 rows by default (max 50, `row_offset` to continue) | inside the playbook | ~1–7 KB |

---

## Two honest footnotes

**1. The `surface` stage often loads the entire skill again.** 33 stages point at the file's
H1 heading, and for **29 of them that resolves to ≥90% of the whole file** — so a preloaded
agent that calls `get_recipe_playbook` pays for `xss.md` twice (43 KB at spawn, then 17.5 KB
again at the playbook call). The slicing machinery exists and works for named sections; those
33 pointers were authored at the H1 and predate the slicing. Pointing them at
`## 1. Attack Surface & Parameter Sinks` would cut ~15 KB per call. Not changed, because it
edits 33 recipes' intent and deserves its own pass.

**2. The prompt template has templating artifacts worth a look.** I noticed nested duplicate
`</specialized_knowledge>` tags.

---

## Where to look

- Loader: `metis/skills/__init__.py` — `load_skills`, `resolve_related_skills`
- Prompt assembly: `metis/agents/prompts/system_prompt.jinja` — the
  `<specialized_knowledge>` block
- On-demand pull: `metis/tools/load_skill/tool.py`
- Recipe playbook + gates: `metis/skills/recipes/runtime.py`, `schema.py`, `gates.py`
- Tables: `metis/skills/recipes/tables.py`, data under `metis/skills/data/`
