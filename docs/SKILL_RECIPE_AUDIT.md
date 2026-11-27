# Metis skill & recipe audit — findings and changes

Audit of `metis/skills/**` (39 vulnerability skills, 35 recipes, 17 data tables),
2026-11-27. Objective: raise real-world detection rate, and make every closed line a
falsifiable result rather than a coverage claim.

Research inputs are in `docs/research/` (`injection.md`, `http.md`, `client.md`,
`access.md`, `exposure.md`); authoring contract in `docs/research/TABLE_CONTRACT.md`.

---

## 1. What was actually broken

The corpus linted clean before this work. Everything below was invisible to it, and each
item is a false-negative generator rather than a cosmetic defect.

| # | Defect | Consequence | Fix |
|---|---|---|---|
| 1 | **43 of 46 `table_ref`s named files that did not exist**, and no code read `table_ref` at all | The playbook rendered a pointer, the agent received no rows, and every ladder stage stalled at exactly the step the plan forbids stalling. Indistinguishable from "no findings" | Built all 49 tables (630 rows); wired `table_ref` into the playbook so rows are served |
| 2 | **Recipe state was one bag per class**, not per surface | A positive on endpoint A satisfied endpoint B's gate, so B "reached capture" and emitted a primitive carrying **A's** binding under **B's** URL — a false positive that also poisoned the chain blackboard | `Stage.scope` (`surface`/`class`); per-surface state bags; 281 surface-scoped vs 20 deliberately class-scoped inventory stages |
| 3 | **23 branches restated their own gate** | The branch could only fire after the gate had already decided, so the branch table encoded no decision and the fall-through (e.g. JWT "alg:none rejected → try RS→HS") was unreachable | Gate now asserts the probe *ran*; branch asserts the oracle *answered* |
| 4 | **4 core skills declared `recipe: none`** while a recipe existed (sql_injection, information_disclosure, mass_assignment, account_takeover) | The plan's `recipe-incomplete` linkage was silently severed for four core classes | Fixed all four; added lint so it cannot recur |
| 5 | **`basis` classifier accepted prose as a citation** — `"the API is secure"` and `"because it is a reference implementation"` both classified as *primary* | An unsourced mechanism passed lint, which is how a wrong kill becomes a confident false negative | Removed bare `API`/`reference`/`docs` patterns; added proper-noun-before-doc-noun and dated-spec rules; verified 13 legitimate citations still pass |
| 6 | **`_has_observable` demanded status codes and verdict verbs** | Kills on export/job/cache sinks were rejected unless they said "returns 200" — which is what *both* outcomes return there, so lint was pushing authors toward the useless observable | Added `ARTIFACT_TOKENS` (headers, rows, jobs, ledgers, balances) |
| 7 | **`xss/waf_bypass` used `on_fail: next_branch` with no branches** — a dead action | A WAF that could not be classified left the class stranded instead of returning to the fingerprint | `on_fail: back_to_fingerprint` + real branch table |
| 8 | **17 classes had no second-order/deferred row at all** | The primary probe is synchronous, as owner, reading a response body. Deferred work, other media, other identities and delayed windows were invisible by construction | Added one research-backed row to 21 classes |
| 9 | **`metis.spec` packaged only `skills/**/*.md`** | Every YAML table would vanish in a frozen build: lint passes on the source tree, the packaged scan stalls | Added the `skills/data/**/*.yaml` glob |

---

## 2. Content corrections the research forced

Each of these changed a payload, an oracle or a kill — not wording.

- **AWS IMDSv2 is the default**, so `GET 169.254.169.254` returning 401 is a *partial
  finding* (the sink reached link-local and could not do PUT), not "metadata blocked".
- **Oracle OCI**: the documented modern endpoint is `169.254.169.254/opc/v2/` with an
  `Authorization: Bearer` header. `192.0.0.192` is the *legacy* path, disabled on migrated
  tenancies. Probing only the legacy address — which the old `cloud/metadata.yaml` did —
  reports a false negative on every modern OCI instance. That omission is CVE-2026-67620.
- **GCP and Azure need headers** (`Metadata-Flavor: Google`, `Metadata: true` plus no
  `X-Forwarded-For`). A sink that forwards only the URL is *unreadable by construction* —
  a kill to record, not "not vulnerable".
- **A `<script>` inserted via `innerHTML` never executes.** The node is present and a regex
  matches it, but nothing ran. Every XSS row now asserts `window.__metis_xss` or
  `document.title`; one row documents the non-finding explicitly.
- **DOMPurify's current fix set is 3.5.0**, with 2026 CVEs inside its own hooks and
  `IN_PLACE` modes — so the fingerprint is the *configuration*, not just the name.
- **Jinja2 has no public sandbox escape at 3.1.6+**, Twig shipped six bypasses *inside* its
  sandbox in 2026, FreeMarker defaults to `UNRESTRICTED_RESOLVER` on 2.3.x, and
  Pebble/Mako/ERB have no sandbox. Thymeleaf `${7*7}` as a *model value* is a documented
  non-finding; only a dynamic view name or `process(userString)` is a sink.
- **`alg:none` and RS→HS are rejected by default** (RFC 8725 §3.2/§3.1), so a rejection is a
  *fingerprint* that the verifier pins algorithms — which moves the attack to key-source
  (`kid`/`jku`/`jwk`/`x5u`) and claim trust. Added a one-claim-at-a-time trust test.
- **RFC 4226 §7.3** requires the OTP attempt counter to be shared across sessions; a
  per-session counter is the cheap real finding, and it is cheaper to test than breaking
  the factor.
- **IPv6 transition forms** (v4-mapped, 6to4 `2002::/16`, NAT64 `64:ff9b::/96`) bypass a
  v4-only deny-list — exactly the pydantic-ai advisory class.

---

## 3. New mechanism

**`Stage.scope`.** Each stage declares whether its gate reads `surface` observations
(default) or the `class` aggregate. Matrices, principal inventories and ID-shape sweeps are
inherently cross-route, so they are `class`; every probe, oracle, verify, impact and
capture stage is `surface`. This is the single change that stops one endpoint's evidence
satisfying another's gate.

**`metis/skills/recipes/tables.py`.** Loads a table, validates the row contract
(`id`/`do`/`oracle`/`source`/`checked`), and serves a bounded slice with rows promoted by
what the fingerprint already decided. Legacy table shapes are still read — their content was
curated, and a migration that orphaned it would have been a net loss.

**Three new lint rules**, each closing a hole that produced a live defect above:
`table_ref` must resolve *and* satisfy the row contract; a branch may not restate its gate;
`scope` must be `surface|class`. Plus `skill_frontmatter_errors()` for the `recipe:` link.

**Two new test files** (18 + 90 assertions):

- `tests/test_recipe_corpus_integrity.py` — every referenced table servable, no orphans,
  slice promotion, per-surface isolation, prompt-budget ceiling.
- `tests/test_recipe_yaml_integrity.py` — every recipe and table parses, and single-quoted
  scalars round-trip. This catches the split-scalar failure (`'the worker's builder'`), which
  parses to a *truncated* value and silently drops a row; a trailing-quote heuristic cannot
  catch it because real payloads end in `'`.

---

## 4. Evidence discipline (`analysis/counterevidence.md`)

Added two sections that between them cover every "looked clean" failure:

**The Positive Control Rule** — a negative is only evidence if the probe could have produced
a positive one. Tabulated the three errors that look identical without a control (payload
blocked vs sink never reached; validated vs silently dropped; authz enforced vs object
absent), with the owner's-own-view control as the mandatory one for any authorization claim.

**Where the Primary Probe Is Blind By Construction** — the four families (deferred work,
different medium, different identity, different time), each with its probe and its classic
case. A closure line that does not name which of the four it covered is claiming
synchronous-owner-only coverage, and saying so is more useful than implying more.

---

## 5. Verification

```
recipes 35 · recipe lint 0 · frontmatter 0
tables 49 referenced · table lint 0 · orphans 0 · 630 rows
recipe-incomplete []
stages 281 surface-scoped / 20 class-scoped · where rows 205
```

- 292 targeted tests pass (recipe, kill, registry, finish-gate, coverage, chain, skills).
- 347 report/SARIF tests pass.
- 428 skills/recipe/prompt/chain/hypothesis tests pass; one unrelated pre-existing failure
  (`test_cloud_cli_runtime` — ANSI escapes in a temp filename on Windows), confirmed failing
  on the stashed tree too.
- `ruff check` clean on every file touched.

## 6. Delegation reconciliation

Nine background research children were dispatched. Seven returned usable output; two
reported `failed`. Both are accounted for below, because a failed child's scope is not
covered until someone covers it.

**`AYfeDmzNl7Ws2fmpBZ8Qmg` — STATUS: FAILED, SCOPE ACTUALLY DELIVERED.**
The child reported failure after writing, in four sequential parts, a complete brief for
all six assigned areas (request smuggling, header/CRLF injection, host header, cache
poisoning + deception, CORS, CSRF). I merged the four parts into
`docs/research/http.md` and verified it before using it: 1543 lines, all six sections
present (`## 1`–`## 6`), named rows (SM-01…SM-15, HI-, HH-, CA-, CO-, CS-) each carrying
Probe / Oracle / Positive control / Source, plus a dead-techniques section and a source
index. The failure looks like the child exhausting its context on the final assembly step
rather than abandoning the research. **Status recorded as failed; scope covered.** The
tables built from it (`csrf/defenses`, `uploads/parse_paths` partially, `api/version_drift`,
`authz/role_matrix`, `auth/lockout_policies`, `auth/mfa_flows`, `auth/ato_paths`,
`race/windows`) therefore rest on a verified brief, not on an assumption.

**`aF4yUlXGmglCQu5UNLcrWg` — STATUS: FAILED, SCOPE ONLY PARTLY COVERED.**
Assigned: per-technique rows for JWT, MFA, account takeover, session handling, and
lockout/rate-limit weaknesses. It exhausted its model retries and produced **no file**.

I re-did the load-bearing part myself, from primary sources fetched and read in this run:

- **RFC 8725** (full text) — §2.1 the `none` and RS256→HS256 attacks, §3.1 algorithm
  verification ("each key MUST be used with exactly one algorithm"), §3.2 `none`
  consumption, §3.9 audience, §3.10 `kid`/`jku`/`x5u`, §3.11 explicit typing.
- **RFC 4226** (full text) — §7.3 verified verbatim: *"The delay or lockout schemes MUST
  be across login sessions to prevent attacks based on multiple parallel guessing
  techniques."* This is the citation the `auth/mfa_flows` code-no-limit row rests on, and
  it is the cheapest real finding in the class.
- **RFC 9700** (full text) — §2.1 exact redirect-URI string matching, §4.1.1 redirect-URI
  attacks on the code grant, §4.2 Referer leakage, §4.5 code injection, §4.7 CSRF/state,
  §4.11 open redirection.
- **PortSwigger Web Security Academy, JWT** — `alg:none` trailing-dot requirement, `kid`
  traversal including `/dev/null` with an empty-string secret, `jwk`/`jku`/`x5c` injection.

That produced `fingerprints/jwt_headers` (11 rows), `auth/mfa_flows` (9), `auth/ato_paths`
(10), the JWT skill's claim-trust procedure and dead-techniques section, and the
corrections to `severity/rubrics` and the ATO/redirect recipes.

**What is still NOT covered from that brief, stated plainly:** the **WebAuthn/passkey**
detail beyond one row (`auth/mfa_flows`, `webauthn-origin`), which cites W3C WebAuthn L2 §7.1–7.2
from knowledge rather than a page fetched in this run; **session-fixation and logout
invalidation** beyond the single `ato_paths` row; **TOTP drift/window** beyond RFC 6238
§5.2; and the **per-library `alg:none` matrix** (which of the current JOSE libraries reject
it by default) — the tables say "rejected by default per RFC 8725 §3.2" rather than
enumerating library versions, because that enumeration was the failed child's job and I did
not verify it library-by-library. Treat those four areas as thinner than the rest of the
corpus, not as done.

A dedicated auth/passkey brief would close all four; it is the one scope in this task I
would not claim.

---

## 7. Correction: the skill prose was under-updated (raised by the user)

The first pass reported `1808 insertions` across 60 files and read as if the corpus had
been covered. It had not. The `metis/skills/vulnerabilities/*.md` diff was **5 files, ~139
lines**, and only one of them (`ssrf.md`) carried real 2026 corrections; the other four
were one-line `recipe:` frontmatter fixes. The recipes got stages, gates and branch fixes
because they are structural; the prose — which is what the agent actually reads when it
loads a skill — was mostly left at its existing 2023-era guidance. That was a real gap,
and worse, **the tables and the prose contradicted each other.**

### Prose that contradicted the verified tables

**`sql_injection.md` § 3.1 "WAF Evasion Engine"** recommended families that
`docs/research/injection.md` §1.7 had already shown to be covered by current OWASP CRS —
and CRS is what Cloudflare ships as its OWASP Core Ruleset. An agent following the prose
would burn its entire WAF budget on requests that cannot work, while the table beside it
knew better.

| Prose said | Research found (§1.7) |
|---|---|
| `/*!50000SELECT*/` as a bypass | CRS 942500 matches this family explicitly ("can be used to bypass SQLi detection"); 942440 matches bare `/*!`/`*/`. It is now a **dialect discriminator**, not a bypass |
| `/**/` and `%0a`/`%09`/`%0c` whitespace | CRS normalises comments before matching (`t:replaceComments` on 942130/942131/942160/942350/942540/942560; `t:removeCommentsChar` on 942190) and matches on `[\s\x0b]` |
| Case variation `uNiOn SeLeCt` | Case-insensitive matching is universal; dead for a decade |
| Double URL-encoding `%2527` | The sink receives `%27` unless a second decode happens downstream |
| Overlong UTF-8 `%c0%a7`, `%u0027` | Invalid per RFC 3629; `%u` is IIS/legacy-only; CRS runs `t:urlDecodeUni` |

Rewritten to lead with the families that *do* still work — **oversize-body truncation**
(the highest-yield family in 2026, which vendors document: Cloudflare exposes
`http.request.body.truncated`; AWS WAF inspects 8 KB on ALB / 16 KB on CloudFront up to
64 KB), JSON-wrapped payloads, first-occurrence parameter pollution — and to keep the dead
families only as fingerprints, with the reason each is dead. Also added the gate the
research insists on: **send `?id=1 AND 1=1` first**; if that is not 403, the WAF is not the
obstacle and every bypass family is wasted requests.

**`xss.md` Core Rules** had no rule for the corpus's single most expensive false
negative. Added rule 0: *a `<script>` inserted via `innerHTML` never executes* — measured
`__metis_xss === undefined` with the node present — so the oracle must be the flag, never
the node count, and element handlers (`onerror`/`onload`) are the exception that does fire.
This is the fact `payloads/xss_ladders` was already encoding while the prose was silent.

### Dangling `reference` pointers — including one I created

`stage.reference` is how a stage gets its slice of skill prose. **Six pointers were
already dangling** before this work, so those stages had been serving *no skill text at
all*:

- `idor/surface` → `# IDOR (Insecure Direct Object Reference) Playbook` (the heading is
  `# Insecure Direct Object Reference (IDOR / BOLA) Specialist Playbook`)
- `idor/principals` → `## Two-Principal Discipline` (no such heading)
- `idor/verify` → `## Verification and Impact` (no such heading)
- `xss/waf_bypass` → `# WAF and 403 Bypass` (no such heading)
- `xss/verify` → `## Validation and Proof` (no such heading)

And **one was a regression I introduced**: inserting `## 6. What No Longer Works` into
`ssrf.md` renumbered `## 6. Verification Checklist` to `## 7.`, so `ssrf/verify` went
stale the moment I edited the file. All six are now resolved, plus ten `impact` stages
that had no reference at all despite their skill having a relevant section.

**`stage_reference_errors()`** now fails the build on any unresolved pointer, and the
resolver ignores section numbers so renumbering cannot break wiring again. This is the
lesson: an editorial edit to prose must not be able to silently unwire a stage, and
nothing enforced that before.

### Second prose pass: the seven remaining skills

The gap named in the previous revision is closed. Prose rewritten in
`business_logic`, `race_conditions`, `csrf`, `open_redirect`, `prototype_pollution`,
`nosql_injection`, `mass_assignment`. Three of those carried defects that change what an
agent does, not merely what it knows.

**[csrf.md "SameSite Nuance"](<metis/skills/vulnerabilities/csrf.md#text=Lax-by-default cookies are sent on top-level cross-site GET but not POST>)
stated a false negative as a rule.** The line read *"Lax-by-default cookies are sent on
top-level cross-site GET but not POST"*. Chromium's Lax+POST mitigation sends a cookie **at
most 2 minutes old on a top-level cross-site POST** — the exception exists so SSO redirect
chains keep working, and it is still shipping. So the rule taught agents to skip the exact
window where a fresh session is attackable, and to conclude "Lax blocks it" from an old
cookie. Rewritten with the two-minute rule, the *test with a cookie you minted seconds ago
and re-run past the two-minute mark* procedure (the difference between the two results is
the proof), and the correlated traps: `SameSite=None` without `Secure` being dropped over
HTTP, and `Strict` still permitting sibling-subdomain same-site requests.

**[open_redirect.md "Allowlist Evasion"](<metis/skills/vulnerabilities/open_redirect.md#text=Substring/regex contains checks>)
had no false-positive guard.** This class produces more invalid reports than any other, and
the skill listed bypass families without saying that the oracle is where the browser *lands*.
Added the measured resolution table: `//evil.example`, `/\evil.example`, `https://good@evil`,
`https://evil#@good` and `good.evil.example` all resolve off-origin (**real**), while
`https:evil.example` resolves to `https://good.example/evil.example` and is **not a finding**.
Also added the two string-check defeats it was missing (fragment `evil#@good`, userinfo
`evil@good`) and the backslash-is-a-separator rule.

**[prototype_pollution.md](<metis/skills/vulnerabilities/prototype_pollution.md#text=Identify merge points>)
had no version cutoffs, so "it uses lodash" read as a finding and "lodash is patched" as a
kill.** Added the current table: 4.17.21 fixes `merge` but **4.17.21–4.17.22 remain exposed
through `unset`/`omit`/`pullAt`**, full fix **4.18.1** (CVE-2026-2950), jQuery `<3.4.0`, and
DOMPurify 3.0.1–3.3.3. Also replaced the value canary with the **getter canary**: a plain
`Object.prototype.x = 1` can be set by a merge on a *copy* and never read, so it cannot
distinguish "pollution happened" from "pollution is unreachable"; the getter only fires on a
real prototype-chain read, which is the gadget precondition.

The other four gained the deferral and mechanism content their tables already encoded:
`business_logic` now names the six *time-separated* invariants the synchronous matrix
cannot see (settlement vs quote, discount-at-renewal, proration, idempotency-key/body
binding, refund-after-window, actor≠approver); `race_conditions` promotes the serial
control from advice to a **gate** — *if both serial requests succeed this is
`business_logic`, not a race, stop* — with the mechanism choice stated (single-packet on
h2 first, last-byte-sync on h1, multi-socket last); `mass_assignment` adds the
persisted-after-relogin oracle, the second-order surfaces (importers, webhook consumers,
draft→publish), NestJS/EF binder specifics, and the five-shape payload ladder (top-level →
nested → bracket → array → duplicate key); `nosql_injection` was already correct that
`$where` is not dead, and gained the explicit statement that `javascriptEnabled` still
defaults true while 8.0 deprecation only logs a warning — plus `$regex` prefix extraction as
the cheapest credential recovery, which survives every `javascriptEnabled: false`
deployment.

### A lint hole found while doing it

Chasing `subdomain_takeover` turned up that the shipped resolver tolerated a **prefix**
match, so a pointer to `## DNS Indicators` resolved against a skill whose heading is
`### DNS Indicators`. That hid heading-level drift across the corpus. The resolver now
requires the same title text **and** the same level, while still tolerating a renumbered
section (inserting a heading shifts `## 6.` to `## 7.`, which is legitimate). Two
regression tests cover both directions. No corpus file needed fixing beyond
`subdomain_takeover/channel`, which is now `###`.

### Still not done

- Prose is now updated in **12 of 39** vulnerability skills (`ssrf`, `authentication_jwt`,
  `sql_injection`, `xss`, `csrf`, `open_redirect`, `prototype_pollution`, `business_logic`,
  `race_conditions`, `mass_assignment`, `nosql_injection`, plus the 4 `recipe:` frontmatter
  fixes). The remaining 27 are unchanged. Most are genuinely fine — several were already
  current or are thin tooling-style playbooks — but no claim is made that they were
  re-verified against 2026 sources.
- The **`impact` and `capture` stages still have no `reference`** in most classes. Capture
  is engine-driven so the omission is harmless there; `impact` now points at a section in
  eleven classes but not all.

### Third pass: prose attached to the stages that had none

Smoke-testing the live runtime (not just the lint) showed a gap the lints could not see:
**37 of 301 stages served no skill prose at all**, because `stage.reference` was simply
empty. Twelve of those were content-heavy — the XSS `context`, `mxss`, `csti`, `ladder` and
`impact` stages, `idor`'s `matrix`, and seven `impact` stages — meaning the agent reached
the payload step holding a table and a gate but no playbook text.

Wired all twelve. The XSS ones mattered most: `ladder` is the step that fires payloads, and
it was serving `payloads/xss_ladders` with no prose behind it. Coverage is now **264/301
stages with prose (87%)**; the remainder are `capture` (engine-driven, needs none) and a few
matrices.

### What "ready" was verified against

Not the lint — the live code path, because the lint passed while the playbook was returning
nothing:

| Check | Result |
|---|---|
| Every recipe loads and lints | 35/35, 0 errors |
| Every class serves a playbook | 35/35, no exception |
| Every referenced table serves rows | 49/49, none empty |
| Full gate→branch→capture run (xss) | passes, primitive emitted |
| Prose reaches the stage | `context` stage: 1,406 chars (was 0) |
| Recipe/skill/chain/report tests | 331 + 347 pass |
| `ruff`, `compileall` | clean |
| Packaged build carries the tables | `skills/data/**/*.yaml` in `metis.spec`, 54 files, 0 missing |

### Pre-existing failures, not from this work

`tests/test_cloud_*` has **7–10 flaky failures** (a different set each run, temp-path and ANSI
dependent). Verified by stashing all 115 changed files: the same tests fail on a clean tree.
`test_agent_browser` / `test_go_tui_runtime` were excluded because they download a browser at
import. The full suite also hangs around 76% on a network-dependent test with no timeout
plugin available, so total-suite completion was not demonstrated — the targeted suites were.

---

## 8. Other open items

- **`payloads/deserialization_gadgets`** is marked `kind: ladder` rather than the
  `gadget_chain` the recipe stage name implies, because the table vocabulary mirrors the
  recipe archetypes. The role is documented in the table header.
- Tables whose `source` is an inference rather than a fetched page say so in `proves`; those
  are candidates for a verification pass rather than restatement.
- **RFC 9700 section numbers were corrected after fetching the full text.** The TOC showed
  §4.1.2 is *implicit grant*; redirect-URI attacks on the code grant are §4.1.1 and exact
  string matching is §2.1/§4.1.3. Six citations were wrong and are now fixed. They came from
  my own drafting, not from a delegated brief.
