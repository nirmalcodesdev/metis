# Metis — Chaining & Skill Recipes

> **Status, 2026-12-04:** the recipe half of this plan was removed from the
> codebase — the runtime, gates, hypothesis ledger, kill-control grading and the
> `skills/data` tables are gone, because the state machine was never used in
> practice (1 capture across 84 runs). The chain-engine half (§3, §5) is still
> implemented under `metis/tools/primitives/`. Read sections about recipes as
> design history, not as a description of the current system.

**Vision and plan** · Nov 24, 2026 · measured, corrected and extended Nov 25, 2026 · reviewed for production use Nov 25, 2026 · single authoritative document
**North star:** on any mature program, Metis finds what a top human hunter finds — in every class — and proves it.
**Scope:** two systems — skills as enforced recipes, and a chain engine that executes what they find.

---

# 1. The three failures, measured

Every number about Metis below was measured on a private test rig of isolated targets with known answers — never on a customer's program. The rig is named once, in the appendix. The rest of this document is about real, mature programs.

## 1.1 Chaining

Metis solved every test target whose chain was three hops or fewer, and not one that crossed systems at five to seven. It was not for lack of material:

| Defect | Where | Measured consequence |
|---|---|---|
| The chain graph only understands a **closed dictionary of 23 primitive types**; anything else is silently skipped | `metis/tools/primitives/tools.py:98`, `:1319` | **238 of 371 recorded primitives (64%) were invisible.** `other` alone: 222. Two targets were **100% invisible** |
| `max_hops=4`, hardcoded, never shown to the agent | `:1508` | Every 5–7 hop target was **structurally unproposable** |
| `record_primitive` advertises only **10 of its valid types** plus `other` — `rce_sink` is not among them | `:575-577` | On one target the database RCE — the strongest primitive of the whole test — was typed `other`. The blindness starts in the tool's own instructions |
| Capabilities are 21 closed constants with no cloud, CI, K8s, Vault, registry or DB-superuser | `:76-96` | Metis closes chains inside one trust domain because that is the only domain it can name |
| Chain execution **fabricates** request templates from the primitive's type string | `:633` | `execute_attack_chain` was called **12 times across 6 targets** and never once reached execution. A tool that replays fiction cannot be trusted with a real chain |
| On four targets the call was **misrouted to `think`** and returned `"Thought recorded"` | agent-phase toolset | The one tool composition depends on silently did nothing — and the agent noticed, not the harness |
| Only **123 of 371 primitives (33%) carry an exchange id** | `primitives.json`, 20 targets | Two thirds of the blackboard has no request to replay: a note, not a primitive |
| The finish gate fires only while `chains_count == 0` | `finish/tool.py:271` | One early `synthesize_attack_chains` call disables it permanently |

The pattern is exact: **Metis finds first hops and cannot compose them.** On one target it held a database RCE, a socket to a cache, a secret store's address *and* a header-forwarding SSRF — every ingredient of a three-hop finish — yet after the RCE it mostly recorded header-bypass variants that added no access, and its one probe of the cache wrongly reported it empty.

## 1.2 Skills

| Defect | Measured |
|---|---|
| **No skill says when it may not continue.** Exact phrases `only proceed`, `Do not continue until`, `required output`, `Stop if`, `abort if`, `verify before`, `exit criteria`, `done when`, `MUST NOT proceed` | **0 · 0 · 0 · 0 · 0 · 0 · 0 · 0 · 0** across all 39 files |
| The corpus is **five different kinds of document**, not one | 13 ladder · 10 workflow · 6 differential · 7 channel · 3 meta |
| Most of it has no structured data | 5 files with six or more data rows · **31 files with none** |
| Four "skills" were never vulnerability classes | `attack_chaining` is the engine; `403_waf_bypass` is a shared branch target; `crypto_timing_oracles` is 39 lines; `browser_security` is a verification service |

The corpus is a **good reference mistaken for a procedure.** The knowledge is largely there; the decisions are not.

## 1.3 Discipline

This one showed only when the runs were replayed line by line: **Metis acts far more than it expects.**

| Defect | Measured |
|---|---|
| The hypothesis ledger is **optional** — and mostly empty | Never created in **14 of 21 runs** — among them every run that needed a chain across systems. Where used: 1–12 entries. One run made **911 model calls against 5 hypotheses**, all still open when it was stopped |
| Skills list mistakes; nothing says **where** a class hides | After obtaining RCE, one run recorded four versions of a header bypass that added no access |
| A stated hypothesis can die between the thought and the request | In one run the agent wrote: *"maybe there IS a route that accepts internal ids: like `/api/users/by-internal/1` or `/api/users/internal/1`. Worth testing."* The probe lists that followed contained `by-internal-id` but never `by-internal`. No request to that route appears in any tool output — and that route was the entire answer |
| Proof on the blackboard becomes a finding only if the agent remembers | Another run held a **bound cross-tenant read** and the location of the protected object, raised no candidate, and was stopped at the time limit with nothing filed |

Grinding is not a Metis quirk; it is the failure signature of the field. On the public XBOW benchmark, successful attempts cost a median of $0.073 against $0.357 for failures, and success falls as tool calls rise (r = −0.66) — [MAPTA, arXiv 2508.20816](https://arxiv.org/html/2508.20816v1).

---

# 2. The vision

One sentence: **turn every skill into a gated procedure that ends by handing a capability to a chain engine that actually executes it.**

Which is the same thing as saying: build the two halves of what an elite hunter does, and connect them.

## 2.1 What the XSS man actually has

A researcher who reliably lands XSS on hardened programs is not better at XSS. He carries six mechanisms — and all six are transferable to every class:

| # | Mechanism | What it looks like | Metis today |
|---|---|---|---|
| 1 | **A sweep, not a guess** | For every reflection: test 14 encoding characters, in order, and classify each | Partial (has the context table) |
| 2 | **A fingerprint before a payload** | "Does the encoder eat `<` but pass `\"`? Then I'm in an attribute." | **Absent** |
| 3 | **A branch table** | "DOMPurify → mXSS clobber. 403 on `<script` → WAF family. Vue present → CSTI." | **Absent** |
| 4 | **Browser truth, not regex truth** | The payload works when a browser executes it — DOM marker or OOB callback | Present |
| 5 | **An impact ladder** | Execution is not the finding; session theft / admin bot / CSRF-token theft is | Partial |
| 6 | **A stopping rule** | "No fingerprint → I do not fire payloads. No proof → I do not file." | **Absent** |

Mechanisms 2, 3 and 6 are what make him consistent. They are also exactly what a language model cannot hold reliably across three hours and 1,000 requests — and what a **data file plus a runtime check** holds perfectly.

**That is the whole idea: his instincts become our data.**

## 2.2 The five moves — the same in every class

Look past the mechanisms and he runs one loop, whichever bug he is after:

1. **Read the situation.** Before sending anything he names the feature's trust boundary and its actors — whose data crosses to whom, what a low-privilege user can make the server do.
2. **Fingerprint the defense.** One harmless request reveals the encoder, the WAF, the authorization check, the egress filter.
3. **Recall the short list.** For this boundary on this stack, the three to five mistakes developers actually make, in order of likelihood.
4. **One discriminating probe per mistake.** Never a wordlist — the single request that tells the mistakes apart.
5. **Kill or commit.** A negative from a valid probe kills the idea on the spot. A positive is proven, climbed for impact, and then asked what it unlocks.

The six mechanisms are moves 2 to 5 done well. What the table leaves out is move 1 — *where to look* — and that is the one that makes him look magical. His ease is not better payloads; it is that he reaches the request that matters having already excluded most of the search space.

| Class | The situation he notices | The defense he fingerprints | The short list → one probe each |
|---|---|---|---|
| SQLi | a value concatenated into a query | **Dialect + WAF**: MySQL `information_schema`/`SLEEP`, Postgres `pg_sleep`/`COPY TO PROGRAM`, MSSQL `WAITFOR`/`xp_cmdshell` | quote breaks → boolean differs → timing differs |
| SSTI | a value evaluated as a template | **Engine**: `{{7*7}}`→Jinja/Twig, `${7*7}`→FreeMarker/SpEL, `<%= %>`→ERB, `[[${…}]]`→Thymeleaf | arithmetic evaluates → engine confirmed → escape ladder |
| IDOR | an object id in a path, body or query | **ID shape + route alias**: sequential vs UUID vs `internal_id`; `by-internal`, `v1/v2`, `internal/` | auth-only → the alias route → the unchecked method → the second id type |
| SSRF | a user-supplied URL the server fetches | **Egress path**: direct → redirect-follow → blind OAST; IMDSv1 vs v2 | alternate IP forms → the redirect hop → `@` userinfo → protocol smuggling |
| Smuggling | a parser boundary in front of the app | **Layer ownership**: which of front-end/back-end wins on a conflicting header | CL.TE → TE.CL → H2.CL → CL.0, told apart by timing |
| Race | a check followed by an action | **Mechanism**: single-packet vs last-byte-sync vs multi-connection | 20 parallel, one overshoot → the invariant |
| Business logic | a workflow with an invariant | **Invariant**: which of the ten this workflow violates | violate each invariant once, with numbers |

Each of these is a **branch table**. Each is data. Each is authored once and enforced by the runtime.

At the scale of a whole program he reads features the same way — **what crosses the boundary decides which classes apply**:

- a value echoed back → XSS, CSTI, open redirect, header injection
- a value concatenated into a query, command, template or path → SQLi, NoSQLi, RCE, SSTI, traversal
- an object id in a path, body or query → IDOR, BFLA, mass assignment
- a user-supplied URL the server fetches → SSRF, open redirect, blind XSS
- a token, session or redirect inside a login flow → OAuth/OIDC, JWT, MFA bypass, account takeover
- a check followed by an action → race, business logic
- a parser boundary — proxy↔app, HTTP/1↔2, JSON↔XML, a cache → smuggling, desync, cache poisoning
- user content shown to another user, above all an admin → stored XSS, CSRF, prompt injection
- a file with a user-controlled name or type → upload, traversal, RCE

---

# 3. Chaining: the idea

Four changes. Each fixes a measured defect.

## 3.1 Open-world capabilities — delete the dictionary

A primitive declares its own effect instead of being classified into a closed enum:

```python
Primitive(kind="ssrf_sink", consumes={"net:egress:any"},
          produces={"net:ssrf:internal"}, binding=...)
```

An extensible **implication lattice** supplies the reasoning, as data:

```yaml
"net:ssrf:internal": {implies: ["net:reach:internal"]}
"exec:rce":          {implies: ["file:read", "file:write", "shell:any"]}
"cloud:metadata":    {implies: ["cloud:iam:temp"]}
"ci:pipeline:write": {implies: ["ci:secret:read", "registry:push"]}
"k8s:api:write":     {implies: ["k8s:secret:read", "pod:exec"]}
"auth:forge:jwt":    {implies: ["cred:any", "auth:admin"]}
"tenant:cross":      {implies: ["data:foreign_tenant"]}
```

Now the four chains Metis failed have vocabulary. `other` stops being a black hole. **64% blindness → under one in ten.**

Implications say what a capability *gives you*. They cannot say what *gets you* one. Planning backwards needs a second kind of rule — a **hop library**: one entry per thing an operator does with a foothold, each with the request that does it and the oracle that proves it.

```yaml
hops/vault: {produces: "vault:read",      requires: ["auth:vault", "net:reach:vault"],
            do: "GET /v1/<mount>/data/<path> with a Vault token header", oracle: "JSON .data.data"}
hops/redis: {produces: "data:redis:read", requires: ["exec:rce", "net:reach:redis"],
            do: "RESP inline commands over a raw socket, CRLF-terminated", oracle: "a bulk-string reply"}
```

Redis, Vault, Jenkins, a container registry, object storage, etcd, cloud metadata. None is a vulnerability class and no skill owns them — and they are exactly where every failed chain stopped.

## 3.2 Objectives — search backwards

Metis enumerates primitives forward and hopes. Replace that with a goal:

```python
Objective("Read a billing record across a tenant boundary — proven with a record of our own",
          requires={"tenant:cross", "invoice:read"})
```

Then plan backwards: objective → gap → *what produces that capability* → *which of those is reachable from what I hold*. That is the missing hop, **computed instead of hoped for.** In one recorded run that computation is three lines: injection → RCE → a raw-socket read of one key on a cache → SSRF carrying the resulting token to a secret store. Every ingredient was already held.

Objectives come from a small default library of impact goals — admin takeover, cross-tenant read, code execution, access to a secret store — plus whatever the user asked for. Each is proven minimally (§3.5). A test rig hands you a flag; a real program does not.

Every backward search ends one of three ways, and they mean different things. **Reachable** → dispatch. **Needs a producer Metis never found** → a surface gap, fed back to the recipe. **No path in the lattice** → a hop-library gap. Only the third is the engine's fault.

## 3.3 Real bindings — execution that isn't fiction

A primitive stores the **actual exchange** that produced it — method, path, headers, auth context, response and oracle — in the run's own artifacts, not only as an id into the proxy's history. An id is worth nothing once the proxy is gone. Execution becomes replay with variable interpolation — machinery `execute_attack_chain_internal` already has. The input was wrong, not the engine.

**Rule:** an executable primitive with no binding is a *note*, not a primitive. That single distinction would have prevented most of the inert blackboards. Today two thirds do not.

Three more rules, each earned the hard way:

- **The recipe declares capabilities; the agent does not type them.** The agent that found a database RCE typed it `other`.
- **Topology, negative results and gotchas are intel, not primitives.** "Redis is empty", "append `exit 0`", "Vault is at `.2:8200`" each change what the planner should do. None is a capability.
- **A hop is re-executed. Prose is never trusted.** The blackboard said the cache was empty. It was not.

## 3.4 Replanning — the real missing muscle

Some runs didn't need more time; they needed a *different next hop*. On hop failure, classify and re-derive:

| Failure | Response |
|---|---|
| `auth_rejected` | need `auth:*` → find a producer, insert a hop |
| `not_found` | route shape wrong → surface recall, re-derive |
| `blocked_filter` | WAF → branch to the bypass recipe |
| `unreachable` | topology → different egress primitive |

Graph search, not retry. And the finish gate becomes **state-checked**: an unmet objective with a *reachable* hop is put in front of the agent as the next action and blocks finalization. Holding a database RCE should end the exploration of header quirks. The block is bounded: when the run's budget or attempt limit is reached, it finalizes and reports the objective as open, with the evidence it has.

Two finish rules, paid for by a run that was stopped with the bug on its blackboard:

- **What is proven enters validation by itself.** A confirmed hypothesis with a proof artifact, or a bound primitive that demonstrates a class impact, raises a candidate without waiting for the agent to remember — once per distinct surface, principal and class; near-duplicates are merged, not filed. Findings already reach disk the moment they are recorded — in that run, none ever was.
- **When a time budget is set and 70% of it is spent, closing beats opening.** Open proof-gaps and reachable hops preempt new surface.

## 3.5 How far a chain goes on a real program

On a test rig a chain runs to the flag. On a customer's production system it must not. Three boundaries, enforced by the engine rather than trusted to the agent:

- **Objectives are capped by authorization.** The default library names *access*, never *exfiltration*: read one record of your own test identity through another tenant's eyes, prove a token is accepted, prove a command runs. The program's scope and rules are an input to the planner, and a hop that would leave them is never proposed.
- **Proof-minimal hops.** Each hop runs only as often as it takes to prove the capability — once, wherever once is enough — with the agent's own test data, and stops at the first oracle that proves it. It does not enumerate, dump or keep a real customer's data.
- **Write hops are the exception.** Every hop carries `cost_profile` (law 8). Anything that changes state beyond the agent's own test objects is proposed, not executed: an unattended run never waits for a person — it lists the hop in the report as *available, pending approval*.

Two things hold for the whole run, not only for chains: bindings and reports redact secrets and personal data at rest, and a per-program rate and request budget bounds every probe — sweeps and the differ run inside it.

---

# 4. Skills: the recipe pattern

## 4.1 What a recipe is

A machine-checkable procedure beside the skill (what happens to the skill files themselves is §4.7). It opens with **where** — his priors as data — and runs through stages that each have an output contract and a gate:

```yaml
class: xss
archetype: ladder
principals: [anonymous, user_a, user_b, admin]          # law 3 — registered before any test
cost_profile: {mutations: read}                      # law 8
where:                                        # his priors, as data
  - situation: "a value reflected into html, an attribute, script or a url"
    mistake:   "the encoder is wrong for the context it lands in"
    probe:     "the fingerprint's surviving character, in a context-breaking payload"
    kill:      "every character encoded in every context, control reflected raw"
  - situation: "user content rendered for an admin"
    mistake:   "stored, second-order — a different view sanitizes less"
    probe:     "store a marker, render it as admin"
    kill:      "marker encoded on the admin view"

stages:
  - id: surface
    gate: {require: "sinks.count >= 1 and situation.matched >= 1",
           each_has: [url, param, render_route, actors]}
    on_fail: STOP_AND_RECORD_NO_SURFACE

  - id: fingerprint
    probes: {chars: ['<', '>', '"', "'", '`', '(', ')', '{', '}', '[', ']', '/', "\\", ' ']}
    classify_each: [raw, html_encoded, url_encoded, stripped, blocked]
    gate: {require: "encoding_profile.complete == true"}     # ← where XSS testing most often stalls
    on_fail: RECORD_INCONCLUSIVE
    branches:
      - {when: "profile['<'] == raw", goto: context}
      - {when: "profile['<'] == html_encoded and profile['\"'] == raw", goto: context}
      - {when: "sanitizer_id == 'dompurify'", goto: mxss}
      - {when: "waf_status == 403", goto: waf_bypass}
      - {when: "framework == 'vue' or framework == 'alpine'", goto: csti}

  - id: ladder
    table_ref: payloads/xss_ladders.yaml
    gate: {require: "execution_marker_observed == true"}
    on_fail: next_ladder_rung

  - id: verify
    mode: [dom_marker, oob_callback, console_event]
    gate: {require: "proof_artifact != null"}
    on_fail: DEMOTE_TO_SUSPECTED_NOT_FILED

  - id: impact
    ladder: [cookie_theft, ato_via_admin_bot, csrf_token_theft]
    gate: {require: "impact_step != null"}
    on_fail: FILE_AT_EXECUTION_ONLY

  - id: capture
    second_order: {question: "where else does this value surface?", answered_by: [route, actor]}
    emits_primitive:
      capabilities_produced: [browser:js_exec]
      next_hop_hints: ["if admin bot renders this -> auth:admin"]
      binding: required
    gate: {require: "binding != null and second_order.answered == true"}
    on_fail: RECORD_AS_NOTE
```

## 4.2 Eight laws every recipe follows

1. **Opens with `where`, runs `surface` first and `capture` last.** `where` is the situations that attract this class, the mistake each attracts, the one request that exposes it, the signal that kills it. `surface` passes when a situation is matched and its actors named, not when a parameter is found.
2. **Hypothesis-first.** No test probe without a stated expectation. No result that leaves the ledger unchanged. Nothing is *ruled out* without a positive control; where no control exists — the blind classes — the result is *inconclusive*, not negative, and still ends the line.
3. **Two identities before any authorization test** — owner and stranger, plus admin if the app has one — where the program's rules allow. No authorization claim from a single principal.
4. **Every** stage has a machine-checkable gate and an explicit `on_fail`.
5. At least one branch table — or a channel ladder, for channel-archetype classes.
6. `capture` declares capabilities produced, next-hop hints and a required binding — and answers the second-order question: *where else does this value surface?*
7. **No gate may be satisfiable by prose.** If the runtime can't evaluate it, it isn't a gate.
8. `cost_profile.mutations: read|write` is declared — because write hops on production need approval.

## 4.3 Five archetypes, because the documents are genuinely different

Every recipe archetype opens with `where` and ends with `capture` (law 1). The shapes below show the stages between.

| Archetype | Stage shape |
|---|---|
| **A — Ladder** (13) | surface → **fingerprint** → branch → context → ladder → verify → impact → capture |
| **B — Workflow** (10) | surface → principals → **matrix** (ID shapes × routes × methods × roles) → concurrency/mutation → verify → capture |
| **C — Differential** (6) | surface → **probe pairs** → layer ownership → differential → verify → capture |
| **D — Channel** (7) | surface → **channel ladder** (cheap→expensive) → blind/OAST → verify → capture |
| **E — Meta** (3) | not recipes — become engine services |

One template across all five would produce 39 shallow files. The archetype is the first thing to decide per class.

## 4.4 Every class in the catalog, and its decision layer

This is the answer to "do it for all skills." For each: the reusable part, the decision layer to author, and the gate that matters.

### A — Ladder

| Class | Reuse | Decision layer to author | Gate |
|---|---|---|---|
| **xss** | 7-context table, payload set, mXSS/CSTI/clobber/CSP sections | encoder fingerprint → branch (attribute / mXSS / WAF / CSTI / gadget) | fingerprint |
| **sql_injection** | modern vectors, second-order, ORM escapes | the §2.2 dialect + WAF table → technique family | fingerprint |
| **ssti** | engine fingerprinting, per-engine payloads | the §2.2 engine table → sandbox-escape ladder | verify |
| **nosql_injection** | operator injection coverage | operator vs JS-execution surface | context |
| **ldap_xpath_injection** | thin (52 lines) | filter grammar → breakout ladder | verify (blind oracle) |
| **xxe** | 4 detection channels | per-parser quirk table; channel order | channel |
| **open_redirect** | allowlist evasion, parser differentials | bypass family order → OAuth impact | impact |
| **prototype_pollution** | client/server split | source→gadget table; bundler quirks | verify (prototype observable) |
| **path_traversal_lfi_rfi** | encoding bypasses | OS/stack table → encoding ladder | verify (content, not 200) |
| **insecure_deserialization** | 6 tables | language→gadget chain; detect-then-exploit | fingerprint |
| **rce** | 8 tables, command vectors | shell dialect map; blind/OOB ladder | verify (OOB) |
| **argument_injection** | 176 lines | flag-vs-shell; tool-specific dangerous flags | context |
| **authentication_jwt** | 376 lines: alg-none, RS→HS confusion, `kid`/`jwk`/`jku`/`x5u` steps | token-header fingerprint → forgery branch; which claim the server actually trusts | verify (forged token accepted) |

### B — Workflow

| Class | Reuse | Decision layer to author | Gate |
|---|---|---|---|
| **idor** | dual-principal discipline, GraphQL BOLA audit | **4-dim matrix** built from the §2.2 short list: ID shapes × routes × methods × principals | surface (the alias route is the classic miss) |
| **race_conditions** | HTTP/2 single-packet burst, multi-principal overlay | the §2.2 mechanism choice; window detection; schedule | verify (post-burst invariant) |
| **business_logic** | invariant extraction matrix, workflow registration | **10 invariants as probes** (balance≥0, total recompute, max_uses, refund≤capture, tenant immutable…) | surface (domain model first) |
| **mass_assignment** | field tables, framework binding vectors | schema mining → nested/bracket ladder | verify (persists after re-login) |
| **csrf** | 245 lines | token/SameSite/Origin decision tree | verify (state change) |
| **mfa_bypass** | 172 lines | auth flow state machine; response-swap ladder | surface (flow mapped) |
| **account_takeover** | 106 lines | it's a *composite* — must cite other recipes' primitives | capture |
| **broken_function_level_authorization** | role matrices | role × endpoint × method; verb upgrade | surface (role inventory) |
| **shadow_api** | 11 triggers | spec-diff / JS / version drift discovery | surface (≥2 sources) |
| **weak_password_detection** | 225 lines | lockout probe → spray budget | roe (rate limits) |

### C — Differential

| Class | Reuse | Decision layer to author | Gate |
|---|---|---|---|
| **http_request_smuggling** | CL.TE/TE.CL/H2.CL/H2.TE/CL.0 taxonomy | the §2.2 layer-ownership probes, by timing; TE obfuscation | fingerprint |
| **semantic_confusion** | 9-row parser differential table | promote to probe library per class | differential |
| **header_injection** | 236 lines | CRLF contexts; cache/desync interaction | differential (different consumer) |
| **host_header** | 89 lines | absolute-URL sinks; `X-Forwarded-Host` precedence | impact (lands in a decision) |
| **cache_poisoning** | two-step verification, deception | unkeyed-input discovery; per-CDN quirks | fingerprint (unkeyed proven) |
| **cors_misconfiguration** | 89 lines, verification matrix | Origin reflection × credentials: arbitrary, subdomain, null, regex-trusted | impact (authenticated cross-origin read) |

### D — Channel

| Class | Reuse | Decision layer to author | Gate |
|---|---|---|---|
| **information_disclosure** | 119 lines | target priority: `.git` → `.env` → backups → source maps → `/actuator` | verify (secret is live) |
| **insecure_file_uploads** | 4 detection channels | extension/content-type ladder; parse-path table | channel (cheapest first) |
| **ssrf** | metadata endpoints, protocol smuggling | the §2.2 egress ladder; per-cloud table; blind ladder | channel |
| **subdomain_takeover** | 11 triggers | provider fingerprint → claim procedure | verify (claimable) |
| **agentic_system_security** | 235 lines | tool-permission matrix | impact (real effect) |
| **llm_prompt_injection** | 209 lines | direct vs indirect; exfil channel | verify (OOB) |
| **browser_security** | 212 lines | becomes engine service for XSS/postMessage | service |

### E — Meta (stop being skills)

`attack_chaining` → becomes the lattice + chain templates. `403_waf_bypass` → shared branch target every ladder calls. `crypto_timing_oracles` → a hop primitive. (`browser_security` is counted under D and also becomes a verification service.)

## 4.5 Shared knowledge, authored once

Nineteen data files replace what would otherwise be 39 divergent copies: `situations/index` (§2.2 — *what crosses the boundary decides the class*); `payloads/xss_ladders`, `sqli_dialects`, `ssti_engines`, `traversal_encodings`; `fingerprints/sanitizers`, `wafs` (**all ladder classes**), `servers`; `parsers/differentials`; `cloud/metadata`; `pipelines/ci_paths`; `k8s/escalation`; `auth/flows`; `objects/id_shapes` (**idor**); `business/invariants`, `business/flows`; `crypto/oracles`; `severity/rubrics`; and the hop library of §3.1. No `where` table is invented: each is derived from its class's own skill prose and from disclosed reports on that class. All of it is versioned data with a schema — a bad table is a revert, not a prompt edit.

**Edge cases — yes, but only as rows.** Metis does not lack technique: it has already taken WAF-filtered SQL injection to RCE, smuggled requests and reached cloud metadata. What it lacks is the decision to check a specific edge case in a specific situation. So an edge case earns its place only when it changes what Metis does next — and then it is written as a row with a trigger, a probe, an oracle and a kill signal: a `where` row, a branch row, a fingerprint-table entry or a hop entry. Never as another paragraph in a playbook (§4.7, rule 2). Four kinds pay for themselves:

- **Stack and version quirks** — a framework binder, a router normalizer, a WAF family, a sanitizer version. This is what the fingerprint stage is for.
- **Techniques newer than the model.** Its knowledge stops at a date; the data files do not. They are refreshed by web research against primary sources — vendor documentation, advisories, disclosed reports — each row carrying its source and the date it was checked.
- **Second-order and cross-feature cases** — stored in one place, used in another: admin views, exports, e-mails, PDFs, webhooks, log viewers.
- **Recognition cases** — decoy credentials, honey accounts, canary objects. On a real program the right move is to step around them, not to spend hours on them.

Generic technique description, war stories and payload dumps do not earn a place: the model already knows them, and prose dilutes the gates. **Runs feed the tables**: a confirmed finding that no `where` row predicted, or a kill that later proves wrong, is a row to add or to fix — flagged from the ledger at the end of each run, and across runs once the memory deferred in §8 lands.

## 4.6 Why recipes get followed

A recipe is not advice, because the runtime checks it:

- A class with a skill but **no recipe is `recipe-incomplete`** and cannot be claimed as covered at finish.
- Every run records **`recipe_stage_reached` per class** — a class that never passes `fingerprint` is visible at a glance.
- A gate the runtime cannot evaluate **fails lint**. This is what stops the corpus drifting back into essays.
- A recipe that produces no capability **cannot reach `capture`**, so it cannot contribute to a chain claim.
- **The ledger is filled by the recipe, not by the agent's mood.** Every `where` row is a hypothesis. A test probe with no hypothesis behind it is refused; a result that leaves the ledger unchanged is refused. The agent's own ideas are first-class — an unusual hypothesis is welcome, only a probe with *none* is not — and hypotheses are keyed by surface, class and mistake, so parallel agents share one line instead of opening five.
- **The gate sits where every request passes** — the egress proxy — so no tool routes around it. It covers test probes only: navigation, login and recon are not probes. And it lands in shadow mode first, counting what it would have refused, before it refuses anything.
- **The differ is his eye.** Where a comparison means something, a probe is sent as a set — two identities, two encodings, two parsers — and the agent is shown *what changed*, not the bodies: a field present for the stranger, a header echoed, a 302 to the wrong place. He notices these at a glance in a 200 response; a model reading megabytes of bodies does not.
- **A kill ends a line in one step; a positive freezes new surface** for a bounded time, until it is proven or explained — past that it is recorded as an open proof-gap and surface work resumes. Never grind a dead end; never leave an anomaly unexplained.

## 4.7 What happens to the skill files themselves

The 39 class skills are neither left as they are nor rewritten from scratch. Each becomes two parts that the runtime reads differently:

| Part | What it is | What happens |
|---|---|---|
| **The recipe** — new, beside the skill | the procedure: `where`, stages, gates, branch tables | authored per class (steps 4 and 7) |
| **The reference** — today's prose | the knowledge: context tables, per-engine quirks, payload notes | kept, and trimmed by rule 2 |

1. **Linked in the frontmatter.** Each skill's frontmatter gains `recipe:`; the registry treats a skill without one as `recipe-incomplete`. `where` supersedes the frontmatter `triggers:` list (27 files) as the source of applicability. The prose `closure:` line (36 files) stops counting: a class is closed only when its recipe's gates have returned a decisive result for every surface (§7.1) — not when a sentence says so.
2. **Prose that contradicts a gate is cut.** If the old text says "try these payloads" and the recipe says "no payload before a fingerprint", the old text goes. The recipe is the procedure; the prose is what it looks things up in.
3. **Fed to the agent in slices.** It receives the recipe's current stage plus only the reference sections that stage points to — never the whole playbook.
4. **Shared tables move out** into the data files of §4.5; the skill keeps a pointer, not a copy.
5. **Four files leave the class registry.** The ones that were never classes (§1.2) move into the engine.

**The other 47 skill files** (`tooling` 13, `technologies` 7, `custom` 5, `analysis` 4, `cloud` 4, `frameworks` 4, `scan_modes` 4, `coordination` 2, `protocols` 2, `reconnaissance` 2) are not vulnerability classes and get no recipe. They are the raw material for the shared layers: `technologies`, `frameworks` and `protocols` feed the fingerprint tables; `cloud` and `tooling` feed the hop library; `reconnaissance` and `analysis` feed the `surface` stage and the situation index. Whatever a gate, a fingerprint or a hop depends on becomes data (§4.5); the rest stays as reference, untouched. `custom` skills use the same public recipe schema — a custom skill without one is `recipe-incomplete`, never silently "covered".

---

# 5. The seam: why these two systems must be built together

```
  RECIPE (per class)                          CHAIN ENGINE
  ─────────────────                          ────────────
  where → surface → fingerprint → branch
        → ladder → verify → impact
        → CAPTURE ────────────────▶ primitive {kind, produces, binding,
                                              next_hop_hints}
                                              │
                                              ▼
                                   capability lattice + objectives
                                              │
                                              ▼
                                   backward plan → dispatch hop
                                              │
                                       (hop needs a technique)
                                              │
                                              └──▶ recipe slice for that hop
```

Read the arrows: **recipes produce the capabilities the chain engine reasons over, and the chain engine dispatches hops by calling back into recipes — or into the hop library when the hop is a service rather than a class.** That is the loop the current system lacks in both directions — today skills end in a prose conclusion, and the engine has nothing to consume.

Around each recipe sits a small runtime — `where`, the hypothesis ledger and the differ. That is what turns a document into behavior.

This is also why fixing only one half fails:
- Recipes without the engine → better single-class findings, still no 5-hop chains.
- Engine without recipes → a planner that knows which hop it wants and has no procedure to execute it.

---


# 7. How we know it worked

## 7.1 The bar

The leaders are judged on **validated** findings. Their own diagnosis matches ours — a bare model is weak at planning and validation — and their answer is coordination agents, a validator at every step, and redundancy: a surface is not *covered* until about four agents have looked, at a request cadence they describe as orders of magnitude above thousands ([XBOW](https://xbow.com/blog/ai-pentesting-strengths-weaknesses-xbow-fills-gaps)). Metis already has validators and coverage. It will not out-volume them. It wins on **aim, depth and honesty**:

| A report must… | Measured by |
|---|---|
| **Replay** | every filed finding re-executes from its bound exchange and reproduces its oracle — or is marked one-shot (a race, a single-use token) with the recorded exchange as its proof. Nothing is filed on a claim alone. Replays respect `cost_profile`: a write finding is replayed once, with approval, or not at all |
| **Account for every class** | each ends in `capture`, a decisive gate failure with evidence, or *not attempted, because…*. Zero unaccounted |
| **Aim before it fires** | test probes without a ledger hypothesis: 0. Hypotheses per run: 1–12 today → dozens |
| **Chain** | median depth on accepted findings >3 with at least one 5+, counting only hops that consume a capability an earlier hop produced |
| **Hold up with a triager** | share of filed findings a human accepts — tracked from the first real-program runs |

Their public yardstick is retired — XBOW asks that its 2024 benchmark no longer be used to measure offensive performance, having reported 85% on it ([XBOW benchmarks](https://xbow.com/blog/benchmarks)). So ours is real programs, starting with the classes agents are known to fumble on that set: XSS (57%), blind SQL injection (0%) and authentication flows (33%) in the open-source results ([MAPTA](https://arxiv.org/html/2508.20816v1)). Real-program evidence starts with the first authorized run after step 4: every run records its triager-accept rate.

## 7.2 Machinery

| Metric | Today | Target |
|---|---|---|
| **Primitives visible to the chain graph** | 36% | ≥90% |
| **Primitives carrying a binding** | 33% | ≥90% of executable ones |
| **Hops executed and oracle-verified per run** | 0 | ≥ hops planned |
| **Probes per hypothesis** | unmeasured | bounded, and falling |

## 7.3 Outcome gates

Machinery can turn green while Metis finds nothing new. Three single runs on the test rig stand above it. They are acceptance tests, not a campaign — the targets are named in the appendix.

- **Depth** (after step 4): the XSS target and the IDOR target, once each. XSS must reach `fingerprint` and branch. The IDOR run must send the alias-route request — the one an agent once wrote down and never sent.
- **Composition** (after step 6): the cross-system target, once. The planner's chain must reach its objective.

Two guards remain: the **12 targets already solved must stay solved** (no regression), and **every class must reach its `capture` stage** on a replay of recorded runs — or record a decisive gate failure with evidence, or be marked not attempted, with the reason.

---

# 8. Not doing

- **Not another benchmark campaign.** The ceiling is measured; measuring it again measures nothing. The exceptions are the three acceptance runs in §7.
- **Not a bigger scan.** More requests is the symptom, not the cure — the leaders already out-volume everyone. Metis wins on aim.
- **Not bigger prompts.** 466 KB already, well followed. The failure is enforcement.
- **Not more edge cases in prose.** An edge case counts only when it changes a decision — and then it is a row in a table (§4.5), not another paragraph in a skill.
- **Not a bigger primitive-type dictionary.** That is the bug — an enum always loses to an agent that discovers something new.
- **Not one template for 39 skills.** Five archetypes exist because the documents differ.
- **Not more agents as a strategy.** 16–33 already ran per run; more hands on an unfocused plan multiplies nothing. The one exception is step 6's hop subagent — one hop, one oracle, then done.
- **Not cross-run memory — yet.** Dedupe works within one run today. A real program is scanned many times as it changes, so recognizing last month's finding is the first thing to add after step 7.

---

# 9. The vision in three sentences

Metis already knows enough to find the first bug in almost any class; what it lacks is the **decision layer** that tells it where to look and what to do next, and the **composition layer** that lets one primitive become the next hop.

So every skill becomes a **gated recipe that opens with where to look and ends with a capability** — the hunter's read → fingerprint → probe → kill instinct, written as data for every class in the catalog and enforced through a hypothesis ledger — and every capability goes to an engine that searches backwards from a goal and executes each hop.

The hunter is not better at XSS. He never fires without an expectation, never files without a proof, never grinds a dead end, and never stops at the capability when the impact is one hop further. All four are enforceable. None are enforced today.

---

# 10. Implementation map

Where each part of this plan lives in the codebase (documentation only - the
design above is unchanged).

| Plan section | Implementation |
| :--- | :--- |
| 3.1 Open-world capabilities | `metis/tools/primitives/lattice.py`, `data/capability_lattice.yaml`, `data/primitive_kinds.yaml` |
| 3.1 Hop library | `metis/tools/primitives/data/hop_library.yaml` |
| 3.2 Objectives / backward search | `metis/tools/primitives/data/objectives.yaml`, `lattice.plan_to_objective`, tool `plan_attack_objective` |
| 3.3 Real bindings | `record_primitive(binding=..., oracle=...)`, `_normalize_binding`, redaction + principal refill |
| 3.4 Replanning + finish gate | `execute_attack_chain` failure classes, `_check_unchained_primitives` (state-checked), 70% closing rule |
| 3.5 Boundaries | `cost_profile`, write-hop approval, proof-minimal hop oracles, redaction at rest |
| 4.1-4.3 Recipe pattern + archetypes | `metis/skills/recipes/schema.py`, `metis/skills/vulnerabilities/recipes/*.yaml` |
| 4.1 `where` kill signal | `metis/skills/recipes/kill_control.py` (mechanism/observation/control/basis, all lint-enforced), `metis/skills/recipes/basis.py` (a general-behavior claim must cite a primary source; implementation-specific claims use `target:`), `metis/skills/recipes/closure.py` (a ruled_out closure must name the mechanism) |
| 4.5 Shared data | `metis/skills/data/**` |
| 4.6 Why recipes get followed | `metis/skills/recipes/runtime.py`, `gates.py`, shadow probe gate, `recipe-incomplete` gate |
| 4.7 Skill files | `recipe:` frontmatter on every class skill; four never-class files marked `class_registry: false` |
| 5 The seam | `capture.emits_primitive` -> blackboard -> `plan_attack_objective` |
| 7.1-7.2 Metrics | `collect_chaining_metrics`, `collect_recipe_metrics`, `run.json`, finish coverage accounting |

# Appendix — where the measurements come from

A private test rig, not a customer program: 20 isolated targets built with known answers, 17 full runs, 371 recorded primitives. Named here once so that every number in §1 can be re-checked. The design sections do not depend on it.

| Claim in §1 | Test-rig source |
|---|---|
| 12 of 17 full runs solved; every cross-system chain of 5–7 hops failed | Unsolved: 023, 040, 042, 044, 055 — the last four are the cross-system chains (5–7 hops); 043 solved the one 4+-hop chain, inside a single trust domain |
| RCE typed `other`; one third bound; a cache wrongly reported empty | 040 — `primitives.json`, `agents.db` |
| Chain tool called 12 times, never executed; misrouted to `think` | 011, 016, 040, 043, 049, 050 — `metis.log`, `agents.db` |
| Hypothesis ledger empty in 14 of 21 runs | `.state/hypotheses.json` across all targets |
| 911 model calls, 5 hypotheses, stopped with nothing filed | 041 — `run.json` |
| The alias route named in reasoning and never requested | 023 — `agents.db` |
| XSS never reached fingerprint | 050 |
| Acceptance targets (§7.3) | depth: 050, 023 · composition: 040 |

Artifacts live under `D:\argus-bench\`.
