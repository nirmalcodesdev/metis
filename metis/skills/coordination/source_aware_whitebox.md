---
name: source-aware-whitebox
description: Coordination playbook for source-aware white-box testing with static triage and dynamic validation
---

# Source-Aware White-Box Coordination

Use this coordination playbook when repository source code is available.

## Objective

Increase white-box coverage by combining source-aware triage with dynamic validation. Source-aware tooling is expected by default when source is available — skipping it is a coverage gap, not a shortcut.

## Workflow

### Phase 0 — Static Map (read-only, no payloads)

Build the map before anything touches the target:

1. One `semgrep` pass over the repo:
   `semgrep scan --config p/default --metrics=off --json --output semgrep.json --quiet --jobs 4 --timeout 20 /workspace/<repo>`
2. Derive the AST pass scope from semgrep, so both passes see the same code:
   `jq -r '(.paths.scanned // [.results[].path]) | unique | .[]' semgrep.json > sg-targets.txt`
   Only fall back to path heuristics (entrypoints, routes, `auth/`, `api/`, `upload/` directories) when `semgrep.json` is missing or empty.
3. One AST-structural pass over that list: `xargs -a sg-targets.txt sg run -p '<pattern>'` for structural pattern hunting, plus tree-sitter queries for route tables, handler registration, and sink symbols (`eval`, `exec`, `system`, `subprocess`, `deserialize`, SQL/query builders, template rendering).
4. One secrets pass: `gitleaks detect --source /workspace/<repo> --report-path gitleaks.json` and `trufflehog filesystem /workspace/<repo> --json > trufflehog.json` — working tree plus history coverage.
5. One dependency/misconfig pass: `trivy fs --scanners vuln,misconfig,secret /workspace/<repo>`.

### Phase 1 — Rank Hypotheses

Triage output is noise until ranked. Rank each candidate by:

- **Entrypoint reachability**: does a route, handler, consumer, or background job feed it attacker-controlled input? Unreachable sinks wait; reachable ones go first.
- **Control presence**: a sink with no sanitizer, auth check, or allowlist outranks the same sink behind three controls.
- **Blast radius**: cross-tenant data, file writes, command execution, deserialization rank above log noise.

For each surviving candidate, write the source → control → sink → impact trace as a hypothesis (`create_hypothesis`) with `repo:line` anchors, and log the ranked list to a shared note (`create_note`) so leaf workers inherit it instead of re-triaging.

### Phase 2 — Dynamic Validation

Every hypothesis gets a runtime verdict before it becomes a finding:

- Map the code path to a concrete request: endpoint, method, parameters, required session/role. If the route is not yet reachable, that mapping is the task for the dynamic agent.
- Drive the request through the proxy (curl/python via the sandbox env proxy, browser for JS-rendered flows) and capture the raw exchange as evidence.
- A decisive negative (control demonstrably enforced at runtime) closes the line — record it via `record_coverage` so nobody re-tests it. A confirmed sink reaches a report via `create_vulnerability_report` with the HTTP exchange plus the `repo:line` anchor.
- If the app cannot be stood up or reached, the complete static trace is reportable at reduced confidence with `confidence_rationale` naming the missing runtime proof; anything less certain is a `needs_follow_up` coverage row, not a report.

### Phase 3 — Feed Forward

Use source findings to sharpen the dynamic campaign: source-revealed parameter names, DTO shapes, and route tables become payload targets and endpoint selection for specialists. Fold validated endpoint lists into shared notes/coverage so black-box agents enumerate the same surface instead of rediscovering it.

## Triage Stack

- `semgrep`: security-first triage and custom pattern scans
- `ast-grep` (`sg`): structural pattern hunting and targeted repo mapping
- `tree-sitter`: syntax-aware parsing for symbol and route extraction
- `gitleaks` + `trufflehog`: complementary secret detection (working tree and history)
- `trivy fs`: dependency, misconfiguration, license, and secret checks

Coverage target per repository: one `semgrep` pass, one AST structural pass (`sg` and/or `tree-sitter`), one secrets pass (`gitleaks` and/or `trufflehog`), one `trivy fs` pass. Keep AST artifacts bounded and query-driven — target relevant paths and sinks first; avoid whole-repo generic function dumps.

## Agent Delegation Guidance

- Keep child agents specialized by vulnerability/component as usual.
- For source-heavy subtasks, prefer creating child agents with `source_aware_sast` skill.
- Static triage runs before spawning dynamic specialists; hand each dynamic worker the ranked hypotheses for its area, not the raw scanner JSON.
- One agent owns the triage stack per repo — parallel duplicate semgrep/sg passes over the same tree burn budget and produce conflicting output files.

## Validation Guardrails

- Static findings are hypotheses until validated. No report without runtime evidence (or a reduced-confidence trace with named gap).
- Scanner output maps to concrete code locations; deduplicate before handing off.
- A clean static pass is not a security verdict — it means the patterns you knew how to write found nothing. Dynamic testing still runs.
