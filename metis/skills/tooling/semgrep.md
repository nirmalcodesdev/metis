---
name: semgrep
description: Exact Semgrep CLI structure, metrics-off scanning, scoped ruleset selection, and automation-safe output patterns.
---

# Semgrep CLI Playbook

**Reach for semgrep** as the first static-triage pass on source: pattern-based detection of injection sinks, auth gaps, secrets, and OWASP issues with `repo:line` output that maps directly to hypotheses. It answers "where are the risky patterns" — not "is this exploitable".

Canonical syntax: `semgrep scan [flags]`

Flags that matter:
- `--config <rule_or_ruleset>` — always explicit: `p/default` unless the task calls for narrower packs (`p/secrets`, `p/owasp-top-ten`, language packs)
- `--metrics=off` — mandatory; semgrep sends telemetry by default
- `--json --output <file>` (or `--sarif`) for machine-readable downstream processing
- `--severity <level>` filter; `--include`/`--exclude` path patterns; `--exclude-rule <rule_id>` suppress noisy rules
- `--baseline-commit <sha>` findings introduced after baseline — ideal for diff-scoped work
- `--jobs <n>`, `--timeout <seconds>` for bounded runtime; `--quiet` suppress progress noise
- `--pro` cross-file analysis (check availability explicitly); `--oss-only` fallback

Agent-safe baseline:
`semgrep scan --config p/default --metrics=off --json --output semgrep.json --quiet --jobs 4 --timeout 20 /workspace`

**Output signal**: JSON `results[]` with check_id, path, start/end lines, and match text — feed `paths.scanned`/`results[].path` into the AST pass scope and rank findings by sink danger × entrypoint reachability. Keep scanner output deduplicated and mapped to concrete code locations before handing to dynamic testing.

Correctness rules:
- Keep the target path explicit and scoped (absolute or clear workspace subpath).
- Start with `p/default`; add focused packs only when they match the target stack.
- Use `--quiet` and explicit `--jobs`/`--timeout` in automation for reproducible runs.

Failure recovery:
- Too slow → narrow target path and rulesets before touching engine settings.
- Timeouts → raise `--timeout` modestly or lower `--jobs`.
- Too broad → scope `--config`, add `--severity`, `--exclude` known-irrelevant paths.
- Pro mode fails → rerun with `--oss-only` and note the loss of cross-file coverage.

Cannot do: it proves pattern presence, not exploitability — findings are hypotheses until validated dynamically; cross-file/taint analysis requires the Pro engine, so OSS-only runs miss multi-file flows.
