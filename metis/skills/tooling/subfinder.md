---
name: subfinder
description: Subfinder passive subdomain enumeration syntax, source controls, and pipeline-ready output patterns.
---

# Subfinder CLI Playbook

**Reach for subfinder** as the first, passive step of subdomain enumeration — zero traffic to the target, fast scope expansion. It answers "what subdomains are publicly recorded". Always follow with `httpx` for liveness; never test anything subfinder emits without probing it first.

Canonical syntax: `subfinder [flags]`

Flags that matter:
- `-d <domain>` / `-dL <file>` targets; `-all` include all sources; `-recursive` recursive-capable sources
- `-s`/`-es` include/exclude specific sources; `-rl <n>` global rate limit, `-rls <source=n/s,...>` per-source
- `-nW, -active` only resolvable subdomains (active resolution — can drop passive-only hits)
- `-proxy <url>`; `-timeout <seconds>`; `-max-time <minutes>` overall cap
- `-o <file>`; `-oJ, -json` JSONL; `-cs, -collect-sources` source attribution (JSON output only)

Agent-safe baseline:
`subfinder -d example.com -all -recursive -rl 20 -timeout 30 -silent -oJ -o subfinder.jsonl`

**Output signal**: plain subdomain lines (or JSONL with `-cs` naming which source found each). Low counts are often config, not target: many sources require API keys in the provider config — verify before concluding a small surface.

Correctness rules:
- `-cs` only works with JSON output (`-oJ`).
- Keep passive enumeration passive; use `-nW` only when you need active filtering and accept the loss of passive-only hits.
- Pipeline: `subfinder → httpx → (nuclei/katana)`; keep output files explicit for chaining.

Failure recovery:
- Low results → rerun with `-all`, check provider config/API keys.
- Provider errors → lower `-rl`, apply `-rls` per source.
- Runs too long → narrow scope or split domain batches.

Cannot do: it will not find subdomains absent from passive sources (brute force/permutation needs other tooling), prove liveness, or rank importance — it is one input to surface mapping, not the map.
