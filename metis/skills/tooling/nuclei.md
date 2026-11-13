---
name: nuclei
description: Exact Nuclei command structure, template selection, and bounded high-throughput execution controls.
---

# Nuclei CLI Playbook

Official docs:
- https://docs.projectdiscovery.io/opensource/nuclei/running
- https://docs.projectdiscovery.io/opensource/nuclei/mass-scanning-cli
- https://github.com/projectdiscovery/nuclei

Canonical syntax:
`nuclei [flags]`

High-signal flags:
- `-u, -target <url>` single target
- `-l, -list <file>` targets file
- `-im, -input-mode <mode>` list/burp/jsonl/yaml/openapi/swagger
- `-t, -templates <path|tag>` explicit template path(s)
- `-tags <tag1,tag2>` run by tag
- `-s, -severity <critical,high,...>` severity filter
- `-as, -automatic-scan` tech-mapped automatic scan
- `-ni, -no-interactsh` disable OAST/interactsh requests
- `-rl, -rate-limit <n>` global request rate cap
- `-c, -concurrency <n>` template concurrency
- `-bs, -bulk-size <n>` hosts in parallel per template
- `-timeout <seconds>` request timeout
- `-retries <n>` retries
- `-stats` periodic scan stats output
- `-silent` findings-only output
- `-j, -jsonl` JSONL output
- `-o <file>` output file

Agent-safe baseline for automation:
`nuclei -l targets.txt -as -s critical,high -rl 50 -c 20 -bs 20 -timeout 10 -retries 1 -silent -j -o nuclei.jsonl`

Common patterns:
- Focused severity scan:
  `nuclei -u https://target.tld -s critical,high -silent -o nuclei_high.txt`
- List-driven controlled scan:
  `nuclei -l targets.txt -as -rl 50 -c 20 -bs 20 -timeout 10 -retries 1 -j -o nuclei.jsonl`
- Tag-driven run:
  `nuclei -l targets.txt -tags cve,misconfig -s critical,high,medium -silent`
- Explicit templates:
  `nuclei -l targets.txt -t http/cves/ -t dns/ -rl 30 -c 10 -bs 10 -j -o nuclei_templates.jsonl`
- Deterministic non-OAST run:
  `nuclei -l targets.txt -as -s critical,high -ni -stats -rl 30 -c 10 -bs 10 -timeout 10 -retries 1 -j -o nuclei_no_oast.jsonl`

Critical correctness rules:
- Provide a template selection method (`-as`, `-t`, or `-tags`); avoid unscoped broad runs.
- Keep `-rl`, `-c`, and `-bs` explicit for predictable resource use.
- Use `-ni` when outbound interactsh/OAST traffic is not expected or not allowed.
- Use structured output (`-j -o <file>`) for automation.

Usage rules:
- **Target-aligned template selection (No blind CVE sweeps on bespoke apps)**: Run `-tags cve` or product-specific templates only when fingerprinting confirms a matching third-party COTS product or service. Firing broad commodity CVE sweeps against bespoke SaaS endpoints generates WAF blocks and false positives with near-zero signal.
- **Every Nuclei match requires manual/scripted verification**: Treat `nuclei` hits as unverified leads; always confirm against the `counterevidence` baseline (e.g. non-existent path 404 comparison and body verification) before reporting.
- Start with severity/tags/templates filters to keep runs explainable and use conservative rate limits (`-rl 15 -c 5`) on WAF-protected targets.
- Keep retries conservative (`-retries 1`) unless transport instability is proven.
- Do not use `-h`/`--help` for routine operation unless absolutely necessary.

Proxy load discipline (every request already flows through the in-container Caido proxy):
- All sandbox HTTP(S) traffic is intercepted and persisted by the Caido sidecar, so template sweeps multiply proxy load by `-c` × `-bs` workers. Stay at or below `-rl 50 -c 20`; if `list_requests` shows the proxy struggling, drop to `-rl 15 -c 5` before continuing.
- If requests fail with connection errors mid-sweep, the proxy is saturated or restarting — pause a few seconds and resume with a narrowed template set instead of re-running the full sweep.

Failure recovery:
- If performance degrades, lower `-c/-bs` before lowering `-rl`.
- If proxy tools report "no project selected", a database error, or a suddenly empty site map, call `repair_proxy_project` once and retry the sweep — the proxy state is restored in place and captured traffic (and evidence ids) survive. Do not try to drive `caido-cli` or its API by hand.
- If findings are unexpectedly empty, verify template selection (`-as` vs explicit `-t/-tags`).
- If scan duration grows, reduce target set and enforce stricter template/severity filters.

If uncertain, query web_search with:
`site:docs.projectdiscovery.io nuclei <flag> running`
