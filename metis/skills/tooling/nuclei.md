---
name: nuclei
description: Exact Nuclei command structure, template selection, and bounded high-throughput execution controls.
---

# Nuclei CLI Playbook

**Reach for nuclei** for templated vulnerability checks across a target list — CVEs, misconfigurations, exposed panels, default creds — but only with template selection aligned to confirmed fingerprints. It answers "which known-bad patterns are present".

Canonical syntax: `nuclei [flags]`

Flags that matter:
- `-u`/`-l` targets; `-im, -input-mode` list/burp/jsonl/yaml/openapi/swagger
- Template selection (always provide one): `-t <path|tag>`, `-tags <list>`, or `-as, -automatic-scan` (tech-mapped)
- `-s, -severity` filter; `-ni, -no-interactsh` disable OAST callbacks; `-stats` progress
- Rate controls: `-rl, -rate-limit`, `-c, -concurrency`, `-bs, -bulk-size`, `-timeout`, `-retries`
- `-silent -j -o <file>` JSONL findings-only output

Agent-safe baseline:
`nuclei -l targets.txt -as -s critical,high -rl 50 -c 20 -bs 20 -timeout 10 -retries 1 -silent -j -o nuclei.jsonl`

Patterns:
- Tag-driven: `nuclei -l targets.txt -tags cve,misconfig -s critical,high,medium -silent`
- Explicit templates: `nuclei -l targets.txt -t http/cves/ -rl 30 -c 10 -bs 10 -j -o nuclei_templates.jsonl`
- Deterministic non-OAST run: add `-ni`.

**Output signal**: JSONL findings with matched template, URL, and extracted data. **Every match is an unverified lead, not a finding** — confirm against a counterevidence baseline (nonexistent-path 404 comparison, body verification) before reporting; commodity sweeps against bespoke apps generate WAF blocks and false positives with near-zero signal.

Correctness rules:
- Template selection must match fingerprints: run `-tags cve` or product-specific templates only when fingerprinting confirms a matching third-party product. No blind CVE sweeps.
- Keep `-rl`, `-c`, `-bs` explicit; conservative `-retries 1` unless transport instability is proven.
- On WAF-protected targets: `-rl 15 -c 5`.
- Use `-ni` when outbound interactsh/OAST traffic is not expected or allowed.

Proxy load discipline (all traffic already flows through Caido):
- Worker count is `-c` × `-bs`; stay at or below `-rl 50 -c 20`, dropping to `-rl 15 -c 5` if `list_requests` shows the proxy struggling.
- Mid-sweep connection errors = proxy saturated/restarting — pause, resume narrowed, don't re-run the full sweep.

Failure recovery:
- Performance degrades → lower `-c`/`-bs` before `-rl`.
- Proxy tools report "no project selected", database errors, or a suddenly empty site map → call `repair_proxy_project` once and retry; captured traffic and evidence ids survive. Never drive `caido-cli` by hand.
- Empty findings → verify template selection; long duration → stricter `-t`/`-tags`/`-s` filters and smaller target set.

Cannot do: it proves only what its templates encode — bespoke business logic, multi-step chains, and anything requiring session state need manual/scripted testing.
