---
name: nmap
description: Canonical Nmap CLI syntax, two-pass scanning workflow, and sandbox-safe bounded scan patterns.
---

# Nmap CLI Playbook

**Reach for nmap** for scoped verification and service/script enrichment of targets naabu already found open — version detection (`-sV`), default NSE scripts (`-sC`). For broad port discovery, naabu is the better first pass.

Canonical syntax: `nmap [Scan Type(s)] [Options] {target specification}`

Flags that matter:
- `-n` skip DNS; `-Pn` skip host discovery when ping is filtered
- `-sS` SYN scan (root) vs `-sT` connect scan (no root); `-sV` versions; `-sC` default scripts
- `-p <ports>` (or `-p-` full range — avoid in sandbox) / `--top-ports <n>`; `--open` only open ports
- `-T4` timing; `--max-retries`, `--host-timeout`, `--script-timeout` bounds
- `-oA <prefix>` normal/XML/grepable artifacts

Agent-safe baseline:
`nmap -n -Pn --open --top-ports 100 -T4 --max-retries 1 --host-timeout 90s -oA nmap_quick <host>`

Two-pass workflow:
1. Discovery: `nmap -n -Pn --top-ports 100 --open -T4 --max-retries 1 --host-timeout 90s <host>`
2. Enrichment on discovered ports only: `nmap -n -Pn -sV -sC -p <comma_ports> --script-timeout 30s --host-timeout 3m -oA nmap_services <host>`
3. No-root fallback: use `-sT`.

**Output signal**: `-sV` service/version lines that turn "port 8080 open" into "Apache Tomcat 9.0.83" — a version string is a CVE lookup input; `-sC` output surfaces default-config issues (anonymous FTP, open relays, weak TLS). Add `-n` by default in automation to avoid DNS delays.

Correctness rules:
- Always set target scope explicitly and a `--host-timeout` boundary; add `--script-timeout` whenever NSE runs.
- Avoid exhaustive sweeps (`-p-`, wide host ranges) in sandboxed runs unless explicitly required — start with the smallest port set that answers the question.
- Use `-oA` for reusable artifacts.

Failure recovery:
- Host appears down → rerun with `-Pn`.
- Scan stalls → tighten scope, lower retries.
- Scripts run long → `--script-timeout`.

Cannot do: it does not fuzz content, crawl, or verify app-layer vulnerabilities — and unscoped `-sC` against fragile targets can disrupt services; keep scripts bounded and targeted.
