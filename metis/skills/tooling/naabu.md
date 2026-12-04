---
name: naabu
description: Naabu port-scanning syntax with host input, scan-type, verification, and rate controls.
---

# Naabu CLI Playbook

**Reach for naabu** for fast port discovery over a host list before any HTTP probing. It answers "which ports are open". Prefer it over nmap for breadth; use nmap for scoped verification/service enrichment.

Canonical syntax: `naabu [flags]`

Flags that matter:
- `-host <host>` / `-list, -l <file>` targets; `-p <ports>` explicit ports; `-top-ports <n>` profile; `-exclude-ports`
- `-scan-type c` CONNECT (no root) vs `syn` (root/privileged); `-Pn` skip host discovery
- `-rate <n>` packets/sec, `-c <n>` workers, `-timeout <ms>` (milliseconds!), `-retries <n>`
- `-verify` re-verify discovered open ports; `-proxy <socks5://host:port>` SOCKS5
- `-j -o <file>` JSONL output; `-silent`

Agent-safe baseline:
`naabu -list hosts.txt -top-ports 100 -scan-type c -Pn -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent -j -o naabu.jsonl`

Patterns:
- Web-ports sweep: `naabu -list hosts.txt -p 80,443,8080,8443 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent`
- Single host: `naabu -host target.tld -p 22,80,443 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify`
- SYN mode (root only): `sudo naabu -list hosts.txt -top-ports 100 -scan-type syn -rate 500 -c 25 -timeout 1000 -retries 1 -verify -silent`

**Output signal**: `host:port` pairs (JSONL objects with `-j`) — feed them straight to httpx (with `-p` for non-default web ports). `-verify` matters: unverified SYN hits include filtered/firewalled ghosts that will waste httpx/nuclei time.

Correctness rules:
- Use `-scan-type c` without root/privileged raw sockets.
- Always set `-timeout` explicitly (milliseconds) and `-rate` explicitly — defaults are unstable on shared networks.
- Keep port scope tight: explicit important ports or small `-top-ports` unless broader coverage is explicitly required. Don't spam traffic.

Failure recovery:
- Privileged-socket errors → `-scan-type c`.
- Slow/lossy scans → lower `-rate`, lower `-c`, tighten `-p`/`-top-ports`.
- Many hosts "down" → compare runs with and without `-Pn`.

Cannot do: service/version identification or NSE scripts (that's nmap's enrichment pass) — naabu finds open ports, nothing more.
