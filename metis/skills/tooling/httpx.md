---
name: httpx
description: ProjectDiscovery httpx probing syntax, exact probe flags, and automation-safe output patterns.
---

# httpx CLI Playbook

**Reach for httpx** to turn a host/subdomain list into live web services with fingerprints — status, title, server, tech stack — and to feed the survivors to nuclei or crawling. It answers "which of these is actually serving HTTP(S), and what is it".

Canonical syntax: `httpx [flags]`

Flags that matter:
- `-u <url>` / `-l <file>` targets; `-path <path_or_file>` probe specific paths; `-p, -ports` custom ports
- Probes: `-sc` status, `-title`, `-server`, `-td` tech detect, `-ip`, `-cdn`, `-location`, `-fr` follow redirects
- Scheme behavior: default probes HTTPS first and falls back to HTTP. `-nf, -no-fallback` disables that fallback; `-nfs, -no-fallback-scheme` probes only the scheme as given. Use them when you need exact scheme probing, not default convenience.
- `-mc`/`-fc` status matchers/filters; `-fd` filter near-duplicate responses
- `-proxy, -http-proxy <url>` route through proxy; `-rl <n>` rate cap, `-t <n>` threads, `-timeout <seconds>`, `-retries <n>`
- `-j, -json` JSONL output; `-o <file>`; `-sr -srd <dir>` store raw request/response artifacts for later parsing; `-irr` include full request/response in JSONL

Agent-safe baseline:
`httpx -l hosts.txt -sc -title -server -td -fr -timeout 10 -retries 1 -rl 50 -t 25 -silent -j -o httpx.jsonl`

Patterns:
- Known admin paths: `httpx -l hosts.txt -path /,/login,/admin -sc -title -silent -j -o httpx_paths.jsonl`
- Vhost detection: `httpx -l hosts.txt -vhost -sc -title -silent -j -o httpx_vhost.jsonl`
- Response-storage pass for downstream JS/route extraction: `httpx -l hosts.txt -fr -sr -srd recon/httpx_store -sc -title -server -cl -ct -location -probe -silent`

**Output signal**: one line (or JSONL object) per live host — `URL [status] [title] [server] [tech]`. `-probe` distinguishes "host up, HTTP failed" from "no service"; a `-title` like "Dashboard"/"Sign in" on an unexpected host is a priority lead.

Correctness rules:
- `-j -o <file>` for machine parsing; keep `-rl`/`-t` explicit for reproducible throughput.
- Keep `-path`/`-ports` scope tight to avoid scan inflation.
- Prefer the `-proxy` flag over env vars when only httpx traffic should be proxied.

Failure recovery:
- Too many timeouts: lower `-rl`/`-t`, raise `-timeout`.
- Noisy output: add `-fc`/`-fd`.
- HTTPS-only probing missing HTTP services: rerun with `-nf` (avoid `-nfs`).

Cannot do: content discovery (use ffuf/katana), vulnerability verification (use nuclei + manual checks), or JS parsing.

Companion: `wafw00f <url>` fingerprints the WAF/CDN in front — run once after httpx confirms the host is live; the WAF identity decides whether to throttle fuzzing, swap payload sets, or assume blocking.
