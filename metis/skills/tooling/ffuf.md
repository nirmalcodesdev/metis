---
name: ffuf
description: ffuf fuzzing syntax with matcher/filter strategy and non-interactive defaults.
---

# ffuf CLI Playbook

**Reach for ffuf** when you need surgical fuzzing of any input position — path, header, vhost, body parameter — with precise match/filter control. For a quick broad directory sweep with no setup, use `dirsearch -u <url> -e php,html,js,json` instead.

Canonical syntax: `ffuf -w <wordlist> -u <url_with_FUZZ> [flags]`

Flags that matter:
- `-u` target URL containing `FUZZ` at the mutation point; `-w <file>` wordlist (map keyword: `-w file:KEYWORD`)
- `-mc`/`-fc` match/filter status codes; `-fs <size>` filter by body size; `-ac` auto-calibration
- `-t <n>` threads, `-rate <n>` request rate, `-timeout <seconds>`
- `-x <proxy_url>` upstream proxy; `-H` headers; `-X`/`-d` for non-GET fuzzing
- `-recursion -recursion-depth <n>`; `-ignore-body` skip response bodies
- `-noninteractive` mandatory in agent runs; `-o <file> -of json` structured output

Agent-safe baseline:
`ffuf -w wordlist.txt -u https://target.tld/FUZZ -mc 200,204,301,302,307,401,403,405 -ac -t 20 -rate 50 -timeout 10 -noninteractive -of json -o ffuf.json`

Patterns:
- Vhosts: `ffuf -w vhosts.txt -u https://target.tld -H 'Host: FUZZ.target.tld' -fs 0 -ac -noninteractive`
- POST body: `ffuf -w payloads.txt -u https://target.tld/login -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d 'username=admin&password=FUZZ' -fc 401 -noninteractive`

**Output signal**: JSONL entries whose URL/status/size survive auto-calibration — those are the deltas worth checking by hand. `-ac` on a random nonexistent path absorbs SPA catch-all `200` shells and uniform JSON error wrappers; without it, everything "exists".

Correctness rules:
- `FUZZ` (or the mapped `KEYWORD`) must appear exactly at the mutation point in URL/header/body.
- Always `-noninteractive` in scripts — console mode swallows subsequent shell commands. If ffuf drops into interactive mode, `C-c` and rerun.
- Start conservative (`-rate 20 -t 10`) on WAF-protected targets; scale only when tolerance is known.

Proxy load discipline (all sandbox HTTP(S) traffic already flows through Caido):
- `-t 40 -rate 200` multiplies proxy load by your thread count. Ceiling `-t 10 -rate 50`; scale up only after `list_requests` shows the proxy healthy.
- Connection errors mid-run = proxy saturated/restarting: drop to `-t 5 -rate 20`, wait, resume narrowed — do not re-fire the full sweep.
- Prefer `-ignore-body` and tight `-mc/-fc` on large sweeps; stored response bodies are what stalls the proxy.

Cannot do: it will not discover what your wordlist omits, parse JS for endpoints (use `katana`/`extract_endpoints_from_js`), or de-noise responses beyond `-mc/-fc/-fs/-fw` — if noise persists, tighten filters instead of increasing load.
