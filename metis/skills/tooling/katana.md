---
name: katana
description: Katana crawler syntax, depth/js/known-files behavior, and stable concurrency controls.
---

# Katana CLI Playbook

**Reach for katana** to map an app's URL surface: crawl pages, parse JS for endpoints, and pick up robots.txt/sitemap references. It answers "what URLs and endpoints exist here". For deep JS-only endpoint mining, pair it with `extract_endpoints_from_js` / `harvest_source_maps`; for an alternate second pass when output looks thin, use `gospider -s <url> -d 3 -c 10 -t 20` or `~/tools/JS-Snooper/js_snooper.sh <domain>` / `~/tools/jsniper.sh/jsniper.sh <domain>` (both take a bare domain and handle JS discovery internally).

Canonical syntax: `katana [flags]`

Flags that matter:
- `-u`/`-list` targets; `-d, -depth <n>` crawl depth; `-jc, -js-crawl` parse JS for endpoints; `-jsl, -jsluice` deeper JS parsing (memory intensive)
- `-kf, -known-files <all|robotstxt|sitemapxml>` known-file mode (keep depth ≥ 3 so they're covered)
- `-hl, -headless` + `-sc, -system-chrome` headless crawling; `-xhr, -xhr-extraction`; `-ho <csv>` extra Chrome options (e.g. `proxy-server=http://127.0.0.1:48080`); `-cdd <dir>` persist browser profile
- Scope/volume caps: `-mdp, -max-domain-pages <n>` page cap, `-fsu, -filter-similar`, `-fs, -field-scope <dn|rdn|fqdn|regex>` (default `rdn` = root domain + ALL subdomains — use `-fs fqdn` to stay on-host), `-ct, -crawl-duration`, `-ef, -extension-filter`
- Output shaping: `-f url` plain URL list, `-or`/`-ob` omit raw/body from JSONL, `-mrs` cap per-response bytes, `-silent -j -o <file>`
- `-proxy <url>` single proxy URL string; `-c/-p/-rl` concurrency, parallelism, rate cap; `-timeout`, `-retry`

Agent-safe baseline:
`mkdir -p crawl && katana -u https://target.tld -d 3 -ct 10m -mdp 2000 -fsu -jc -kf robotstxt -c 10 -p 10 -rl 50 -timeout 10 -retry 1 -ef png,jpg,jpeg,gif,svg,css,woff,woff2,ttf,eot,map -silent -j -o crawl/katana.jsonl`

**Output signal**: JSONL records (or `-f url` list) of discovered endpoints, with `xhr` records flagging API calls the SPA makes. Before running, plan for volume — katana has NO default page cap.

Keeping output small:
- Bound scope: `-fs fqdn`, `-mdp`, `-fsu`, `-ct`/`-d`; emit `-f url` when you only need endpoints; drop `-or`/`-ob` if you keep JSONL.
- Reserve `-jsl` / `-kf all` / higher `-d` for a narrowed target — they multiply output fast.
- Distill then delete: extract the URL list/notes you need and remove raw crawl artifacts; sanity-check with `du -sh` and re-run tighter rather than keeping oversized output.

Usage rules:
- Keep `-d, -c, -p, -rl` explicit for reproducible runs; `-ef` early to cut static-file noise.
- `-proxy` for katana-only proxying; `-kf` takes only `all|robotstxt|sitemapxml`; ensure the parent directory of `-o` exists.
- Proxy load discipline: everything already flows through Caido. Ceiling `-c 10 -p 10 -rl 50`; past ~`-mdp 2000` pages the proxy, not the target, is the bottleneck. On connection errors, pause and resume with `-fs`/`-mdp` tightened — never restart the full crawl.

Failure recovery: crawl too long → lower `-d`, add `-ct`; memory spikes → drop `-jsl`, lower `-c/-p`; headless Chrome errors → drop `-sc` or check Chrome install; noisy output → tighten `-fs`/`-ef`.

## Anti-Bot Clearance Guardrail

Mature targets (Kasada, Cloudflare Turnstile, DataDome, Akamai, AWS WAF) make raw HTTP crawls fail silently: `/` is static, deeper paths return 403/429 challenge stubs, the crawler finds 0 links and quits. **If katana finishes with ≤ 2 endpoints on a live web app, or logs show 403/429/challenge barriers — do NOT conclude the app has no attack surface.** Instead:

1. Check `/workspace/.metis/clearance.json`, or invoke `harvest_antibot_clearance(target_url=...)` — it completes the PoW/canvas challenge in the stealth browser and writes clearance tokens to that file.
2. Re-run katana with the harvested headers: `-H "Cookie: cf_clearance=..." -H "User-Agent: <harvested UA>"`.
3. Per-request single-use PoW tokens (e.g. Kasada) can't be replayed — pivot to bundle mining (`extract_endpoints_from_js`, `harvest_source_maps`) and browser-based harvesting with `agent-browser` instead of reporting an empty surface.
