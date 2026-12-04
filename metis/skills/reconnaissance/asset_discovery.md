---
name: asset-discovery
description: "Passive asset and attack-surface discovery via certificate transparency, TLS SAN pivoting, passive DNS, and ASN/IP enumeration, with artifact provenance feeding the endpoint inventory"
---

# Asset Discovery

Engagements start from a small seed (one domain, one org name) but the real surface is far larger: forgotten hosts, staging/internal-named services, acquisitions, and infrastructure absent from any wordlist. Build a broad, deduplicated inventory with passive intelligence, then collapse it into a probed, classified attack surface. Every certificate, DNS record, and IP is a lead to more assets.

Only use this skill when all subdomains and related assets of the target are in scope — broad discovery pulls in hosts far beyond the seed.

## Enumeration Order

Run in this order; each stage feeds the next. Every artifact records its source (provenance) — provenance determines confidence and how the artifact may be used downstream.

1. **Seed** — domains, org/legal names, known IPs, email domains, code-host orgs.
2. **Certificate transparency** — all logged certs per seed domain and org (crt.sh, CertSpotter, Censys/Shodan).
3. **SAN/CN extraction** — parse every Subject CN and SAN from live TLS reads (`httpx -tls-grab` or `openssl s_client`); each new name is a new seed.
4. **Passive DNS** — forward/reverse resolution with `dig`; historical records.
5. **ASN/IP mapping** — netblock/ASN ownership expansion, then live-host sweeps.
6. **Active TLS pivot** — `httpx -tls-grab` on live IPs/ports for SANs never sent to public CT.
7. **Client-bundle extraction** — JS/source-map mining for internal hostnames and API prefixes (below).
8. **Consolidate & probe** — dedupe, live probe, classify, route to specialists.

## What Each Artifact Proves

| Artifact | Proves | Provenance limits |
|---|---|---|
| CT log entry | A cert for this name was issued at time T | Historic; name may no longer resolve or belong to the org |
| Live TLS SAN | The host currently serves a cert naming these hosts | Strongest ownership signal; active read catches names absent from public CT |
| Shared cert fingerprint | Same controller owns all IPs presenting it | Strongest cross-asset link (acquisitions, shadow infra) |
| Wildcard SAN (`*.corp.example.com`) | Naming convention exists | Implied hostnames need resolution+probe before counting |
| A/AAAA record | Name currently maps to an address | CDN edge ≠ origin |
| CNAME chain | Third-party provider or internal dependency (takeover lead) | Provider tombstones mimic availability |
| PTR record | Co-located hostname on that IP | Shared-hosting neighbors are not the target's asset |
| Historical DNS | Name existed and pointed somewhere | Stale entries on reassigned infra are false positives |
| ASN ownership | Org controls the announced prefix | Cloud-hosted IPs belong to the provider — pivot via cert/vhost instead |
| Served cert org/subject on an IP | Attribution of an unnamed service to the org | Single signal — corroborate with fingerprint pivot |
| JS bundle / `.map` artifact (below) | The deployed frontend references these endpoints/hosts | Proves the app calls them, not that the host is live |

## High-Value Sources

### Certificate Transparency (CT)

Query by domain (matches SAN/CN) and by organization name.

- **crt.sh with no-key fallbacks** (crt.sh frequently 502/503/504s on large domains — validate JSON before `jq`):
  - Guarded crt.sh: `curl -fsSL --max-time 15 'https://crt.sh/?q=%25.example.com&output=json' | python3 -c "import sys,json; d=sys.stdin.read(); print('\n'.join(sorted({l.strip().lstrip('*.') for e in (json.loads(d) if d.lstrip().startswith('[') else []) for l in str(e.get('name_value','')).splitlines() if l.strip()})))"`
  - **CertSpotter** (free): `curl -fsSL 'https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names' | jq -r '.[].dns_names[]?' | sed 's/^\*\.//' | sort -u`
  - **urlscan.io / HackerTarget** (free): `curl -fsSL 'https://urlscan.io/api/v1/search/?q=domain:example.com&size=100' | jq -r '.results[]?.page.domain' | sort -u`; `curl -fsSL 'https://api.hackertarget.com/hostsearch/?q=example.com' | cut -d, -f1 | sort -u`
- **Censys/Shodan/Fofa** (keys): certs by `parsed.names`, `parsed.subject.organization`, `fingerprint_sha256` → pivot to every host serving that cert.
- Cross-check multiple indexes — no single log is complete.
- **Wildcards** reveal internal naming schemes (`*.internal.example.com`, `k8s-*`, `argocd.*`); use them to seed targeted guesses (`grafana.corp`, `ci.corp`, `vault.corp`).

### TLS SAN/CN active reads

- One cert often lists many hostnames (marketing + api + admin + internal) — extract every SAN.
- Issuer/org pivots: certs sharing `subject.organization`/`organizationalUnit` frequently belong to the same target.
- `echo | openssl s_client -connect HOST:443 -servername HOST 2>/dev/null | openssl x509 -noout -text | grep -A1 'Subject Alternative Name'`
- **Internal leak signal**: SANs like `localhost`, `*.internal`, `*.svc.cluster.local`, RFC1918-style names on public certs — highest-signal leads.

### Passive DNS & ASN

- Forward-resolve every name (A/AAAA/CNAME); keep CNAME chains. PTR on discovered IPs surfaces co-located hostnames. Historical DNS (SecurityTrails, VirusTotal, chaos) recovers names that no longer resolve but may front live infra.
- `whois -h whois.cymru.com " -v <IP>"` or BGP lookup → ASN → all announced prefixes as candidate assets. Cloud-hosted IPs: pivot via cert/vhost instead of netblock.

### Client bundle & source-map provenance → `query_surface`

JS bundles and source maps are recon artifacts, not afterthoughts — they prove the deployed application references endpoints that never appear in DNS, HTML, or CT:

- `harvest_source_maps(script_url=...)` on client bundles recovers original TypeScript and `.js.map` files: internal microservice hostnames, shadow API versions (`/api/v1`, `/api/internal`), GraphQL persisted-query IDs, feature-flagged admin routes.
- `extract_endpoints_from_js` pulls endpoint URLs and paths from bundles for hosts already in the inventory — every extracted hostname/prefix is a new discovery seed and a new candidate for the endpoint inventory.
- Record provenance per artifact: which bundle, which source map, which build. An endpoint proven from a deployed bundle justifies entry into `query_surface`; an endpoint seen only in a stale source map needs a liveness probe first.
- Classify origin vs edge before active fuzzing: CDN/WAF-fronted hosts (Cloudflare, CloudFront, Akamai, Fastly) need different concurrency and verification than direct origins.

## Recommended Tooling

Sandbox tools, pipeline-friendly JSON output:

- **`subfinder`** — passive aggregation incl. CT: `subfinder -d example.com -all -recursive -silent -oJ -o subs.jsonl`
- **`httpx`** — live probe + cert/SAN grab in one pass: `httpx -l hosts.txt -sc -title -server -td -tls-grab -json -o assets.jsonl`
- **`naabu`** — non-HTTP port sweep: `naabu -list hosts.txt -top-ports 100 -scan-type c -verify -silent` (`-scan-type c` unprivileged connect; `sudo` + `-scan-type s` for SYN)
- **`curl` + `jq`** — guarded CT queries with fallbacks (above).
- **`dig`**/`nslookup` — forward/reverse/PTR and CNAME chains. **`whois`** — ASN/netblock.
- **`harvest_source_maps` / `extract_endpoints_from_js`** — bundle provenance for `query_surface`.

Cross-source results (CT + passive DNS + subfinder) beat any single source. Missing tools can be installed at runtime.

## Key Techniques

- **Iterative seed expansion**: every name, PTR, CNAME target, and SAN becomes a fresh seed. Loop CT → SAN → passive DNS → ASN → bundle extraction until the set converges.
- **Cert-fingerprint pivoting**: Censys/Shodan by `fingerprint_sha256` — strongest cross-asset link.
- **Naming-convention inference**: generate targeted candidates from observed schemes (`<service>.<env>.example.com`) rather than blind brute force.
- **IP-first discovery**: sweep ASN-owned ranges with `naabu`/`httpx` and read served certs for DNS-less services.
- **404 baseline before content discovery**: request two random fake paths per host and record status, length, body hash. No path counts as found until its response differs from that control — SPAs and catch-all routers serve 200 app shells for anything and poison every downstream inventory. Record control values in recon notes so downstream agents apply the same test.
- **Anti-bot realities**: open landing pages with 403/429/challenge-stubbed subpaths (`/api/*`, `/app`) are not empty surfaces. `harvest_antibot_clearance(target_url=...)` solves challenges in the stealth browser and persists clearance to `/workspace/.metis/clearance.json`; re-inject cookies + stealth UA into Katana/httpx/ffuf. For per-request token engines (Kasada), prefer bundle extraction and browser automation over blind HTTP fuzzing.

## Consolidation & Probing

1. **Dedupe** names and IPs into one inventory; record source(s) per asset.
2. **Live probe** with `httpx` (status/title/tech/cert SANs in one pass) — each grabbed SAN feeds back as a seed.
3. **Classify** by function from title/tech/path signals: app, API, marketing, auth, CI/CD, observability, storage, admin, VCS, mail. Cluster by role, not product.
4. **Port sweep** interesting hosts with `naabu` for non-HTTP services.
5. **Prioritize** and route to specialists:
   - Exposed dashboards/debug/observability/metadata leaks → `information_disclosure`
   - Login/admin panels with weak creds → `weak_password_detection`
   - Dangling DNS / unclaimed provider resources → `subdomain_takeover`
   - Cloud consoles/metadata surfaces → `aws` / `gcp` / `kubernetes`

## When Recon Is Done

Recon is complete when all of these hold — otherwise keep iterating:

1. **Convergence**: a full loop (CT → SAN → DNS → ASN → bundle extraction) adds no new assets.
2. **Liveness**: every retained asset has a live probe result, not just a passive hit; the 404 baseline is recorded per host.
3. **Attribution**: each asset attributed via cert org, shared fingerprint, or DNS under a seed domain; CDN/vhost aliases deduped to distinct origins so the surface isn't inflated.
4. **Provenance**: source recorded per asset; bundle/source-map artifacts mapped to `query_surface` entries with their provenance.
5. **Routing**: each classified asset handed to the matching specialist skill.

## False Positives

- CDN/edge hostnames and provider default names that are not org-owned.
- Shared-hosting neighbors on the same IP (co-tenancy, not the target's asset).
- Stale historical DNS pointing at reassigned infrastructure.
- Wildcard-implied hostnames that never resolve or serve.
- Endpoints extracted from stale bundles/sourcemaps for builds no longer deployed.

## Pro Tips

1. Loop the pipeline — every SAN, PTR, CNAME, and bundle-extracted host is a new seed until convergence.
2. crt.sh is the cheapest high-yield source; Censys/Shodan add fingerprint/vhost pivoting when keys exist.
3. Always cert-grab live hosts — active SANs catch internal names never sent to public CT.
4. Internal-looking SANs (`*.internal`, `*.svc.cluster.local`, staging names) are the highest-signal leads.
5. Keep JSON output throughout so stages chain cleanly (`subfinder` → `dig` → `httpx` → `naabu`).
6. Bundle/source-map extraction is recon, not an optional extra — it feeds `query_surface` with provenance no DNS source can provide.
