---
name: information-disclosure
description: "Secrets and exposed-asset testing: live credential verification, source-map and .git reconstruction, debug endpoints, open storage"
class: secrets_exposed_assets
tier: core
display_name: Secrets and Exposed Assets (Information Disclosure, Credential Leakage, Exposed Backups/Admin)
cwe:
- 200
- 540
- 552
- 538
- 798
keywords:
- exposed asset
- exposed assets
- secret leakage
- leaked secret
- credential leakage
- sensitive information disclosure
- information disclosure
- exposed git
- exposed env
- backup file
- source map
- api key exposure
- token leakage
closure: repository, config, backup, debug, and client-bundle surfaces enumerated with no restricted-access secret reachable, or exposure is proven with restricted access
---
# Secrets and Exposed Assets (Information Disclosure, Credential Leakage)

## When this applies

- The app ships a JavaScript bundle, a source map, a mobile binary, or a desktop client that talks to an API.
- A framework with a debug mode or management surface is in use: Spring Boot Actuator, Django `DEBUG`, Laravel Telescope, Rails, Go `pprof`, Symfony profiler.
- Object storage, a database, or a BaaS is part of the stack: S3/GCS/Azure Blob, Firebase, Supabase, Elasticsearch, Mongo.
- Backup, export, or temporary files are plausible: `.sql`, `.bak`, `.old`, `.zip`, `.swp`, `~`, `.DS_Store`, `WEB-INF/`, `META-INF/`.
- A CI/CD or IaC pipeline exists: `.gitlab-ci.yml`, Jenkins, Terraform state, Docker layers, build artifacts.
- A third-party integration key must exist somewhere: maps, analytics, email, payments, search, error tracking, AI provider.

## Mature-program reality

`/.git/HEAD` and `/.env` are in every scanner's wordlist, and mature programs have either fixed them or classified them informational. The class still pays, but the value moved from *finding* a string to *proving* an authority:

- **Verification is the finding.** A regex match is a lead. A key that authenticates, with a scope you can name, is a high-severity report. A revoked key is a hygiene note. The whole discipline is non-destructive proof of capability.
- **Source maps are usually intentional.** Sentry, Vercel, and most modern build pipelines publish maps on purpose. A map alone is informational. The value is the *route list* it exposes — unlinked admin endpoints, internal API paths, feature flags — which becomes a `shadow_api` or `bfla` finding when you call one and it works.
- **The live secret is in the bundle, not the map.** Client bundles routinely embed Stripe secret keys, Algolia admin keys, Firebase service accounts, Mapbox secret tokens, Supabase `service_role` JWTs, PostHog personal keys, GitHub PATs, Slack webhooks, and AI provider keys. Public keys (`pk_live`, Firebase `apiKey`, Maps browser key) are by design; the private counterpart is not.
- **BaaS misconfiguration beats leaked keys.** A Supabase anon key is public by design; the finding is a table with RLS disabled. A Firebase `apiKey` is public; the finding is an open Realtime Database or permissive Storage rules. Test the *authorization*, not the key.
- **Debug endpoints are back.** Actuator `/env` and `/heapdump`, Go `/debug/pprof/heap`, Laravel `/telescope`, Symfony `/_profiler`, Django tracebacks. A heap dump is a credential mine and often the fastest path from "informational" to "critical".
- **Reconstruction beats disclosure.** A `.git` directory that lets you rebuild the repo is a lead; the repo's history containing a live AWS key is the finding. Same for a backup that contains a session signing secret.

## Fingerprint first

1. **Enumerate the client surface.** `discover_api_surface` over captured bundles, then `harvest_source_maps` on any script with `//# sourceMappingURL=`. Oracle: a list of routes, internal hostnames, and candidate key shapes. This is cheap, passive, and tells you whether the app is a SPA with a hidden API or a server-rendered app with nothing to mine.
2. **One storage and one debug probe.** Request `/.git/HEAD` and the framework's canonical debug path (`/actuator`, `/actuator/env`, `/_profiler`, `/telescope`, `/debug/pprof/`). Oracle: `ref: refs/heads/` for git, a JSON property dump for Actuator, a profiler toolbar token. Both are harmless GETs and decide which branch gets the budget.

## Test ladder

**Rung 1 — bundle secret sweep.** Grep the bundle for key shapes and rank by *capability*, not by regex confidence: private keys (`sk_live`, `AKIA`, `ghp_`, `xoxb-`, `SG.`, `AIza` with server restrictions absent), JWTs with `service_role` or `admin` claims, database URIs, and signing secrets. Oracle: a syntactically valid key whose prefix maps to a privileged scope. Proves a candidate. Do not report yet.

**Rung 2 — non-destructive verification.** One read-only call per candidate, from the sandbox:
- AWS: `aws sts get-caller-identity` — account and role, no billing.
- Stripe: `GET /v1/balance` or `GET /v1/customers?limit=1` — live vs test is visible in the key prefix.
- GitHub: `GET /user` and `GET /rate_limit` — identity and scopes in headers.
- Slack: `auth.test` — workspace and bot identity.
- SendGrid: `GET /v3/scopes` — what the key can send.
- Supabase: `GET /rest/v1/<table>?select=*&limit=1` with the anon and service_role keys — compare.
- Firebase: `GET https://<project>.firebaseio.com/.json?shallow=true` — open rules.
- AI providers: `GET /v1/models` — valid key, no spend.
Oracle: `200` with a resource, not `401`. Proves the key is live. Then read *one* object to establish scope; never enumerate.

**Rung 3 — scope escalation.** For each live key, ask what it can *do*, not what it can see: can it write, invite, mint tokens, read another tenant, send mail, or assume a role? Oracle: a permission boundary you can name, e.g. "this key can read all S3 buckets in the account". Proves severity. Stop at the first object that demonstrates the boundary.

**Rung 4 — source-map route extraction.** Parse the map for route definitions, feature flags, and internal hostnames. Oracle: an endpoint that is not linked from the UI. Then call it with `repeat_request`. Proves a `shadow_api` surface. A route list alone is informational; a route that returns data is a finding.

**Rung 5 — `.git` reconstruction.** `/.git/HEAD` → `/.git/config` → `/.git/index` → packfiles. Oracle: you can reconstruct a source file. Then search history for secrets (`git log -p`) and for unreleased endpoints. Proves source disclosure; escalate to critical only when a live secret or an auth bypass is in the tree. If `/.git/` returns `403`, try `/.git/HEAD`, `/.git/config`, `/.git/logs/HEAD` directly — directory listings are often blocked while files are served.

**Rung 6 — debug and management surfaces.** `/actuator/env` (are values sanitized?), `/actuator/heapdump` (grep for `password`, `secret`, `token`, JDBC URLs), `/actuator/mappings` (every route), `/debug/pprof/heap`, `/telescope/requests`, `/_profiler`. Oracle: a property, a credential, or a route you did not know about. Proves internal state disclosure. A heap dump is the highest-yield single artifact in this class.

**Rung 7 — storage and BaaS authorization.** S3/GCS/Blob: try `ListBucket` on the bucket root, then a known object key. Firebase: `/.json?shallow=true`, then a child path. Supabase: `/rest/v1/<table>?select=*` with the anon key, then a table that should be private. Elasticsearch: `/_cat/indices`. Oracle: data that is not public by design, ideally another tenant's. Proves broken object-store authorization, not just an open bucket.

**Rung 8 — backup and artifact guessing.** Derive names from observed patterns (`app.js` → `app.js.bak`, `index.php` → `index.php~`, `backup-2024-11.sql`), not from a generic wordlist. Oracle: a 200 with a SQL dump, a config file, or a zip. Proves an unauthenticated data store. Check `.DS_Store` for a file listing before brute-forcing.

**Rung 9 — error-triggered disclosure.** Malformed JSON, wrong `Content-Type`, oversized values, `?debug=1`, a GraphQL introspection query. Oracle: a stack trace with environment variables, a SQL error with a table name, a framework debug page. Proves verbose error handling; escalate only when the trace contains a credential or a query you can exploit.

## Verification discipline

- The baseline is the same request without the secret or with a revoked key: `401`. The probe is `200` with a resource. Both belong in the report.
- Prove capability, not existence. "This is an AWS key" is not a finding; "this key calls `sts:GetCallerIdentity` as account 1234 and lists three buckets" is.
- Never enumerate beyond the first object. One row proves the boundary; a full dump is harmful and often disqualifying.
- For source maps, the control is the unlinked route returning `404` without the map's path. If you found the path only in the map, say so.
- For `.git`, the control is a random path returning `404`. A 200 on `/.git/HEAD` with `ref:` is proof; a 200 on a soft-404 page is not.
- Redact secrets in the report: show the prefix and last four characters, the scope, and the verification result. Never paste a live key in full.
- Distinguish public-by-design from leaked: `pk_live`, Firebase `apiKey`, and a Supabase anon key are not findings on their own. The finding is the missing restriction or RLS.

## Evidence to file

- The request that disclosed the asset and the response that contains it, with exchange IDs.
- For a key: the prefix, the verification command, the response proving identity or scope, and the exact permission boundary.
- For a source map: the map URL, the extracted route, and the response from calling it.
- For `.git`: the `HEAD` response, one reconstructed file, and the commit or blob that contains the secret.
- For storage: the bucket/table/collection, the request, and one redacted row that should not be public.
- For a heap dump or debug surface: the property or credential found, redacted, and the endpoint that served it.
- `verify_canary_or_math` where a count or a scope claim needs arithmetic; `verify_boolean_differential` for allowed-vs-denied on the same key.

## Dead ends

- `Server:`, `X-Powered-By`, framework version banners, `robots.txt`, `security.txt`, and public API docs: informational, not reportable.
- Source maps with no secrets and no callable hidden route: informational on most programs.
- A `.env` that returns `403`, or a `.git` that returns a generic 404: the server is handling it; stop.
- A public S3 bucket that only contains marketing assets: not a finding.
- Firebase `apiKey` or Supabase anon key without a demonstrated authorization gap: by design.
- A revoked or test-mode key: hygiene, not a vulnerability.
- Brute-forcing backup names for hours: derive names from observed patterns or skip it.
- Reporting "source code disclosure" with no secret and no exploitable route: usually closed as informational.

## Chain opportunities

- `cloud_iam_credential` — a live AWS/GCP/Azure key; chains into cloud resource enumeration, `s3` data access, and full account takeover.
- `jwt_signing_secret` — a secret that forges tokens; chains into `authentication_jwt` admin forgery.
- `shadow_api_endpoint` — a route recovered from a map or a heap dump; chains into `idor`, `bfla`, and `mass_assignment`.
- `storage_authorization_gap` — readable or writable objects across tenants; chains into PII exposure and `information_disclosure` at scale.
- `debug_credential` — a password or token in an env dump or heap dump; chains into database access, `rce`, and lateral movement.

Record the primitive with its scope and the verification result. A key without a proven capability is not a primitive.
