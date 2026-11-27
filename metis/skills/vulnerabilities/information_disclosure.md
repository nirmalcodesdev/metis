---
name: information-disclosure
description: Information disclosure testing covering source maps, exposed assets, credential leakage, debug endpoints, and secret verification
class: secrets_exposed_assets
recipe: information_disclosure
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
# Secrets and Exposed Assets Specialist Playbook

Information disclosure and asset exposure vulnerabilities provide attackers with the building blocks for high-severity exploitation: source code reconstruction, configuration secrets, internal API keys, database credentials, staging environments, and undocumented administrative endpoints. On bug bounty platforms (HackerOne, Bugcrowd, YesWeHack), exposing critical cloud keys (AWS, GCP, Azure), database connection strings, or production source maps often commands high or critical severity payouts.

As an autonomous penetration testing agent, your objective is to systematically harvest, verify without disruption, and report actionable credential leaks and exposed infrastructure assets.

---

## Core Rules for the Agent

1. **Information Without Impact Is NOT a Vulnerability**:
   Merely discovering software version numbers (e.g. `Server: Apache/2.4.41` or `X-Powered-By: Express`) or public API documentation without actionable risk is Informational and does NOT justify a standalone report. You MUST demonstrate:
   - Direct leakage of sensitive secrets (private keys, API tokens with verified privileges, database passwords, session seeds).
   - Sensitive internal infrastructure disclosure (unauthenticated admin dashboards, staging environments, internal microservices).
   - Direct source code extraction (`.git` dumps, source maps with proprietary business logic or hidden endpoints).
2. **Always Verify Token Authenticity Safely**:
   When an API key or secret token is discovered, perform safe, non-destructive validation to prove validity (e.g. AWS `sts get-caller-identity`, Stripe `GET /v1/balance` with read-only test, GitHub `GET /user`). Never perform destructive operations (deleting data, creating resources that incur financial charges).
3. **Automate JS Bundle & Source Map Analysis**:
   Do not read minified JavaScript manually. Use Metis's automated tools:
   - `discover_api_surface()`: Scans all captured JS responses in Caido to extract hidden REST endpoints, GraphQL operations, sensitive parameters, and potential secrets.
   - `harvest_source_maps()`: Fetches `.js.map` files to unpack original TypeScript sources, exposing unlinked admin routes, backend DTO interfaces, and hidden keys.
4. **Capture Caido HTTP Exchange IDs**:
   Attach the Caido `request_id` for the request that disclosed the secret or exposed asset in `http_exchange_ids`.

---

## 1. High-Value Target Asset Categories

### 1. Source Maps & Client Code Reconstruction
- **Vectors**: Frontend bundles (`app.js`, `main.js`, `vendor.js`) that reference `.js.map` files via `//# sourceMappingURL=...`.
- **Target Assets**: Original TypeScript files, internal React/Next.js/Vue component code, comments containing developer credentials, unlinked administrative routes (`/admin/dashboard`, `/internal/metrics`), and backend API request models.

### 2. Exposed Version Control & Configuration Artifacts
- **Git Repositories**: `/.git/HEAD`, `/.git/config`, `/.git/index` allowing full repository cloning.
- **Environment & Configuration Files**: `/.env`, `/.env.local`, `/.env.production`, `/web.config`, `/appsettings.json`, `/config/database.yml`, `/docker-compose.yml`.
- **Backup & Temporary Files**: Editor backups (`index.php~`, `.index.php.swp`), database dumps (`backup.sql`, `dump.sql.gz`), archive snapshots (`backup.zip`, `site.tar.gz`).

### 3. Debug, Profiler & Observability Endpoints
- **Framework Debuggers**: Django debug mode (`DEBUG=True`), Flask/Werkzeug interactive console, Rails error console, Laravel Telescope (`/telescope`).
- **Spring Boot Actuators**: `/actuator`, `/actuator/env`, `/actuator/heapdump`, `/actuator/mappings`, `/actuator/beans`.
- **Profilers & Metrics**: `/debug/pprof` (Go pprof memory/CPU dumps), `/metrics` (Prometheus endpoints leaking internal hostnames and process arguments).

### 4. Hardcoded Credentials & API Secrets
- **Cloud Infrastructure Keys**: AWS Access Key (`AKIA...`), GCP Service Account keys, Azure Client Secrets.
- **Service Tokens**: Slack Webhooks (`https://hooks.slack.com/services/...`), SendGrid keys (`SG....`), Stripe API keys (`sk_live_...`), JWT signing secrets, database connection URIs (`postgres://user:pass@host:5432/db`).

---

## 2. Autonomous Testing Methodology & Tool Orchestration

### Step 1: Automated JS Asset & Source Map Harvesting
1. As pages are browsed or crawled in `agent_browser`, Caido captures all JavaScript bundles.
2. Call `discover_api_surface()`:
   ```python
   discover_api_surface(max_js_files=30)
   ```
   - Analyzes all captured `.js` files for potential secrets, DOM sinks, and sensitive parameters.
3. For any JavaScript file containing a source map comment:
   ```python
   harvest_source_maps(
       script_url="https://target.com/static/js/main.chunk.js"
   )
   ```
   - Automatically downloads and parses the `.map` file.
   - Extracts TypeScript source tree, uncovered routes, and internal endpoints.
   - Automatically registers unlinked administrative endpoints as `shadow_api_endpoint` exploit primitives.

### Step 2: Sensitive Directory & Artifact Probing
Probe common exposed root artifacts using Caido `repeat_request` or container shell:
1. Probe `.git/HEAD`:
   - Check if response contains `ref: refs/heads/` with `Content-Type` text/plain.
2. Probe `/.env`:
   - Check if response contains key-value pairs (`DB_PASSWORD=`, `AWS_SECRET_KEY=`).
3. Probe Spring Boot Actuators:
   - Check `/actuator/env` for internal property dumps.
   - Check `/actuator/heapdump` for memory dumps containing credentials.

### Step 3: Secret Verification & Impact Proof
When an API token or secret is uncovered:
1. **Verify Token Format & Entropy**:
   - Check standard regex patterns (AWS `AKIA[0-9A-Z]{16}`, GitHub `ghp_[0-9a-zA-Z]{36}`, Stripe `sk_live_[0-9a-zA-Z]{24}`).
2. **Execute Non-Destructive Proof**:
   - For AWS keys: Run `aws sts get-caller-identity` from container sandbox to confirm IAM role and account ID.
   - For Stripe keys: Check read-only public info (e.g. balance or charges count).
   - For JWT secrets: Verify that forging a token with `HS256` and the discovered secret generates a valid authenticated session.
3. **Record Exploit Primitive**:
   - Call `record_primitive(primitive_type="leaked_secret", value=redacted_or_key_id, source_surface=endpoint_or_file, description="Exposed credential or signing secret verified against target service")`.

### Step 4: Chaining with Secondary Sinks
1. Use `synthesize_attack_chains()` to chain discovered secrets into complete account takeover or remote code execution:
   - Leaked JWT secret $\rightarrow$ Forge administrative JWT $\rightarrow$ Admin dashboard access.
   - Leaked database connection string $\rightarrow$ Direct database access or SQL injection pivot.
   - Discovered shadow API endpoint $\rightarrow$ IDOR/BOLA or mass assignment probe.

---

## 3. Defense Evasion & Verification Standards

1. **Differentiating Test Keys from Production Keys**:
   - Many frontend applications embed public client-side keys by design (e.g. Firebase `apiKey`, Stripe `pk_live_...`, Google Maps API keys). These are public keys and NOT vulnerabilities unless misconfigured with excessive API permissions.
   - Private secrets (Stripe `sk_live_...`, AWS `SecretAccessKey`, database passwords) are genuine vulnerabilities.
2. **Handling 403 Forbidden on Exposed Folders**:
   - If `/.git/` returns 403 Forbidden, test direct object paths: `/.git/HEAD`, `/.git/config`, `/.git/logs/HEAD`. Web servers often restrict directory listings while serving specific files.

---

## 4. Verification Checklist Before Reporting

Before calling `create_vulnerability_report`, ensure your proof meets the highest evidentiary standard for bug bounty platforms:

- [ ] **Restricted Content Disclosed**: Clearly show the confidential data disclosed (not generic public metadata).
- [ ] **Non-Destructive Validation**: For leaked API tokens, prove validity via safe read-only commands (e.g. `sts get-caller-identity`).
- [ ] **Clear Business Impact**: Demonstrate what an attacker can do with the disclosed information (e.g. "Allows full cloud infrastructure takeover", "Exposes customer PII and database credentials").
- [ ] **HTTP Exchange IDs**: Attach Caido exchange IDs (`http_exchange_ids=[...]`).
- [ ] **CWE Tagging**:
  - Information Disclosure: Set `cwe="CWE-200"`.
  - Hard-coded Credentials: Set `cwe="CWE-798"`.
  - Exposure of Sensitive Information via Backup / Config: Set `cwe="CWE-538"`.
