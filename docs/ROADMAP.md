# Metis Enterprise Effectiveness & Maturity Roadmap

## Strategic Engineering Plan for Autonomous Pentesting on Hardened Targets

---

## 1. Executive Summary & Objective

Metis has established strong foundations for autonomous security validation: deterministic
non-AI verification oracles (boolean, statistical timing, canary arithmetic), Caido proxy
integration, headless Chromium browser automation, and multi-agent graph orchestration.

Against basic web targets and CTF benchmarks, this toolset delivers reliable findings. However,
when deployed against **mature enterprise programs** (e.g. HackerOne/Bugcrowd public targets,
Cloudflare/Akamai-shielded enterprise web applications, Next.js/React SPAs, GraphQL APIs, and B2B
multi-tenant SaaS), conventional scanning methodologies encounter major roadblocks:

1. **Edge WAFs & Bot Defenses**: Aggressive fuzzing triggers instant IP bans or Managed Challenges.
2. **Hidden SPA Attack Surfaces**: 80%+ of modern API routes live inside minified JavaScript chunks.
3. **Stateless Assumptions**: High-value enterprise vulnerabilities lie in stateful business logic
   (step-skipping, checkout races, tenant migration) rather than single-shot URL parameters.
4. **False Negative IDOR/BOLA**: Naive auth replays fail on dynamic CSRF tokens and tenant nonces.
5. **Noise in Differential Testing**: Volatile dynamic elements (timestamps, nonces) degrade oracles.

This roadmap outlines the engineering initiatives required to transform Metis into an elite,
enterprise-ready autonomous pentesting engine capable of discovering and safely proving
high-impact vulnerabilities in hardened targets.

---

## 2. Architecture Overview

```mermaid
flowchart TD
    subgraph Layer1 ["Phase 1: Edge & Transport Resilience"]
        WAF["WAF & Bot Classifier<br/>(Cloudflare, Akamai, AWS WAF)"]
        Jitter["Adaptive Rate Limiter & Jitter<br/>(Backoff on 429/503)"]
        Mutate["Automated Payload Mutator<br/>(Chunking, Encoding, HPP)"]
    end

    subgraph Layer2 ["Phase 2: Modern Attack Surface Discovery"]
        JS["JS AST & Webpack Route Miner<br/>(Chunks, Next.js, RSC)"]
        GQL["GraphQL Schema Reconstructor<br/>(Field Suggestions, Aliases)"]
        DNS["Dangling CNAME & Cloud Asset Auditor<br/>(S3, Fastly, GitHub Pages)"]
    end

    subgraph Layer3 ["Phase 3: Stateful Business Logic & Auth"]
        StateGraph["Workflow State Machine Graph<br/>(Step-Skip, Replay, Races)"]
        TokenCorrelator["Dynamic Token & Context Correlator<br/>(CSRF, Nonce, Tenant ID)"]
        SinglePacket["Sub-Millisecond Race Engine<br/>(TCP Last-Byte Sync)"]
    end

    subgraph Layer4 ["Phase 4: Advanced Oracles & Blast Radius"]
        NoiseFilter["Dynamic Noise Masking Engine<br/>(Volatile Token Stripping)"]
        OAST["Public OAST & Async Worker Listener<br/>(Queued Jobs, Delayed SSRF)"]
        CloudAudit["Cloud IAM Blast Radius Inspector<br/>(Read-Only AWS/GCP Audit)"]
    end

    subgraph Layer5 ["Phase 5: Actionable Triage Deliverables"]
        PoCGen["Standalone poc.py Generator<br/>(Zero-Dependency Executable)"]
        SARIF["SARIF 2.1.0 & Remediation Patches"]
    end

    Layer1 --> Layer2
    Layer2 --> Layer3
    Layer3 --> Layer4
    Layer4 --> Layer5
```

---

## 3. Detailed Strategic Pillars

### Pillar 1: Edge & Transport Resilience (WAF, Rate Limiting & Evasion)

*Goal: Prevent IP bans, detect WAF filtering, and dynamically adapt traffic without operator intervention.*

- **WAF Signature & Behavioral Classifier**:
  - Intercept and parse proxy responses in `metis/tools/proxy/caido_api.py`.
  - Classify WAF responses (`cf-ray`, `x-amz-cf-id`, `server: cloudflare`, `akamai-grn`,
    Datadome cookies, and Turnstile challenge HTML).
  - Explicitly tag responses as `blocked_by_waf: true` so LLM agents recognize edge filtering
    instead of mistaking it for valid application authorization (`403 Forbidden`).
- **Adaptive Rate Limiting & Jitter**:
  - Track response latency and status codes per host.
  - Automatically engage exponential backoff upon receiving `429 Too Many Requests` or `503`.
  - Introduce configurable request jitter ($\pm 150\text{ms}$) to avoid static signature detection.
- **Automated Payload Mutation Loop**:
  - When a WAF blocks a syntax probe, trigger automated mutation strategies:
    - *Whitespace Evasion*: Tab (`%09`), newline (`%0a`), `${IFS}`, comment insertion (`/**/`).
    - *HTTP Parameter Pollution (HPP)*: Splitting vectors across duplicated query parameters.
    - *Encoding Differentials*: Unicode normalization, double URL-encoding, JSON unicode escapes.

---

### Pillar 2: Modern Attack Surface Discovery & Client-Side Intelligence

*Goal: Uncover hidden endpoints, unlinked administrative routes, and microservice APIs on modern SPAs.*

- **Webpack & Client-Side Bundle AST Miner**:
  - Build a sandbox utility that inspects all `.js` scripts and `.map` source maps loaded by
    `agent-browser` or discovered in Caido proxy traffic.
  - Automatically parse JavaScript Abstract Syntax Trees (ASTs) to extract:
    - RESTful endpoint strings (`/api/v1/...`, `/api/internal/...`).
    - Next.js route manifests (`_next/static/chunks/app/...`), `__NEXT_DATA__` JSON objects,
      and React Server Component (RSC) Flight data routes.
    - Embedded client-side feature flags and hidden query parameters.
  - Ingest extracted paths directly into the Caido sitemap and agent attack surface ledger.
- **Introspection-Disabled GraphQL Reconnaissance**:
  - When `__schema` is disabled (common in production), systematically query field suggestions:
    - Parse GraphQL error messages (*"Cannot query field 'acct' on type 'Query'. Did you mean 'account'?"*)
      to iteratively reconstruct queries and mutations.
  - Audit batching capabilities: array batching (`[{query: ...}]`) and alias multiplexing
    (`q1: query, q2: query`) to evaluate rate-limit bypasses on sensitive mutations.
- **Dangling DNS & Cloud Storage Takeover**:
  - Detect stale `CNAME` records pointing to unclaimed cloud resources:
    - AWS S3 (`NoSuchBucket`), GitHub Pages, Heroku, Zendesk, Fastly.
  - Record `dangling_cname_primitive` in the blackboard to chain into domain-wide session hijacking.

---

### Pillar 3: Stateful Business Logic & Workflow State Machine Engine

*Goal: Transition from stateless URL fuzzing to deep multi-step business logic validation.*

- **Workflow State Machine Tracker (`record_workflow_state`)**:
  - Provide a structured blackboard tool allowing agents to model multi-step transactions:
    - *Checkout Flow*: `[Cart] -> [Apply Discount] -> [Address] -> [Payment] -> [Fulfillment]`.
    - *B2B Org Lifecycle*: `[Create Org] -> [Invite Member] -> [Assign Role] -> [Transfer Ownership]`.
- **Systematic Workflow Permutation Fuzzing**:
  - Automate testing for canonical business logic flaws:
    - *Step Skipping*: Invoking step 4 directly without executing step 2 or 3.
    - *Stale Transition Replay*: Replaying step 2 (discount application) after step 4 has completed.
    - *Parameter Tampering Across Steps*: Modifying product IDs or quantities after the total has
      been authorized.
- **Dynamic Token & Context Correlation in Access Replays**:
  - Extend `replay_across_principals` in `metis/tools/principals/tools.py` beyond static headers.
  - Maintain dynamic session contexts per principal: `csrf_token`, `tenant_id`, `workspace_id`,
    and active nonces.
  - When replaying User A's captured request as User B:
    - Retain User A's target resource ID.
    - Substitute User B's active session cookie, `Authorization` header, and User B's CSRF token.
    - Eliminates false negatives caused by CSRF validation failures.

---

### Pillar 4: Advanced Verification Oracles & Blast Radius Demonstration

*Goal: Elevate findings from speculative observations to mathematically verified, high-impact disclosures.*

- **Dynamic Noise Masking Engine**:
  - Integrate automated response sanitization in `metis/tools/validators/tools.py` before
    computing similarity ratios in `verify_boolean_differential`:
    - Strip volatile fields: UUIDs, timestamps, session nonces, request IDs, and tracking scripts.
    - Normalize JSON key ordering and collapse whitespace.
  - Ensures accurate differential testing on dynamic, enterprise web applications.
- **Public OAST (Out-of-Band) Integration**:
  - Supplement local callback listeners with public OAST infrastructure (e.g. `interactsh`).
  - Supports asynchronous worker tracking:
    - When testing exports or webhooks that run in background queues (Celery, AWS SQS), correlate
      delayed callbacks received minutes after request submission.
- **Cloud IAM Blast Radius Inspector**:
  - When an SSRF yields AWS (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`)
    or GCP metadata tokens:
    - Safely execute non-destructive read-only queries (`aws sts get-caller-identity`,
      `gcloud tokeninfo`).
    - Document role ARN, account ID, and accessible cloud resources.
    - Converts abstract SSRF reports into validated, critical-severity findings.

---

### Pillar 5: Actionable Triage Deliverables & Enterprise Integration

*Goal: Enable instantaneous reproduction, verification, and remediation for security teams.*

- **Standalone Executable PoC Generator (`poc.py`)**:
  - For every validated High/Critical finding, compile a self-contained Python reproduction script:
    - Zero external dependencies (uses standard `urllib` or `requests`).
    - Parameterizes target host, user cookies, and credentials at the top of the file.
    - Replays baseline and exploit exchanges.
    - Prints deterministic assertions verifying the vulnerability.
  - Save `poc.py` to `metis_runs/<run>/pocs/` and inline into the vulnerability report.
- **SARIF 2.1.0 & CI/CD Pipeline Gates**:
  - Ensure all findings map cleanly to standard CWEs and CVSS v3.1 vectors.
  - Provide configurable exit gates (e.g. fail CI on verified High/Critical vulnerabilities).

---

## 4. Implementation Milestones

| Milestone | Target Horizon | Primary Focus | Core Deliverables |
| :--- | :--- | :--- | :--- |
| **M1** | Month 1 | **Transport Resilience & Dynamic Auth** | WAF response detection; backoff/jitter on 429; dynamic CSRF/tenant correlation in `replay_across_principals`. |
| **M2** | Month 2 | **Modern Recon & AST Mining** | Client-side JS bundle AST route extractor; Next.js/RSC manifest parser; GraphQL field-suggestion schema builder. |
| **M3** | Month 3 | **Stateful Business Logic** | Workflow State Machine blackboard (`record_workflow_state`); automated step-skipping and replay permutation testing. |
| **M4** | Month 4 | **Noise-Resilient Oracles & OAST** | Dynamic noise-masking engine for differential verification; public OAST listener integration for background workers. |
| **M5** | Month 5 | **Impact & Deliverables** | Cloud IAM blast radius auditor; automated standalone `poc.py` generation; SARIF export verification pass. |

---

## 5. Evidentiary Standards & Quality Invariants

All new capabilities developed under this roadmap must adhere to Metis core principles:

1. **Deterministic Over Heuristic**:
   Never file a report based solely on status codes, 500 errors, or stack traces. Every claim must
   be backed by an oracle (math computation, statistical timing, dual-session diff, or OAST hit).
2. **Non-Destructive Execution**:
   Validation logic must prove capability without corrupting databases, deleting records, or
   disrupting production availability.
3. **Clean Provenance**:
   Every reported finding must trace directly to captured Caido HTTP exchange IDs and reproduce
   reliably with the generated `poc.py`.
