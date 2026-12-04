---
name: infrastructure-lifecycle
description: "Discovery and analysis of abandoned or ownership-drifted infrastructure trusted by software, firmware, DNS, mail, update systems, packages, scripts, telemetry, and deployed agents"
---

# Infrastructure Lifecycle Trust

Use this skill when a product, application, device, image, or organization continues to trust an external name or provider resource whose ownership can expire, be deleted, be reassigned, or move outside the intended organization.

This is broader than subdomain takeover. The vulnerable asset may make outbound requests to a retired update bucket, load JavaScript from an abandoned domain, send mail to an expired MX domain, query a reassigned WHOIS/RDAP server, install from a missing package namespace, or beacon to an embedded telemetry/control endpoint. The security property is continuity of ownership across the full lifetime of every trust consumer.

## Trust-Consumer Graph

Model each dependency:

```text
consumer/version/deployment
  -> embedded logical name or URL
  -> DNS/provider/package resolution chain
  -> current owner/controller
  -> content/protocol accepted
  -> privilege and trigger in the consumer
```

Record separately:

- where the reference is stored: source, binary, firmware, image layer, config, database, IaC, documentation, update metadata
- deployed versions and whether the consumer still runs
- endpoint type, resolution chain, TLS/signature/authentication requirements, fallback order
- current registration/provider ownership and historical ownership
- request trigger, frequency, payload/data sent, response/content interpretation
- consumer privilege: browser origin, installer/root, CI runner, mail receiver, parser, agent, telemetry process
- decommission owner, renewal/update process, monitoring coverage

A domain or bucket being available is only half the finding. Show that a live in-scope consumer still trusts it and what that consumer would accept.

## Control and Claimability Levels

Do not collapse these into one claim:

| Level | Evidence |
|---|---|
| Indicator | NXDOMAIN, expired registration, provider tombstone, missing package/resource |
| Authoritative availability | Registrar/provider/package authority confirms the exact name/resource can be acquired or bound |
| Acquisition/control | Authorized tester controls the registrable domain, resource, namespace, or provider binding |
| Protocol identity | Required DNS, custom-host binding, TLS certificate, authentication, or protocol handshake succeeds |
| Consumer acceptance | A live in-scope consumer contacts the controlled endpoint and accepts the relevant response semantics |

Record the highest proven level for every consumer. Before acquisition or provider binding, determine whether control can immediately receive existing third-party traffic and apply the Passive Sensor and Sinkhole plan.

## What Each Discovery Artifact Proves

| Artifact | Proves | Limits |
|---|---|---|
| Reference in source/lockfile/CI | The name was trusted at build time | Dead code, tests, or undeployed versions don't count |
| Reference in a deployed binary/firmware/image layer | A shipped consumer still carries the trust | Confirm the version is still running |
| NXDOMAIN / provider tombstone | Resolution currently fails | Not claimable — providers reserve names; verify authority separately |
| Registrar/RDAP availability | Name can be acquired | Registry policy, reservation, dispute, unpublish state may block it |
| Historical DNS/CT diff | Ownership drift timeline | Must correlate with release timelines to find affected versions |
| CAA/DNSSEC/pinning config | What survives endpoint takeover | Absence = no integrity control after takeover |
| Live consumer request to controlled endpoint | Highest proof: consumer acceptance | Requires in-scope authorization; see sensor rules |

## High-Value Dependency Classes

### Update and Code Distribution

- firmware/software update URLs, manifests, package indexes, installers, drivers, VM/container images
- CDN/object-storage buckets serving binaries, scripts, templates, rules, signatures, configuration
- browser JS/CSS imports, desktop/mobile auto-update channels, bootstrap/CI/devcontainer/install scripts
- model/agent skill, plugin, prompt, MCP server, tool-definition update channels

Record signature, hash, certificate, pinning, version/rollback, and content-type enforcement. TLS alone authenticates the current domain controller, not continuity with the original publisher.

### Naming and Package Resolution

- missing public/private package names, scoped-package vs executable alias, plugin/module/template namespaces
- `PATH`, autoload, search path, registry, cache, mirror, remote fallback order
- provider-generated hostnames or globally unique resource names released on deletion
- legacy aliases in manifests, lockfiles, scripts, installed products

Do not register or publish candidate names merely to test them without explicit authorization and a containment plan. Prove the consumer's resolution behavior first. Registry "missing" ≠ "claimable": similarity, reservation, security-hold, dispute, and unpublish rules can block a `404` name — verify ownership and registry policy separately. Load `npx_confusion` when the consumer first treats a missing executable as an npm package spec; model other ecosystems independently.

### Mail and Identity

- expired organizational, supplier, recovery, notification, former-employee domains
- MX targets and catch-all aliases in applications, address books, SSO, password recovery, certificates, vendor accounts
- OAuth redirect/logout URIs, SAML endpoints, webhook callbacks, CORS/CSP allowlists, trusted-origin lists tied to retired hosts
- domain-based tenant verification and support/administrative identity flows

Differentiate receiving a tester-created message from intercepting real correspondence. Do not access unrelated mail or use received secrets/credentials.

### Telemetry, Control, and Protocol Infrastructure

- crash reporting, analytics, licensing, activation, NTP/DNS, support, health-check endpoints
- hardcoded agent/controller, webhook, callback, or exfiltration domains in deployed systems
- retired WHOIS/RDAP endpoints, certificate validation services, keyservers, mirrors, proxies, service discovery
- local/remote management domains in appliances, mobile apps, extensions, container images

Treat unexpected inbound traffic as potentially sensitive. Passive receipt does not authorize interaction, command issuance, credential use, or expansion beyond the approved sensor purpose.

## Discovery Order

1. **Corpus extraction** — from source and history, lockfiles, CI/IaC, release assets, SBOMs, container/VM layers (including deleted-file history), firmware rootfs/strings/configs, JS/mobile/desktop bundles, extensions, docs, logs and captures of controlled normal operation.
2. **JS/source-map provenance** — `harvest_source_maps` and `extract_endpoints_from_js` recover references compiled out of the visible UI but still shipped: retired asset hosts, abandoned API base URLs, telemetry endpoints. Record which bundle/build produced each reference and whether that build is the currently deployed one — stale-map references need version confirmation before counting.
3. **Resolution and ownership history** — A/AAAA/CNAME/NS/MX/TXT/CAA with full chains; current registrar/provider state via authoritative sources (custom-domain binding, reservation rules); historical DNS/CT/WHOIS-RDAP/package metadata/source history vs release timelines for drift; wildcard/catch-all/parked/tombstone detection.
4. **Version correlation** — compare vulnerable vs current builds: was the reference removed, replaced, or hardened? Record CAA, DNSSEC/DANE, certificate/custom-host requirements, pinning, embedded trust stores, independent content signatures.

Staged extraction, not one broad regex:

```bash
rg -n -i 'https?://|wss?://|s3[.-]|blob\.core\.|[A-Z0-9._%+-]+@[A-Z0-9.-]+' extracted/
# then query format-aware config keys, DNS/MX, certificate metadata,
# package manifests, and binary strings for bare hostnames/namespaces
```

Review bare-hostname candidates for prose, source-map, test, and generated-data false positives. Deduplicate content-addressed layers and repeated vendor boilerplate so prevalence is not inflated. Preserve source file, artifact hash, version, and surrounding semantic context for every candidate. Endpoints confirmed live in a deployed consumer (with provenance) may feed `query_surface` as trusted-origin leads.

## Live Consumer Confirmation

Within scope, observe a controlled consumer through:

- offline code/dataflow from trigger to request and response consumer
- DNS/HTTP proxy logs in a lab; packet capture or process/network tracing during a normal test operation
- a tester-owned canary endpoint configured through a supported setting
- already-authorized sensor/sinkhole telemetry

Record request method/protocol, SNI/Host, headers, authentication, body data classification, retry cadence, TLS verification, and how the response is parsed or executed.

## When Recon Is Done

Recon is complete when all hold — otherwise keep iterating:

1. **Coverage**: every supported deployed consumer class (update, mail, identity, telemetry, package, control) was extracted from, including bundle/source-map layers.
2. **Resolution evidence**: each candidate reference has current + historical resolution and ownership evidence, not just NXDOMAIN.
3. **Claimability level**: the highest proven level is recorded per consumer, with the authority check done before any acquisition.
4. **Liveness**: trigger and response semantics confirmed for consumers claimed vulnerable (source-confirmed at minimum, live-observed where authorized).
5. **Provenance**: artifact, hash, version, and extraction location recorded per reference; bundle-derived references tied to a deployed build.

## Security Analysis

Ask in order:

1. Can ownership/control actually transfer to an unrelated party?
2. Does an in-scope deployed consumer still resolve or contact it?
3. What authenticity/integrity checks survive endpoint takeover?
4. What response fields/content/protocol messages can the controller influence?
5. Under what identity and privilege does the consumer process them?
6. Is the trigger automatic, scheduled, administrative, user-driven, or update-only?
7. What population and versions remain affected?
8. What claimability level is proven, and is acquisition necessary for the remaining questions?
9. Could acquisition receive out-of-scope traffic or data?
10. Does this name serve several distinct consumers requiring separate impact analysis?

High-impact patterns: unsigned/weakly verified update or package content processed with system/admin privilege; JavaScript loaded under a trusted web origin or CSP allowlist; mail/recovery/identity messages delivered to a re-registered domain; secrets or device metadata sent to a reassigned endpoint; trusted control/telemetry responses parsed as commands, config, templates, or executable content; CA/domain verification or service discovery depending on mutable external ownership.

## Passive Sensor and Sinkhole Handling

Operating a domain or provider resource that receives real third-party traffic is a separate data-handling activity, not ordinary PoC hosting. Before enabling it, define: written authorization and legal/privacy owner; accepted protocols and non-interaction policy; collection minimization, encryption, access control, retention, deletion, redaction; handling for credentials, personal data, malware, out-of-scope victims; notification/escalation and provider/registrar coordination; prohibition on commands, authentication attempts, payload delivery, or use of received secrets.

Prefer aggregate metadata or a unique tester-controlled canary. Do not deliberately expose a genuinely vulnerable product to collect wild exploitation without separate deployment authorization and containment review.

## Relationship to Other Skills

- Load `subdomain_takeover` for dangling DNS records or custom-domain provider bindings; ordinary expiration/re-registration of registrable domains, MX identity, or embedded software endpoints stays here.
- Load `source_aware_sast` for targeted source/dataflow confirmation; string presence does not prove current ownership or live consumption.
- Load `agentic_system_security` only when the endpoint supplies or controls AI skills, plugins, MCP/model adapters, tool definitions, or effective agent authority.
- Load `semantic_confusion` only when a security decision and privileged consumer use different endpoint/package/alias representations or resolution results; pure temporal ownership drift does not require it.

## Validation Deliverable

Include:

1. exact consumer artifact/version/deployment and reference location
2. full DNS/provider/package resolution and current ownership evidence
3. historical ownership/decommission timeline
4. live or source-confirmed request trigger and accepted response semantics
5. TLS/signature/hash/authentication behavior
6. consumer privilege, affected population, configuration prerequisites
7. controlled ownership/canary evidence where authorized
8. highest claimability level and confidence in live-consumer/prevalence evidence
9. sensor/data-handling authorization when acquisition could receive existing traffic
10. separate impact analysis for each mail, identity, update, telemetry, code, or control consumer
11. remediation across both the endpoint and every retained consumer

## Common False Positives

- NXDOMAIN/tombstone on a name that cannot be registered or bound.
- Reference present only in dead code, examples, tests, or an undeployed version.
- Live requests hit a vendor-controlled wildcard/catch-all despite an apparently missing resource.
- Independently signed update content the reassigned endpoint cannot forge — metadata exposure, update suppression, unsigned manifest fields, and rollback behavior still require analysis.
- Expired domain in documentation but absent from authentication, mail, software, and deployed configuration.
- Unregistered package name with the consumer pinned to a private registry, scope routed by `.npmrc`, or command already satisfied locally.
- Registry policy/reservation/dispute/unpublish state blocking the contested registration.
- Inbound sensor traffic not attributable to an in-scope consumer/version.

## Remediation

- Remove or replace references in every supported and still-deployed version.
- Retain defensive ownership of externally embedded names for the consumer's realistic lifetime.
- Sign update/config/package content with independently managed, rotatable keys; enforce rollback/version policy.
- Eliminate implicit public fallback; pin registries, publishers, hashes, plugin identities.
- Inventory domain/MX/provider/package dependencies in decommission workflows and continuous monitoring.
- Revoke old credentials, rotate trust, provide a migration/kill-switch for stranded clients.
- Monitor DNS, CT, registrar, provider binding, package namespace, and live outbound traffic for ownership drift.

## Summary

External names are long-lived security dependencies. Track every consumer to its current controller, prove that deployed software still trusts the endpoint, analyze the integrity checks and processing privilege, and manage ownership for as long as any supported or abandoned client can call home.
