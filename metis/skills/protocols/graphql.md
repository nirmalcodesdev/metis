---
name: graphql
description: "GraphQL security testing: introspection gates and schema inference, resolver-level authorization bypass, batching and alias abuse, operation allowlists, and persisted-query provenance"
---

# GraphQL

Test GraphQL APIs. Authorization must hold per resolver/field — GraphQL's defining risk is that a parent-level check does not protect child fields, and one endpoint accepts arbitrary operations. Each gate below is paired with the check that catches it.

## Attack Surface

**Operations**: queries, mutations, subscriptions; persisted queries / APQ.
**Transports**: HTTP POST/GET (`application/json`, `application/graphql`), WebSocket (graphql-ws, subscriptions-transport-ws), multipart uploads.
**Schema features**: introspection, directives (`@defer`/`@stream`, custom auth directives), custom scalars (Upload, JSON, DateTime), Relay node IDs/connections.
**Architecture**: federation (`_service`, `_entities`), gateway-vs-subgraph authorization boundaries.

## Reconnaissance

Purpose: build the operation inventory that feeds `discover_api_surface` and later `query_surface`. Artifacts and what each proves:

- Endpoint probes: `POST /graphql`, `/api/graphql`, `/v1/graphql`, `/gql` with `{"query":"{__typename}"}`; `GET /graphql?query={__typename}`. A valid response proves the endpoint and its accepted transports.
- GraphiQL/Playground exposure with credentials — cross-origin with cookies can leak data via postMessage bridges.
- Stack fingerprint (Apollo, Hasura, HotChocolate, graphql-yoga, Ariadne) → dictates batching support, suggestion verbosity, APQ defaults.

### Introspection gates

Do not stop at the first `__schema` rejection — gates are frequently string-matched and bypassable:

- GET vs POST vs `application/graphql`; JSON-encoding and newline insertion (`{__schema\n{types{name}}}` won't match a naive `__schema` filter); comment/comment-block padding.
- Non-null variants, alternate entry points (`__type(name:)`), and IDE-specific probing (GraphiQL workspace queries).
- If truly gated: infer schema via **field suggestions** (submit near-miss names — `Did you mean ...?` errors enumerate the type graph field-by-field), "Expected one of" enum errors, type-coercion errors, and error taxonomy (distinct codes for unknown vs unauthorized fields prove field existence). Mine client bundles and source maps (`harvest_source_maps`) for operation names, fragments, and persisted-query hashes.

Recon is done when: the endpoint+transport matrix is recorded, the schema is acquired (or the inference baseline is set), and at least one valid object ID per principal is collected. Without per-principal IDs, authorization testing cannot start.

## Defaults → Checks

### Authorization bypass

**Field-level IDOR** — aliases comparing owned vs foreign objects in a single request:
```graphql
query {
  own: order(id:"OWNED")   { id total owner { email } }
  foreign: order(id:"OTHER"){ id total owner { email } }
}
```

**Child-resolver gaps** — parent checks auth, child assumes it was validated:
```graphql
query { user(id:"FOREIGN") { id privateData { secrets } } }
```

**Relay node resolution** — decode base64 global IDs, swap type/id pairs; verify per-type authorization inside resolvers, connection filters apply before pagination, and cursor tampering cannot cross ownership boundaries.

**OneOf inputs** (September 2025 spec): discover via `__Type.isOneOf`; zero-field/two-selector/extra-null-variable shapes must all fail coercion; then test authorization per selector branch — schema exclusivity does not ensure identical tenant checks ([spec](https://spec.graphql.org/September2025/#sec-OneOf-Input-Objects)). Confirm the deployed implementation supports OneOf before treating acceptance as a violation.

### Batching attacks

**Alias multiplexing** bypasses per-request rate limits and exposes per-field vs per-request auth inconsistency:
```graphql
query Multiplexed {
  a0: verifyInviteToken(code:"token_001") { valid }
  a1: verifyInviteToken(code:"token_002") { valid }
  # up to 100+ aliases
}
```
Use for: one-time token/MFA/invite-code brute force; batch mutation state-races (limited seats, promo credits) — pair with `send_race_burst` for timing.

**JSON array batching** (non-standard but common): `[{"query":"..."},{"query":"..."}]` in one POST → partial failures, rate-limit bypass, and response-ordering oracles. Check whether the server accepts arrays; if yes, always retest rate limits and per-operation gates through it.

### Introspection-adjacent gates: field suggestions

Suggestions are a data-exposure gate of their own: harvest via near-miss queries against every type you discover, seed brute-force wordlists, and re-check after any "unknown field" error. Disable-suggestions stacks (Apollo `maskFieldSuggestions`) turn this oracle off — verify silence is policy, not absence.

### Operation-name allowlists

When a gateway allows only registered operation names:
- Test exact-name reuse with **attacker variables** — allowlists gate the query text, not the variable values; replay a privileged operation with lower-privilege variables.
- Case/whitespace/alias variants of allowed names; operation-name vs document-shape mismatches.
- Check whether GET (cacheable) is allowlisted independently of POST.
- Verify per-operation authorization exists server-side, not just at the name gate.

### Persisted queries (APQ / doc_id)

- APQ: `{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"..."}}}` — first miss, then hit. Harvest hashes from client bundles/sourcemaps (`extract_endpoints_from_js`, `harvest_source_maps`); inventory administrative/unreleased operations.
- Replay privileged operations with attacker variables; test hash→operation mapping for principal and scope enforcement; bruteforce hashes for common operations.
- Enterprise `doc_id`/`operationId` deployments: extract operation maps, then verify server-side role enforcement when invoked with low-privilege sessions — the allowlist is not an authorization layer.

### Federation

- `_service { sdl }` exposure → full subgraph schema.
- `_entities(representations:[{__typename:"User", id:"TARGET"}])` → subgraph resolvers may not enforce auth; cross-subgraph IDOR via inconsistent ownership checks; caller-supplied `@external`/`@requires` fields trusted without authoritative validation; `apollo-federation-include-trace: ftv1` exposing subgraph topology.
- DataLoader cache-keys: must be `(tenant_id, object_id)`, never cross-request singletons.

### Other gates

- **@defer/@stream**: gated data returned in incremental delivery; confirm server support first.
- **Custom directives** (`@auth`, `@private`) annotate intent but don't enforce — verify each resolver path.
- **Subscriptions**: handshake-only auth, filter-args referencing foreign IDs, cross-tenant event leakage.
- **Complexity**: fragment bombs (`fragment x on User { friends { ...x } }`), wide selection sets, depth/cost limits, timeouts.
- **CORS/CSRF**: cookie-auth with GET queries enables mutation CSRF; missing SameSite/origin validation.
- **Uploads**: multipart spec abuse — multiple Upload scalars, filename traversal, ownership of returned URLs.
- **Input manipulation**: type confusion (`{id:123}` vs `{id:"123"}`), duplicate JSON keys (parser precedence), extra fields passed downstream, default argument values.

### Mature-tenant triage (avoid front-door fixation)

If the tenant chokepoint (`site(id:)`/`org(id:)`) returns consistent denial across 3-5 representative operations, stop testing under it and pivot to identity roots: `me`/`viewer`/`updateProfile`/`changeEmail`, invitations (`acceptInvite`, `switchTenant`), API keys/tokens (`apiClients`, `mintToken`), webhooks (`createWebhook`/`testWebhook`), billing (`billingPortal`, `changePlan`). High-impact findings concentrate at unscoped roots, not under enforced chokepoints. When field-level redaction returns `null`+`UNREACHABLE`, check alternative paths (`userSummary`, `publicProfile`, `exportUsers`), mutation return payloads, and audit/activity feeds.

## WAF Evasion

- Query reshaping: comments, block strings (`"""..."""`), unicode escapes, alias/fragment indirection, variables vs inline args, GET vs POST vs `application/graphql`.
- Fragment splitting across fragments/inline spreads to defeat naive signatures.
- HTTP/2 multiplexing to widen timing windows; batching to bypass rate limits.
- Case/underscore/unicode-homoglyph naming variants; aliases masking sensitive fields.
- Cache confusion: CDN caching without `Vary: Authorization`, variable manipulation affecting cache keys.

## Testing Methodology

1. **Fingerprint** — endpoints, transports, stack, IDE exposure.
2. **Schema mapping** — introspection or suggestion-driven inference to a complete type graph.
3. **Principal matrix** — unauth/user/premium/admin tokens, ≥1 valid object ID per subject.
4. **Field sweep** — every resolver, owned vs foreign IDs, aliased in one request.
5. **Transport parity** — HTTP, WebSocket, persisted queries for the same operation.
6. **Federation probe** — `_service`, `_entities`, `@requires` boundaries.
7. **Edge cases** — cursors, @defer/@stream, subscriptions, uploads, batching limits.

## Validation Requirements

- Paired requests (owner vs non-owner) showing unauthorized access.
- Resolver-level bypass: parent check present, child field exposes data.
- Transport parity proof (HTTP vs WebSocket, string vs persisted query).
- Federation bypass: `_entities` data without subgraph auth.
- Batching proof: rate-limit differential between single and aliased/array requests.
- Minimal payloads with exact selection sets and variable shapes; document exact resolver paths that missed enforcement.

## False Positives

- Chokepoint denial consistently enforced below the tenant root (stop testing there, don't report speculation).
- Per-request rate limits correctly applied to alias/array batches.
- Field suggestions disabled and error messages uniform across all probes.
- Persisted queries with server-side per-operation authorization verified by differential replay.
- `null` with error code treated as redaction working — only a bypass path proves leakage.

## Automation

Custom Python in `/workspace` (`httpx`/`requests`): introspection probe, candidate unbound root fields (`me`, `viewer`, `users`, `invitations`, `organizations`), alias multiplexing with rate-limit parity check. Keep every probe request/response for evidence.
