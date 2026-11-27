---
name: broken-function-level-authorization
description: BFLA testing for action-level authorization failures across endpoints, admin functions, and API operations
class: broken_function_level_authorization
recipe: broken_function_level_authorization
tier: conditional
display_name: BFLA (Broken Function Level Authorization / Vertical Privilege Escalation)
cwe:
- 285
- 862
keywords:
- bfla
- function level authorization
- vertical privilege
- admin bypass
- role bypass
triggers:
- admin route
- /admin
- role
- permission
- privilege
- panel
- backoffice
- staff endpoint
requires:
- two principals with distinct roles
closure: privileged functions invoked with lowest-privilege tokens are denied by a named server-side role check on every reachable path
---
# Broken Function Level Authorization (BFLA)

BFLA is action-level authorization failure: callers invoke functions (endpoints, mutations, admin tools) they are not entitled to. It appears when enforcement differs across transports, gateways, roles, or when services trust client hints. Bind subject × action at the service that performs the action.

## Attack Surface

- Vertical authz: privileged/admin/staff-only actions reachable by basic users
- Feature gates: toggles enforced at edge/UI, not at core services
- Transport drift: REST vs GraphQL vs gRPC vs WebSocket with inconsistent checks
- Gateway trust: backends trust X-User-Id/X-Role injected by proxies/edges
- Background workers/jobs performing actions without re-checking authz

## High-Value Actions

- Role/permission changes, impersonation/sudo, invite/accept into orgs
- Approve/void/refund/credit issuance, price/plan overrides
- Export/report generation, data deletion, account suspension/reactivation
- Feature flag toggles, quota/grant adjustments, license/seat changes
- Security settings: 2FA reset, email/phone verification overrides

## Reconnaissance

### Surface Enumeration

- Admin/staff consoles and APIs, support tools, internal-only endpoints exposed via gateway
- Hidden buttons and disabled UI paths (feature-flagged) mapped to still-live endpoints
- GraphQL schemas: mutations and admin-only fields/types; gRPC service descriptors (reflection)
- Mobile clients often reveal extra endpoints/roles in app bundles or network logs

### Signals

- 401/403 on UI but 200 via direct API call; differing status codes across transports
- Actions succeed via background jobs when direct call is denied
- Changing only headers (role/org) alters access without token change

## Key Vulnerabilities

### Verb Drift and Aliases

- Alternate methods: GET performing state change; POST vs PUT vs PATCH differences; X-HTTP-Method-Override/_method
- Alternate endpoints performing the same action with weaker checks (legacy vs v2, mobile vs web)

### Edge vs Core Mismatch

- Edge blocks an action but core service RPC accepts it directly; call internal service via exposed API route or SSRF
- Gateway-injected identity headers override token claims; supply conflicting headers to test precedence

### Feature Flag Bypass

- Client-checked feature gates; call backend endpoints directly
- Admin-only mutations exposed but hidden in UI; invoke via GraphQL or gRPC tools

### Batch Job Paths

- Create export/import jobs where creation is allowed but finalize/approve lacks authz; finalize others' jobs
- Replay webhooks/background tasks endpoints that perform privileged actions without verifying caller

### Content-Type Paths

- JSON vs form vs multipart handlers using different middleware: send the action via the most permissive parser

## Advanced Techniques

### GraphQL

- Resolver-level checks per mutation/field; do not assume top-level auth covers nested mutations or admin fields
- Abuse aliases/batching to sneak privileged fields; persisted queries sometimes bypass auth transforms

```graphql
mutation Promote($id:ID!){
  a: updateUser(id:$id, role: ADMIN){ id role }
}
```

### gRPC

- Method-level auth via interceptors must enforce audience/roles; probe direct gRPC with tokens of lower role
- Reflection lists services/methods; call admin methods that the gateway hid

### WebSocket

- Handshake-only auth: ensure per-message authorization on privileged events (e.g., admin:impersonate)
- Try emitting privileged actions after joining standard channels

### Multi-Tenant

- Actions requiring tenant admin enforced only by header/subdomain; attempt cross-tenant admin actions by switching selectors with same token

### Microservices

- Internal RPCs trust upstream checks; reach them through exposed endpoints or SSRF; verify each service re-enforces authz

## Bypass Techniques

### Header Trust

- Supply X-User-Id/X-Role/X-Organization headers; remove or contradict token claims; observe which source wins

### Route Shadowing

- Legacy/alternate routes (e.g., /admin/v1 vs /v2/admin) that skip new middleware chains

### Idempotency and Retries

- Retry or replay finalize/approve endpoints that apply state without checking actor on each call

### Cache Key Confusion

- Cached authorization decisions at edge leading to cross-user reuse; test with Vary and session swaps

### API Version Discrepancies & Route Shadowing

- **Legacy Route Parity**: Deployments often harden `/api/v2/*` with granular RBAC middleware while leaving legacy `/api/v1/*` or `/api/v0/*` routes operational with deprecated, perimeter-only auth checks.
- **Microservice Path Desync**: Reverse proxies frequently enforce auth on public prefixes (`/api/users`), but allow direct access to administrative microservice routes (`/admin/users`, `/internal/v1/users`, `/service/users`) if path rewriting is misconfigured.

### HTTP Verb Switching & Method Tunneling

- Changing `POST` to `PUT`, `PATCH`, or `DELETE`, and header overrides (`X-HTTP-Method-Override: PUT`, `X-Method-Override`, `?_method=PUT`) to execute administrative state changes on endpoints where only `POST` is filtered by middleware.

### Undocumented Administrative Action Parameters

- Probing parameters like `action=impersonate`, `role=admin`, `sudo=true`, `as_tenant=...`, `override_permissions=true` on standard member endpoints to trigger internal administrative branches.

## Autonomous Metis Tool Orchestration for BFLA

In mature architectures, administrative and privileged endpoints are hidden behind single-page applications, microservices, and edge gateways. Autonomous BFLA testing requires proactive surface mapping and dual-session replay.

### 1. Client-Side Bundle Endpoint & Secret Extraction
Privileged functions are frequently declared in frontend bundle code even when hidden from the current user's UI:
- Fetch all discovered JavaScript bundle files using Caido or `agent-browser`.
- Invoke `extract_endpoints_from_js(js_content=bundle_text)` to automatically extract:
  - Hidden `/admin/*`, `/internal/*`, `/management/*`, and `/system/*` routes.
  - Undocumented parameter names (`is_admin`, `sudo`, `impersonate_user_id`).
  - Potential API tokens, secret keys, or internal gateway headers.

### 2. Multi-Principal Session Management & Dynamic Token Correlation
- Verify sessions via `list_principals()`. Ensure at least one privileged session (Admin/Staff) and one standard member/anonymous session are registered.
- When registering principals, supply anti-CSRF and tenant tokens:
  ```json
  register_principal(
    principal_id="member_session",
    role="member",
    headers={"Authorization": "Bearer ..."},
    csrf_token="member_csrf_token_value"
  )
  ```
- Use `replay_across_principals(request_id=admin_req_id, principal_id="member_session")`. Metis will automatically swap both session cookies/auth headers and substitute the recipient principal's dynamic anti-CSRF token, ensuring the replay does not fail on ambient CSRF validation.

### 3. Zonal Transmutation & Method Smuggling
If an administrative endpoint returns `403 Forbidden` on standard JSON:
- Invoke `repeat_request(request_id, modifications={"method": "PUT"})` or `{"method": "PATCH"}`.
- Test zonal transmutation with `repeat_request(request_id, modifications={"transmute_zone": "multipart"})` or `{"transmute_zone": "form"}`. Legacy middleware filters often inspect only JSON payloads, leaving multipart requests unguarded at the action handler.

### 4. Differential Oracle & Primitive Recording
- Use `verify_boolean_differential(baseline_request_id=admin_req_id, true_request_id=member_replayed_req_id, false_request_id=unauth_req_id)` (or `evaluate_differential_access`) to prove that the low-privileged response matches the authorized admin baseline rather than the unauthorized rejection.
- Record any privileged access via `record_primitive(primitive_type="bfla_endpoint", value=route, source_surface=route, description="Administrative endpoint accessible to standard member principal")` to enable chaining with privilege escalation and account takeover.

## Testing Methodology

1. **Build Actor × Action matrix** - Unauth, basic, premium, staff/admin; enumerate actions per role
2. **Obtain tokens/sessions** - For each role. Check `list_principals()`. Credentials are registered by the Root Coordinator during Milestone 1 (Authentication). If missing, do NOT spawn child agents; either self-register directly or report to the Root Coordinator.
3. **Exercise every action** - Across all transports and encodings (JSON, form, multipart), including method overrides
4. **Vary headers and selectors** - Org/tenant/project; test behind gateway vs direct-to-service
5. **Include background flows** - Job creation/finalization, webhooks, queues; confirm re-validation

## Validation

1. Show a lower-privileged principal successfully invokes a restricted action (same inputs) while the proper role succeeds and another lower role fails
2. Provide evidence across at least two transports or encodings demonstrating inconsistent enforcement
3. Demonstrate that removing/altering client-side gates (buttons/flags) does not affect backend success
4. Include durable state change proof: before/after snapshots, audit logs, and authoritative sources

## False Positives

- Read-only endpoints mislabeled as admin but publicly documented
- Feature toggles intentionally open to all roles for preview/beta with clear policy
- Simulated environments where admin endpoints are stubbed with no side effects

## Impact

- Privilege escalation to admin/staff actions
- Monetary/state impact: refunds/credits/approvals without authorization
- Tenant-wide configuration changes, impersonation, or data deletion
- Compliance and audit violations due to bypassed approval workflows

## Pro Tips

1. Start from the role matrix; test every action with basic vs admin tokens across REST/GraphQL/gRPC
2. Diff middleware stacks between routes; weak chains often exist on legacy or alternate encodings
3. Inspect gateways for identity header injection; never trust client-provided identity
4. Treat jobs/webhooks as first-class: finalize/approve must re-check the actor
5. Prefer minimal PoCs: one request that flips a privileged field or invokes an admin method with a basic token

## Summary

Authorization must bind the actor to the specific action at the service boundary on every request and message. UI gates, gateways, or prior steps do not substitute for function-level checks.
