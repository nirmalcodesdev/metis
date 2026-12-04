---
name: broken-function-level-authorization
description: BFLA testing for action-level authorization failures across endpoints, admin functions, and API operations
class: broken_function_level_authorization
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

## When this applies

- More than one role exists (member, owner, admin, support, billing) and the UI hides actions per role.
- Admin/staff consoles, support tooling, internal endpoints behind a gateway, or paths like `/internal/`, `/manage/`, `/backoffice/`, `/ops/`.
- Endpoints that take an `action` parameter, a role field, or verbs such as `invite`, `approve`, `refund`, `void`, `impersonate`, `export_all`, `suspend`.
- GraphQL mutations/fields that are admin-only in the schema but reachable by any token.
- Multi-transport stacks — REST + GraphQL + gRPC + WebSocket + job queue — where enforcement differs between them.
- Mobile or legacy clients exposing endpoints the web app no longer calls.

## Mature-program reality

- `/admin` is usually role-gated at the edge. The remaining gaps are admin **functions** living on non-admin paths (`/api/users/export_all`, `/api/invoices/{id}/void`), support and impersonation tools, GraphQL field-level authz, and background job finalize/approve.
- The check that exists is often "the caller has **a** role", not "the caller has **this** role for **this** tenant". A tenant-A admin can frequently invoke tenant-B's admin action by changing the tenant selector.
- Approval workflows (refund, payout, KYC, deploy) are split: create is checked, finalize is not. The finalize handler trusts the job's stored owner or nothing at all.
- Edge gateways enforce on the public prefix; direct-to-service routes, path-rewritten routes, and alternate hosts skip the check. Path normalization against string-matching gateways is still productive.
- GraphQL: top-level query auth does not cover nested mutations or admin fields. Aliases and batching hide a privileged operation inside a nominally safe request.
- WebSockets: handshake auth does not imply per-message authz; privileged events are often accepted after joining a normal channel.

## Fingerprint first

- Call one known admin-only action with a member token and with an anonymous token. If both `401/403`, a control exists; if member `200` and anonymous `401`, the gate is role-only — go straight to cross-tenant and function variants.
- Inspect `/api/me` (or `/api/users/me`) for the exact role vocabulary the server trusts: `role`, `is_staff`, `permissions[]`, `scopes`, `groups`. A token with `role: member` but `permissions: ["*"]` is a different branch.
- Check whether privilege is selected by a header (`X-Tenant-Id`, `X-Org-Id`) or by path/subdomain. If so, the authz decision and the data selector are decoupled — the classic tenant-admin confusion.

### Where the gate is, and where it is not

| Layer | Typical enforcement | Typical miss |
| :--- | :--- | :--- |
| CDN / WAF | blocks `/admin` by path | alternate path, method, or host |
| API gateway | validates token, injects `X-User-Id` | backend trusts the header; path rewrite skips the route policy |
| REST controller | `@PreAuthorize("hasRole('ADMIN')")` | sibling endpoint, `action=` branch, bulk variant |
| GraphQL | top-level query auth | field resolver, mutation, `node(id:)` |
| Job worker | trusts the enqueuer | finalize/approve by job id |
| WebSocket | handshake auth | per-message event authz |

The row that fails is the finding. Name the layer in the report — validators re-test the exact boundary, not the whole stack.

## Test ladder

Ordered by cost and decisiveness.

1. **Actor × action matrix (cheapest).** Enumerate 10-20 privileged actions and call each with member, admin, and anonymous tokens. Oracle: member succeeds where anonymous fails and admin succeeds. This localizes the gap to a function, not a class, and prevents wasting budget on `/admin` when the bug is `/api/users/export_all`.
2. **Function on a non-admin path.** `/api/users/export_all`, `/api/invoices/{id}/void`, `/api/orgs/{id}/members/invite` with `{"role":"admin"}`. The URL does not announce privilege; the handler does. This is the highest-yield rung on mature targets.
3. **Method and verb drift.** `GET`→`DELETE`, `POST`→`PUT`/`PATCH`; `X-HTTP-Method-Override`, `X-Method-Override`, `?_method=`. Gateways that allowlist `GET /api/x` but not `DELETE /api/x` are common.
4. **Path normalization against the gateway.** `/admin/..;/admin/users`, `/api/v1/./admin`, `//admin//users`, `/Admin/Users`, `%2fadmin`, trailing `;`. Oracle: `200` from the backend where the edge returned `403`. One request per shape; stop when the router returns a consistent `404`.
5. **Header trust.** `X-User-Id`, `X-Role`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-User`, `X-Authenticated-User`. Contradict the token (`X-Role: admin` with a member token) and observe which source wins. Dead on services that derive identity from the token; alive on gateways that inject identity headers.
6. **GraphQL field-level authz.** Introspect for admin-only mutations and fields; call them with a member token. Batch a privileged field with an allowed one via aliases. Try `__typename` on admin types and persisted queries that bypass the auth transform.
7. **Tenant-admin confusion.** With a tenant-A admin token, invoke tenant-B's admin action by changing `org_id`/`tenant` in path, body, or header. Oracle: cross-tenant state change. This is the most common surviving BFLA in mature SaaS.
8. **Job finalize/approve.** Create an export/import/refund as a low-privilege user, then call `finalize`/`approve`/`process` on someone else's job id. The create path is checked; the finalize path often trusts the job's stored owner or nothing.
9. **Impersonation and support tools.** `/api/impersonate`, `/api/support/login_as`, `?as_user=`. If a member can mint a session for another user, that is full ATO, not BFLA-lite — report at critical.
10. **gRPC and WebSocket.** Reflection lists methods the gateway hid; call admin methods directly with a member token. For WS, join a normal channel then emit `admin:*` events.
11. **Cache key confusion.** If an authorization decision is cached at the edge keyed by path only (not by `Authorization`/cookie), a privileged response can be served to a member. Request the action as admin, immediately as member, and compare bodies; vary `Vary` inputs and session order.

Stop rules: if rung 1 shows member == anonymous (both `401`) across the action set, the function gate is real. Do not spend budget on path tricks for that action; move to the next function.

## Verification discipline

- The claim is "a lower-privileged principal invoked a function it should not". Show the member request, the member response, the admin control (same request, admin token), and the anonymous control.
- Durable state change: before/after from an independent read, not the mutation response.
- For path/header bypasses, include the edge response (`403`) and the backend response (`200`) for the **same** logical request.
- Do not report a `200` that returns an empty body or an `{"error":"not authorized"}` JSON with status 200. Read the body.
- Cross-tenant claims require two tenants and both tenant ids, otherwise the result is ambiguous.

## Evidence to file

- Actor × action table with status and a body digest per cell.
- The exact bypass shape (path, header, method, content-type) and the control that failed.
- For job paths: job id, create exchange, finalize exchange, resulting artifact.
- `create_vulnerability_report` with CWE-285/862; CWE-269 when the action is impersonation.

## Dead ends

- Guessing `/admin` on a hardened target: it is `403` and the edge is correct. The bug is on a non-admin path.
- `X-Forwarded-For: 127.0.0.1` for "internal" access: dead unless the app has an explicit localhost trust, which is rare and usually already reported.
- Role strings in a cookie (`role=admin`): frameworks ignore unsigned client cookies for authz. One probe.
- Feature-flag endpoints: flipping a flag is a finding only if it unlocks a privileged **action**, not a UI element.
- `OPTIONS`-based discovery alone: a method list is not a bypass.

## Chain opportunities

- BFLA + mass assignment: an admin-only field accepted on a member-writable endpoint.
- BFLA + IDOR: an admin action applied to a foreign object.
- BFLA on `invite` with `role=admin` → tenant takeover.
- BFLA on impersonation → `account_takeover_auth`.
- Undocumented admin route from `shadow_api` → BFLA.
