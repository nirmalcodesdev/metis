---
name: api_spec_testing
description: Spec-driven API pentesting — systematically exercise every endpoint from an ingested OpenAPI/Swagger/Postman inventory for authz, injection, and business-logic flaws
---

# API Spec Testing

When a target is an API specification (OpenAPI 3.x, Swagger 2.0, or a Postman
collection), the root task lists it under **API Specifications** with the path
to the spec file in the workspace and the authorized base URL(s). Read the spec
file first and build your own endpoint inventory from it — every operation with
its method, path, parameters, request-body schema (resolve `$ref`/`allOf`), and
auth scheme. Do not rediscover the surface by crawling. Walk the inventory
operation-by-operation and prove findings against the live base URL(s), which
are authorized in scope.

## Methodology

**1. Baseline the contract.** For each endpoint, send a well-formed request that
matches the declared schema and record the normal response (status, shape,
auth requirement). This baseline is what every abuse case is compared against —
a finding without a baseline is indistinguishable from expected behavior.

**2. Enumerate coverage.** Track every `METHOD path` in the inventory and mark it
tested. Undocumented-but-implied siblings are worth probing too (e.g. if
`GET /users/{id}` exists, try `PUT`/`DELETE`/`PATCH` on the same path even when
the spec omits them — specs routinely under-document write operations). Probe
the object-scoped siblings of collection endpoints (`/users` → `/users/{id}` →
`/users/{id}/relations`) and CRUD verbs the spec omits.

**3. Prioritize by risk.** Object-scoped reads/writes, exports, admin/staff
operations, and anything touching billing, auth, or PII first.

## What to test per endpoint

Test the full range of API weaknesses against each operation, driven by what the
contract reveals — do not treat the following as an exhaustive checklist. The
highest-yield classes on APIs are **authorization** flaws, since the spec hands
you the object identifiers and privilege boundaries to abuse:

- **BOLA/IDOR**: swap `{id}`/`accountId`/`tenantId` across two accounts. The
  spec tells you which parameters are object references — test each one
  independently, including nested paths and body fields, not just the path id.
- **BFLA**: privileged operations with a lower-privilege token.
- **Missing/broken auth**: replay with the token stripped, expired, or garbage
  against endpoints whose declared auth says one is required.
- **BOPLA/mass assignment**: add role/status/quota/price fields from the
  declared schema to requests that shouldn't set them. A writable
  `isAdmin`-shaped field in the schema is a direct test target.
- **Excessive data exposure**: compare response fields against what the
  operation's purpose needs; the spec's response schema often includes
  internal fields the live API still returns.
- **Injection and type confusion** on every parameter: swap types in JSON
  bodies (`"id": {"$gt": ""}`, arrays where scalars are declared, `null`,
  oversized values) and inject syntax into every string parameter.
- **Business logic and rate-limit abuse** across multi-step flows — but see
  `counterevidence` kill rules: a missing rate limit alone is a primitive,
  not a finding.

Beyond these, follow the contract wherever it suggests something else worth
probing.

## Spec vs. live drift

Drift between the documented contract and the running API is itself evidence:

- **Declared auth not enforced** (endpoint reachable with no/expired token) —
  strong finding; verify with the baseline pair.
- **Undocumented parameters accepted** (they change behavior) — mass-assignment
  surface the schema hides; name the accepted parameter in the finding.
- **Undocumented endpoints/verbs discovered by probing** — inventory gaps;
  test them as first-class operations and record them via `record_coverage`.
- **Declared constraints not enforced** (max length, enum, required fields,
  format) — usually a robustness note; only a finding when it enables a
  security-relevant path (e.g. a validator bypass that reaches a sink).

## Validation

A finding is only real once reproduced against the live base URL with a
concrete request/response pair. Capture the exact HTTP request (method, path,
headers, body) and the response proving impact (another account's data, a
privileged action succeeding, an injected payload executing).

**The two-account diff is the standard for authorization findings**: same
request, different token, unauthorized success. One request is a
demonstration; rerun it with a fresh session to make it a reproduction. For
every object id in a finding, record its acquisition story (sequential?
leaked? enumerable?) — an unexplained pasted UUID is an untested
prerequisite, not a PoC.

**Kill ambiguity before rating:**

- `404` vs `403` on a foreign object: distinguish route-not-exists from
  object-not-exists by requesting the same id as its owner. If the owner also
  gets 404, you learned nothing about authz.
- A differing *status code* with an identical or empty body is not a leak;
  the differential must be in the response body (data you shouldn't see,
  fields that changed).
- An error message that echoes your payload is not injection until the
  context proves evaluation (execution, error-based data retrieval, or a
  structural change to a subsequent query).

## Tips

- The base URL(s) from the spec are authorized targets — send real traffic.
- Path templates use `{param}`; substitute real values from your baseline.
- For Postman collections, saved example values and environment variables are
  strong hints for valid inputs — use them to get past validation quickly.
- Keep a running coverage table so no operation in the inventory is skipped;
  record swept-but-clean endpoints with `record_coverage` so clean and
  unvisited are distinguishable.
- Content-type discipline: match the endpoint's declared encoding — JSON to a
  form-parsing endpoint dies before the payload is evaluated, and a lazy
  conclusion records that as "not vulnerable" (see `counterevidence`).
