---
name: idor
description: IDOR/BOLA object-level authorization testing across tenants, nested routes, batches, GraphQL and async surfaces
class: idor
tier: core
display_name: IDOR/BOLA (Insecure Direct Object Reference / Broken Object Level Authorization)
cwe:
- 639
- 284
- 285
- 862
- 863
- 915
keywords:
- idor
- bola
- bfla
- object level
- direct object
- authorization bypass
- broken authorization
- privilege escalation
- access control
- mass assignment
- mass_assignment
requires:
- two authenticated principals registered via Milestone 1 (Authentication)
closure: cross-principal replay across every object-bearing endpoint consistently denies foreign identifiers with a named, paired control on each reachable path
---
# IDOR / BOLA — Object-Level Authorization

## When this applies

- Any request that carries an object identifier: path segment, query value, JSON body field, header (`X-User-Id`, `X-Tenant-Id`), GraphQL argument, cursor, or a storage/share URL.
- Multi-tenant SaaS where the token carries `org_id`/`tenant_id` but the endpoint also takes an object id — the two are rarely compared.
- Single-record endpoints (`/invoices/{id}`, `/documents/{uuid}/download`, `/users/{id}/settings`). List endpoints usually filter by tenant; detail endpoints often do not.
- Nested routes where the parent id is checked and the child id is not: `/orgs/{org}/projects/{project}`, `/teams/{team}/members/{user}`.
- Bulk/batch endpoints (`{"ids":[...]}`), export/import jobs, webhook subscriptions, PDF/CSV renderers, share links, and presigned storage URLs — paths that authorize once at creation and re-use the reference later.
- GraphQL `node(id:)`, Relay global IDs, and REST endpoints that accept opaque base64 or `gid://` identifiers.

## Mature-program reality

- The naive `?id=2` swap on a list page was fixed years ago. What remains is **partial** authorization: authentication without ownership, a role check without a tenant check, a parent check without a child check, and first-element-only validation on arrays.
- UUIDs are not a control. They leak through `node(id:)` global IDs, invite/share links, avatar and attachment keys, activity feeds (`created_by`, `assignee`), email headers, PDF metadata, `sitemap.xml`/`robots.txt`, JS bundles, error traces, and `Link`/`ETag` headers. UUIDv1 and UUIDv7 embed a timestamp and are partially predictable; a UUIDv4 that appears in an emailed or logged URL is disclosed, not secret.
- The check that exists is "is the caller authenticated / does the caller hold role X". The missing check is "does **this** caller own **this** object in **this** tenant". Test the second, never the first.
- Async and service-to-service paths — queue workers, webhook dispatchers, export renderers, search indexers — run with ambient system authority and re-fetch the object by id with no tenant predicate. They are the most productive surface on a mature target.
- Version drift is real: `/v2` is hardened, `/v1` or a mobile-only host is not. Treat each version as a separate authorization implementation.
- GraphQL is the densest source. Field resolvers and the `node(id:)` interface frequently bypass per-type checks that the top-level typed query enforces.

## Fingerprint first

Two harmless requests decide the branch:

1. `GET /api/me` as owner and as attacker. Compare the tenant/org identifier each token carries. If both principals share a tenant, register a second tenant before testing — otherwise every "cross-tenant" result is contaminated.
2. Fetch the owner's object as owner, as attacker, and anonymously. Record the three status/body pairs. The branch is the answer:
   - `200 / 200 / 200` — no authentication at all; report as missing auth, not BOLA.
   - `200 / 403 / 401` — an object check exists; move to bypass rungs and second-order surfaces.
   - `200 / 404 / 401` — existence hiding; the read is masked, but write/delete/export/share usually are not.
   - `200 / 200 / 401` — auth-only; this is the classic BOLA and the highest-yield branch.

Decode the id codec in the same pass: base64 and `gid://` usually reveal `Type:id`, and the type name is a second attack axis (rung 6).

## Test ladder

Ordered by cost and decisiveness. A decisive negative on a rung closes the branch; do not grind cosmetic variants.

1. **Three-principal read matrix (cheapest, most decisive).** Owner read, attacker read, anonymous read of the same object. Oracle: the attacker body matches the owner body on sensitive fields, not merely status 200. Control: the attacker reading their own object returns their data. Run `evaluate_differential_access` with the owner exchange as baseline and the attacker exchange as probe; it classifies allow/deny and flags body similarity so you are not eyeballing JSON.
2. **Same-tenant vs cross-tenant pair.** Run the matrix twice: an object in the attacker's own tenant and one in the victim tenant. `200` on the same-tenant object and `403` on the cross-tenant one means the check is tenant-scoped and correct. `200` on both means the check is only "authenticated". This pair is what separates a finding from "the attacker had broad read".
3. **Write, then read back as the owner.** `PATCH /api/documents/{victim_id}` with `{"title":"MUTATED_BY_B"}`, then `GET` as owner. A `200` to the attacker proves nothing; the owner's fresh read showing the new value is the proof. Repeat for `DELETE` (owner read returns 404) and for state transitions (`status`, `archived`, `owner_id`). The attacker's own re-read is not evidence — it may be a cached or per-user projection.
4. **Parent/child mismatch.** `PUT /api/orgs/{attacker_org}/projects/{victim_project}`. Many handlers authorize the parent path segment and then update the child by its own id. Oracle: the victim project mutates while the URL's org is the attacker's. Variants: `/users/{me}/orders/{victim_order}`, `/teams/{attacker_team}/members/{victim_user}`.
5. **Batch and array smuggling.** `{"ids":[own_id, victim_id]}` and `{"ids":[victim_id]}`. Middleware often authorizes the first element or treats the array as a set. Oracle: the victim record appears in the response or is mutated. Also send an array where a scalar is expected (`{"id":["victim"]}`) and vice versa — coercion paths routinely skip the check.
6. **Opaque/global id decode and type swap.** Base64-decode `VXNlcjoxMDQy` and `gid://shopify/Customer/123`; rebuild with the victim id; then swap the type (`Invoice:999` → `User:999`). `node(id:)` resolves any type implementing the interface, and per-type authorization is often missing even when the typed query has it. Oracle: a type you should not read returns its fields.
7. **Relational expansion.** `?expand=owner`, `?include=customer,billing`, JSON:API `include=`, `?fields=`. The base object may be scoped while the included relation is loaded by id with no tenant predicate. Oracle: the expanded sub-object belongs to another tenant. Same for `select`/`populate` params in ORMs.
8. **Cursor and pagination tamper.** Base64-decode the attacker's `next_cursor`, change the tenant/user field or the offset, and re-issue. Oracle: rows from another tenant appear in the next page. An owner cursor presented in the attacker's session is still an object reference even when it is signed.
9. **Second-order surfaces.** Create an export, report, webhook, or share link that *references* a victim id, then read the artifact. `POST /api/exports {"scope":{"project_id": victim}}` → download the CSV. `POST /api/webhooks {"filters":{"project_id": victim}}` → trigger an event and read the callback (`configure_callback_endpoint`, `check_callback_hits`). `POST /api/share {"document_id": victim}` → open the link anonymously. These paths authorize the *creation* call, not the *read*.
10. **Version and transport drift.** Replay the object id against `/v1`, `/v2`, a mobile-only host, and GraphQL. A `403` on the current route and `200` on the legacy one is a live finding; confirm it is not an alias by sending a value the new validator rejects.

Stop rules: if rung 1 is `200/403/401`, rung 2 shows the same-tenant/cross-tenant split is correct, and rungs 4-9 are clean, the object-level control is real on this surface. Record coverage and move to a different object family — do not spend the remaining budget on cosmetic bypasses.

## Verification discipline

- Baseline: owner reading the object. Control: attacker reading an object they own. Probe: attacker reading the victim object. All three are required; any two can be explained away.
- A `403`/`404` is a negative, not a maybe. Do not re-test the same id with case, trailing-slash, or encoding variants more than once — if the router normalizes, the authorization decision does not change.
- For write claims, the change must be observed from the owner's session, after the write, with a fresh request and no cache. Include the before value.
- For existence hiding (`404` on foreign ids), the read path is not the finding; test write, delete, export, and share, where masking is frequently absent.
- Do not report an IDOR because an id is sequential. Report it because a foreign principal received or changed the object. Enumeration is an acquisition story, not the vulnerability.
- If the id is a UUIDv4 with no leak path, say so explicitly and downgrade to informational. A theoretical IDOR with no acquisition path is not a finding.

## Evidence to file

- Owner exchange id (baseline read), attacker exchange id (probe), anonymous exchange id (control), and the attacker's own-object exchange (second control).
- The exact identifier and how it was obtained (share link, `node(id:)`, export, activity feed, email header).
- For writes: owner before/after reads plus the attacker's write response.
- For second-order: the job/subscription creation request, the callback hit or artifact, and the artifact's contents.
- The principal pair and both tenant ids, so the validator can re-run without guessing.
- `create_vulnerability_report` with CWE-639 for the object reference; CWE-284/862 when the missing control is broader than one object.

## Dead ends

- Sequential-id guessing on a hardened target: ids are UUIDs or prefixed (`cus_`, `in_`) and the detail route is checked. One probe, then stop.
- `X-User-Id` / `X-Organization-Id` header swaps: dead on any service that derives identity from the token. One request to confirm, not a campaign.
- Method override and content-type transmutation: these were 2019's answer. Modern routers bind the same authorization middleware to all verbs. Test once on the one endpoint that looked inconsistent, not everywhere.
- `?id=1&id=2` parameter pollution: frameworks take first or last deterministically and it rarely changes the authz decision. Cheap, low yield.
- Reporting an unauthenticated endpoint that returns only public data. Check field sensitivity before filing.

## Chain opportunities

- `record_primitive(primitive_type="foreign_object_read", ...)` → data-exposure report; if the object is a credential, session, or reset token, chain to ATO.
- `record_primitive(primitive_type="foreign_object_write", ...)` → integrity/tenant takeover; pair with `mass_assignment` to set `owner_id`/`role`.
- `record_primitive(primitive_type="leaked_uuid", ...)` → makes an otherwise-unreachable BOLA reachable; `synthesize_attack_chains` pairs the leak with the sink.
- IDOR on `user_id` in an email/phone change → `account_takeover_auth`.
- IDOR on an export or share link → unauthenticated data access; escalate severity by volume and sensitivity.
