---
name: mass-assignment
description: Framework-aware mass assignment probing of state-mutating endpoints, with persisted-field proof and nested/GraphQL/ORM bypass shapes
class: mass_assignment_api_exposure
tier: core
display_name: Mass Assignment and API Over-exposure (Object Injection, Shadow APIs, Excessive Data Exposure)
cwe:
- 915
- 213
- 1059
keywords:
- mass assignment
- api over-exposure
- api overexposure
- excessive data exposure
- object injection
- parameter binding
- shadow api
- undocumented endpoint
- zombie api
closure: state-mutating endpoints reject unmapped privileged fields (DTO allowlist) and responses expose no hidden model fields on reachable paths, or escalation is proven
---
# Mass Assignment and API Over-Exposure

## When this applies

- `POST`/`PUT`/`PATCH` mutations on profile, user, org, workspace, billing, and settings endpoints; registration (often the least-guarded binder).
- JSON APIs built on ORMs/models that serializers pass through: Rails `params.permit!`, DRF `fields='__all__'`, Prisma `data: req.body`, Mongoose `findByIdAndUpdate(id, req.body)`, Laravel `$guarded=[]`.
- GraphQL mutations whose input types are wired straight into update resolvers, or whose resolvers do `update(id, input)` wholesale.
- Import/export paths (CSV/XLSX importers treating header rows as column maps), webhook consumers, background jobs — second-order binders nobody allowlists.
- Any response that returns raw model rows (password hashes, reset tokens, `is_admin`, internal flags the UI never shows).

## Mature-program reality

On a hardened target, top-level `{"role":"admin"}` on `/api/users/me` is rejected or silently dropped — scanners did this years ago. Where the class still pays in 2024-2026:

- **Nested notation passes where top-level is filtered**: allowlist checks `body.keys()` while `body["user"]["role"]` or bracket-notation form fields (`user[role]=admin`) flow into nested-attribute updates (`accepts_nested_attributes_for`, Prisma nested `update`, Mongoose subdocument `$set`).
- **Framework-deserialization edges**: Spring `@ModelAttribute` entity binding, NestJS `plainToInstance` without `excludeExtraneousValues`, Pydantic `extra="allow"` forwarded to the ORM, Jackson deserializing into entities where `@JsonIgnore` sits on the getter (serialization) but not the setter (deserialization) — the field is hidden from reads but still writable.
- **GraphQL input objects with pass-through resolvers**: the input type rejects undeclared fields, but declared-but-privileged fields (`input.role`, `input.organizationId`, `input.status`) exist because the schema mirrors the model; or nested `where`/`connect` input leaks into Prisma-style resolvers.
- **Second-order binders**: draft→publish transitions, CSV importers, webhook payload→model hydration, admin "preview" endpoints — serializers are strict on the public route and absent on these.
- **Relational/ORM-operator injection**: Prisma `{"organization":{"connect":{"id":...}}}`, Mongoose `{"$set":{"role":"admin"}}`, `{"$rename":{"role":"_role"}}` — the binder filters keys but the ORM understands operator shapes.
- Over-exposure persists longer than write-side bugs: admin serializers reused for user-facing routes, `_all__` field inference, audit/log endpoints returning full rows.

## Fingerprint first

Two cheap requests decide where to spend budget:

1. **Read the write path's echo**: send a harmless unknown field `{"metis_probe":"1"}` (top level) on a mutation. Oracle: echoed back in response body / subsequent GET → model-shaped passthrough, high value; rejected with 400/422 → strict DTO, go after nested notation and second-order binders; silently dropped → allowlist present, still test bracket/GraphQL/import shapes.
2. **Identify the framework** from response shapes and error messages: Rails (`ActiveModel::Errors` arrays, 422), Django/DRF (`{"field":["This field is required."]}`), FastAPI (`{"detail":[...pydantic...]}`), Spring (`{"timestamp","errors"}`), NestJS (`{"message":[...],"error":"Bad Request"}`). Each answer selects a specific binder weakness — see the ladder.

Also fingerprint for GraphQL: POST `/graphql` `{"query":"{ __type(name: \"Mutation\") { name } }"}` — if enabled, pull mutation input types; that is your field dictionary, better than any wordlist.

## Test ladder

Ordered by cost and decisiveness. The oracle at every rung is the **fresh re-read**, never the mutation response.

1. **High-value field sweep on one endpoint** (registration + profile update + settings): one request per field, using the baseline payload `{"role":"admin","is_admin":true,"verified":true,"status":"active","plan":"enterprise","organization_id":"<victim-org-uuid>","tenant_id":"<victim-org-uuid>","price":0,"max_seats":9999,"mfa_enabled":false}` split into individual fields.
   Oracle: re-fetch object → field persisted and privileged.
   Proves: direct binding. Highest-value single test in the class.
2. **Type/shape juggling on a rejected field**: `{"role":["admin"]}`, `{"role":null}` (nulls sometimes reset a guard/lock), duplicate keys (`role=user&role=admin` in form encoding — first/last wins varies), and numeric/string flips (`{"price":0}` vs `{"price":"0"}`) — weak validators normalize after filtering.
   Oracle: persisted value changed after re-read.
   Proves: validator/binder order differential.
3. **Nested-notation bypass** (top level rejected): `{"user":{"role":"admin"}}` JSON, bracket form `user[role]=admin`, `profile[isAdmin]=true`, `settings[permissions][]=*`, Rails nested `user_attributes` shapes (`{"user":{"organization_attributes":{"plan":"enterprise"}}}`).
   Oracle: persisted after re-read.
   Proves: the allowlist filters top-level keys only — `accepts_nested_attributes_for`/ORM nested writes flow through.
4. **ORM-operator shapes** (Node stacks identified by fingerprint): Prisma `{"organization":{"connect":{"id":"<other-org>"}}}` on profile/workspace update (tenancy seizure); Mongoose `{"$set":{"role":"admin"}}`, `{"$unset":{"mfa_secret":1}}`, `{"$where":{}}` overlap — coordinate with the nosql_injection skill.
   Oracle: relation re-read shows new ownership/org membership.
   Proves: operator-aware object reached the driver past key filtering.
5. **GraphQL mutation probing**: pull `__type(name:"<Mutation>")` and each input type; for every update mutation, declare every input field regardless of UI (role, status, organizationId, isVerified, billing fields). Then: alias-batched identical mutations, and if the server uses Dataloader/persisted queries, the persisted-query allowlist's *variables* still carry the fields.
   Oracle: mutation response + fresh re-query of the object.
   Proves: schema mirrors model, resolver does wholesale `input→model` assignment.
6. **Second-order binders**: register/import/CSV-upload where the column/header map is attacker-named (`role,is_admin` as spreadsheet headers); draft-then-publish (set privileged field on draft, publish, fresh-read); webhook-config fields that hydrate into model attributes on retry.
   Oracle: privileged field persists through the transition.
   Proves: allowlist exists on the public route but not the worker/import path — the mature-program gap.
7. **Over-exposure sweep** on read paths (`/api/me`, admin-reused serializers, `/graphql` node queries): diff response keys against UI-rendered keys; look for password hashes (`bcrypt`/`argon2` prefixes), reset tokens, MFA seeds, `internal_*`, tenant secrets, other users' PII in list endpoints (coordinate with the idor/bola skill — this skill claims the *hidden-field* aspect only).

Stop rules: strict DTO echo-rejection on all three tested encodings (JSON top-level, nested, bracket) on registration AND profile update → binder is tight, budget goes to GraphQL/import paths once, then stop; every persisted probe is limited to your own test account — escalation claims need the capability delta, not just the field value.

## Verification discipline

- **Echo is not persistence.** A 200 that echoes `role:admin` proves the binder accepted the field; only a re-read after the write (and ideally a fresh session via `register_principal`/`replay_across_principals`) proves it persisted. Persisted-and-privileged is the finding bar.
- **Control field**: always carry a benign unknown field (`metis_probe`) in the same request. If the benign one persists too, the model is fully open (stronger finding). If only `role` persists and `metis_probe` doesn't, the field name matched something real — that specificity matters for the report.
- **Permission delta, not field delta**: prove the persisted field changes capability — access an admin-only route, exceed the quota, join the victim org (on accounts you own in the program). `evaluate_differential_access` between the pre/post principals gives the before/after.
- **Privileged-value honesty**: `"status":"active"` on an already-active account is nothing. Show the value transition (suspended→active, free→enterprise, member→admin) on an account where the original value was different.
- **Null-caveat**: fields that *look* writable but are recomputed server-side (derived totals) will revert — re-read twice, separated, before concluding.
- Re-run determinism: the validator re-runs the exact mutation + re-read pair; keep both `http_exchange_ids` adjacent and minimal.

## Evidence to file

- Baseline mutation (no injected fields) vs injected mutation vs fresh re-read — three `http_exchange_ids` in `create_vulnerability_report`.
- The persisted value visible in the re-read response body (annotated), plus the capability delta (admin route response, quota change, org membership listing).
- Framework/binder identification one-liner (so triage can locate the fix: e.g., "DRF ModelSerializer without read_only_fields").
- `record_primitive(primitive_type="mass_assignment_field", value=field_name, source_surface=route, description="Privileged field persisted via <encoding> on <endpoint>")` per confirmed field; `synthesize_attack_chains` when the field unlocks a second surface.
- GraphQL: the exact mutation string and variables, plus the input-type introspection excerpt showing the field exists in schema.

## Dead ends

- Top-level `{"role":"admin"}` alone against a strict DTO — one probe, not a campaign; if 400/422 with a field allowlist error, move to nested shapes.
- Spring `@RequestBody` + dedicated DTO endpoints — usually safe; reserve effort for `@ModelAttribute`/entity-bound handlers.
- Graphene/strawberry servers using explicit typed inputs *and* a service layer — tight; don't burn requests.
- Prisma/SQLAlchemy with explicit `data={...}` field selection in code you can read (white-box scans) — the binder never sees attacker keys.
- Claiming over-exposure on fields that are documented API contract (public `plan`, public `created_at`) — informational at best.
- `"is_admin":true` against auth systems that derive roles from JWT claims minted at login — the field persists in the DB but is never consulted; test the *claim minting* path instead (login-before/after comparison).
- Massive generic field dictionaries against modern typed frameworks — Pydantic/class-validator reject unknown keys by default; fingerprint first.

## Chain opportunities

- `mass_assignment_field` primitive on `organization_id`/`tenant_id` → cross-tenant membership → BOLA surface across the tenant (feed into `replay_across_principals`).
- `plan`/`price`/`seat_count` field → billing-state manipulation → free premium on an account you own; strongest when chained with invite/quota features to affect other users.
- `role` persistence → immediate admin route access; record and run `synthesize_attack_chains` for full-account/tenant compromise.
- `email_verified`/`mfa_enabled`/`status` fields → pre-auth-style unlocks; chain with the account-recovery skill surface for takeover chains.
- Over-exposed reset-token/MFA-seed read → immediate account takeover; record `exposed_secret` primitive rather than a generic over-exposure one.
