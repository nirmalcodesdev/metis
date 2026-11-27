---
name: mass-assignment
description: Mass assignment and API over-exposure testing for unauthorized field binding, privilege escalation, and schema introspection
class: mass_assignment_api_exposure
recipe: mass_assignment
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
# Mass Assignment and API Over-Exposure Specialist Playbook

Mass assignment (also known as Auto-binding or Object Injection) occurs when modern web frameworks and API controllers bind client-supplied request parameters directly into internal database models, domain transfer objects (DTOs), or ORM entities without strict field allowlists. API over-exposure occurs when endpoints return complete internal data models—exposing administrative flags, tenant secrets, internal IDs, and PII that were never intended for client display.

On modern bug bounty platforms (HackerOne, Bugcrowd, YesWeHack), mass assignment is a top bounty multiplier because it often elevates an unprivileged user directly to tenant admin (`role: "admin"`), unlocks premium enterprise tiers, or overwrites tenant ownership identifiers (`organization_id`, `tenant_id`).

---

## Core Rules for the Agent

1. **Extract Model Definitions Before Guessing**:
   Never guess field names blindly. Modern frontend bundles contain full TypeScript interfaces, GraphQL introspection schemas, and API documentation:
   - Call `harvest_source_maps(script_url=...)` on client `.js` bundles to unpack original TypeScript sources from `.js.map` files.
   - Run `discover_api_surface()` to extract REST endpoints, GraphQL types, and sensitive parameters.
2. **Prove Durable State Mutation**:
   A `200 OK` on a request with injected fields is NOT proof. You MUST prove that the injected field was persisted in the backend database:
   - Re-fetch the object or user profile via `GET /api/users/me` or `/api/v1/profile`.
   - Verify that the elevated role, extended quota, or modified tenant ownership appears in the subsequent response.
3. **Test Alternate Encodings & Nested Paths**:
   Modern JSON schema middleware often validates top-level JSON fields while ignoring nested object notation (`user.role`, `profile[isAdmin]`), form-encoded parameters, or array-wrapped values.
4. **Capture Caido HTTP Exchange IDs**:
   Attach the Caido `request_id` for the baseline probe and the mutation probe in `http_exchange_ids` when filing `create_vulnerability_report`.

---

## 1. High-Value Target Fields by Vulnerability Impact

When auditing API endpoints (especially `POST`, `PUT`, `PATCH` on profile, registration, organization, and billing endpoints), probe these high-value attribute clusters:

| Impact Category | High-Value Candidate Fields |
| :--- | :--- |
| **Privilege Escalation** | `role`, `roles`, `isAdmin`, `is_admin`, `admin`, `super_user`, `superuser`, `is_staff`, `permissions`, `scopes`, `access_level`, `security_group` |
| **Tenancy & Ownership Seizure** | `organization_id`, `org_id`, `tenant_id`, `account_id`, `workspace_id`, `owner_id`, `user_id`, `creator_id`, `parent_id` |
| **Account Verification Bypass** | `verified`, `email_verified`, `is_verified`, `emailVerified`, `status`, `account_status`, `state`, `email_verification_token` |
| **Billing & Tier Elevation** | `tier`, `plan`, `subscription_tier`, `plan_id`, `credits`, `balance`, `max_projects`, `seat_count`, `max_seats`, `trial_end`, `is_trial` |
| **Feature Flag Inversion** | `features`, `feature_flags`, `beta_access`, `can_impersonate`, `allow_impersonation`, `mfa_enabled`, `two_factor_required` |

---

## 2. Framework-Specific Model Binding Vectors

> **The oracle is not the response — it is the field after a fresh re-read.** A `200` that echoes the
> field back proves the binder accepted it; only a new `GET` after re-login proves it *persisted*, and
> only a persisted privileged field is a finding. `objects/assignable_fields` carries one row per
> binder with the shape that bypasses its allowlist; this section is the map, that table is the probe.
>
> **The second-order path is the one that gets missed.** The API serialiser may allowlist fields while
> an importer, a webhook consumer, a job worker, or a draft-to-publish transition writes straight to the
> model. Probe those as separate surfaces: set the privileged field on a draft, publish, fresh-read.
> A CSV/XLSX import that treats the header row as a column map is the same bug with a different door.

Modern frameworks handle parameter binding with unique vulnerabilities:

- **Node.js / Express / TypeScript (Prisma, Mongoose, TypeORM)**:
  - Often passes `req.body` directly to `prisma.user.update({ where: { id }, data: req.body })` or `User.findByIdAndUpdate(id, req.body)`.
  - Nested documents and virtual attributes are frequently writable without validation.
- **Ruby on Rails**:
  - `strong_parameters` misconfiguration: using `params.permit!` or accepting nested parameters via `accepts_nested_attributes_for` without strict limits.
- **Python (Django REST Framework / FastAPI)**:
  - ModelSerializers with `fields = '__all__'` or missing `read_only_fields` allow updating foreign keys and permissions.
  - Pydantic models with `extra = "allow"` allow passing unvalidated fields directly to ORMs.
- **PHP / Laravel**:
  - Eloquent models with empty `$guarded = []` or overly permissive `$fillable` arrays.
- **Java / Spring Boot**:
  - `@ModelAttribute` binds **every** request parameter to setters on the target object, so a field you
    never sent and the form never showed is still written. Jackson `@RequestBody` into a domain entity
    does the same for a JSON body. The discriminator is which annotation the handler uses: `@RequestBody`
    with a DTO is usually safe, `@ModelAttribute` with an entity usually is not.
- **NestJS / class-transformer**:
  - `plainToInstance` with `excludeExtraneousValues: false` (the default) keeps fields the DTO never
    declared; `@Exclude()` only strips them when `excludeExtraneousValues: true` is set and the class
    is actually transformed. Check the `ValidationPipe` whitelist and forbidNonWhitelisted options —
    both default to false.
- **Entity Framework / .NET**:
  - `db.Update(model)` from a bound view model marks every property modified, including navigation
    properties and `IsAdmin`-style flags the form did not post. `[Bind]`/`TryUpdateModel` without an
    allowlist is the equivalent of `permit!`.

> **The universal payload shape, in the order that beats allowlists:** top-level key, then nested object
> (`{"user":{"role":"admin"}}`), then bracket notation (`user[role]=admin`), then array form
> (`roles[]=admin`), then duplicate key (`role=user&role=admin`, where the last or first wins depending
> on the framework). Send all five against the same field before concluding the binder is strict — an
> allowlist that filters the top level routinely passes the nested form straight through.

---

## 3. Autonomous Probing Pipeline & Tool Orchestration

### Step 1: Client Schema & Interface Mining
1. Harvest frontend bundles to uncover the complete backend model structure:
   - Call `harvest_source_maps(script_url="https://app.target.com/assets/index.js")`.
   - Inspect unpacked TypeScript interfaces (e.g. `interface UserProfile { id: string; role: 'user'|'admin'; isVerified: boolean; tenantId: string; }`).
2. Run `discover_api_surface()` to extract all mutation endpoints and sensitive parameters captured in proxy history.

### Step 2: Mass Assignment Probing via Custom Scripts
Write a custom Python script in `/workspace` or use `repeat_request` to inject administrative attributes:
1. Inject common privilege escalation attributes:
   `{"role": "admin", "isAdmin": true, "tier": "enterprise", "verified": true, "permissions": ["*"]}`
2. For domain-specific business fields (e.g. credits, tenant ID):
   `{"tenant_id": "target_tenant_uuid", "plan": "unlimited", "seat_count": 999}`

### Step 3: Nested & Bracket Notation Probing
If top-level JSON fields are rejected or filtered:
1. Probe nested objects:
   ```json
   {
     "user": {
       "role": "admin",
       "is_admin": true
     }
   }
   ```
2. Probe bracket and dot paths (common in PHP, Rails, and Express `body-parser`):
   - `profile.role=admin`
   - `user[isAdmin]=true`
   - `settings[permissions][]=admin`

### Step 4: JSON Schema Tampering & Type Juggling
Many API controllers validate types loosely:
1. Array-wrapping: Send `{"role": ["admin"]}` via custom script or `repeat_request`.
2. Null injection: Send `{"status": null}` to reset locks or bypass checks.
3. HTTP Parameter Pollution: Send duplicate parameters (`?role=user&role=admin`) to exploit parameter precedence in API gateways.
4. **ORM Connect & Relational Over-Posting**: In modern Prisma/TypeORM backends, probe relational binding fields such as `{"organization": {"connect": {"id": "target_org_id"}}}` or `{"tenant": {"id": "target_tenant"}}` during profile updates or entity creation.
5. **NoSQL Model Injection**: In MongoDB/Mongoose apps, probe `$set`, `$rename`, or `$unset` operators: `{"$set": {"role": "admin"}}`.

### Step 5: Verification of Persisted State
1. Execute a subsequent `GET` request as the modified user (e.g. `GET /api/v1/users/me` or view settings page).
2. Confirm that the injected attribute value is returned in the response or that administrative features/routes become accessible.
3. Record the confirmed primitive using `record_primitive(primitive_type="mass_assignment_field", value=field_name, source_surface=route, description="Unprotected model attribute persisted via write endpoint")`.

---

## 4. API Over-Exposure & Sensitive Data Harvesting

API Over-Exposure occurs when APIs return full internal database models:
1. Inspect Caido responses for endpoints returning user records, organizations, or audit logs.
2. Look for excessive fields omitted from UI rendering:
   - Password hashes (`bcrypt`, `argon2`), password reset tokens, MFA secret seeds.
   - Internal microservice URLs, AWS/GCP bucket names, staging endpoints.
   - PII of other tenants (emails, phone numbers, home addresses, billing details).
3. If an endpoint exposes sensitive internal tokens or other users' PII, file an Information Disclosure or Mass Data Exposure finding.

---

## 5. Verification Checklist Before Reporting

Before calling `create_vulnerability_report`, ensure your proof meets the highest evidentiary standard:

- [ ] **Persisted State Confirmation**: Demonstrate that the injected field was saved to the database (proven via subsequent GET or access to restricted functionality).
- [ ] **Privilege Delta**: Clearly demonstrate what permissions or capabilities were gained (e.g. "User upgraded from free tier to enterprise plan", "Standard user elevated to organization admin").
- [ ] **Minimal Reproduction Request**: Provide the clean HTTP request/response showing the minimal injected payload.
- [ ] **HTTP Exchange IDs**: Attach Caido exchange IDs (`http_exchange_ids=[...]`).
- [ ] **CWE Tagging**:
  - Mass Assignment / Auto-Binding: Set `cwe="CWE-915"`.
  - Sensitive Data Exposure / Excessive Data Exposure: Set `cwe="CWE-213"`.
