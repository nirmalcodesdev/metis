---
name: idor
description: Insecure Direct Object Reference (IDOR/BOLA) testing for horizontal and cross-tenant access
class: idor
recipe: idor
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
# Insecure Direct Object Reference (IDOR / BOLA) Specialist Playbook

Insecure Direct Object References (IDOR), also known as Broken Object Level Authorization (BOLA),
occur when an application uses user-supplied input to access an object directly without validating
that the requesting user has authorization to access or mutate that specific resource. As an
autonomous penetration testing agent, your objective is to discover, validate with dual-session
evidence, and document horizontal, vertical, and cross-tenant IDOR vulnerabilities.

## Core Rules for the Agent

1. **Dual-Principal Testing is Mandatory**:
   Never attempt to verify an IDOR vulnerability using only a single user account. Guessing whether
   another ID exists does NOT prove authorization failure. You MUST test with at least two
   distinct principals:
   - **Owner / Victim (`user_a`)**: Owns the target object/resource.
   - **Attacker (`user_b`)**: Has no legitimate permissions over `user_a`'s object.
2. **Always Document the Identifier Acquisition Story**:
   A missing authorization check is only exploitable if an attacker can discover or predict the
   target identifier:
   - **Sequential / Enumerable IDs**: Integers (`101`, `102`), incrementing counters.
   - **Leaked Opaque IDs**: UUIDs or hashes leaked through public user directories, comments,
     exports, search APIs, or blackboard primitives (`list_primitives(primitive_type="leaked_uuid")` / `record_primitive(primitive_type="leaked_uuid", value=uuid_val, source_surface=endpoint, description="Leaked object identifier")`).
   - If a resource uses random high-entropy UUIDv4 identifiers with zero leak or enumeration path,
     the barrier must be explicitly noted.
3. **Verify State Changes from the Victim's Perspective (Write/Delete IDOR)**:
   For state-changing IDOR (updating, modifying, or deleting an object):
   - Sending a modification request as `user_b` and getting `200 OK` is not sufficient.
   - You MUST re-query the resource as `user_a` and confirm that `user_a`'s data was modified or
     deleted.
4. **Use Built-In Metis Principal Vault & ERG Tools**:
   - Query `list_principals()` to retrieve stored credentials across personas.
   - Populate the **Entity Relationship Graph (ERG)**: Call `record_principal_entity(principal_name="user_b", entity_type="invoice", entity_id="inv_123")` for owner resources, and for attacker resources. This automatically registers private IDs as canaries and maps cross-tenant entity pairs.
   - Use `replay_across_principals(request_id=..., owner_principal="user_b", attacker_principal="user_a", substitute_entities=True)` for detailed single-request deep dives with automatic anti-CSRF token synchronization and canary leak detection.
   - Capture Caido `http_exchange_ids` for owner baseline and attacker probes to attach to `create_vulnerability_report`.

---

## 1. Attack Surface & Parameter Sinks

Inspect Caido request logs (`list_requests`, `view_request`) for endpoints containing object
references:

- **RESTful Path Parameters**: `/api/v1/users/{user_id}/profile`, `/api/orders/{order_id}`,
  `/api/documents/{doc_uuid}/download`, `/teams/{team_id}/projects/{project_id}`.
- **Query String Filters**: `?account_id=...`, `?user_id=...`, `?report_id=...`, `?invoice=...`.
- **JSON Request Bodies**:
  ```json
  {
    "user_id": 1042,
    "role": "editor",
    "organization_id": "org_582"
  }
  ```
- **GraphQL Field Arguments**:
  ```graphql
  query {
    invoice(id: "aW52b2ljZToxMDI=") {
      id
      amount
      customer { email }
    }
  }
  ```
- **Batch & Bulk Operations**: Endpoints operating on arrays (`{"ids": [101, 102, 103]}`) which
  often validate authorization only on the first item in the array.

---

## 2. Detection & Validation Methodology

### Step 1: Principal Vault & Session Setup
1. Call `list_principals()` to inspect available sessions:
   - Verify that both `user_a` and `user_b` exist.
   - Note their session cookies and authorization tokens.
2. If credentials are missing:
   - Do NOT attempt to launch subagents (leaf specialists cannot spawn subagents).
   - If autonomous registration is open, register `user_a` and `user_b` directly via HTTP or
     `agent-browser` and record them with `register_principal`.
   - If registration is closed or blocked (CAPTCHA, bot protection, invite-only, SMS/email OTP):
     STOP AND ASK THE USER! In interactive mode, write out the requirement in plain text to the user
     and call `wait_for_user(reason="Need 2 test accounts or session cookies for IDOR testing")`,
     or message the root coordinator. The user is ready to supply accounts or cookies.
   - Once the user provides credentials, save them via `register_principal` and proceed.

### Step 2: Establish Resource Ownership
1. As `user_a` (Owner), create or retrieve a private object:
   - Example: Create a document or view private profile $\rightarrow$ Resource ID = `DOC_1001`.
   - Record the baseline request and verify that `user_a` successfully views or mutates it.
2. As `user_b` (Attacker), create a separate private object:
   - Example: Resource ID = `DOC_1002`.

### Step 3: Horizontal Read IDOR Verification
1. Capture the request where `user_a` reads their own private resource `DOC_1001` via Caido:
   ```http
   GET /api/v1/documents/DOC_1001 HTTP/1.1
   Host: target.com
   Authorization: Bearer <user_a_token>
   ```
2. Replay the request replacing `user_a`'s credentials with `user_b`'s credentials using
   `replay_across_principals` or Caido `repeat_request`:
   ```http
   GET /api/v1/documents/DOC_1001 HTTP/1.1
   Host: target.com
   Authorization: Bearer <user_b_token>
   ```
3. Evaluate the response:
   - **Vulnerable**: Returns 200 OK containing `user_a`'s sensitive content.
   - **Enforced**: Returns 403 Forbidden, 404 Not Found, or 401 Unauthorized.
   - *Caution*: Check whether an empty array (`[]`) or generic response is returned. If so,
     authorization is enforced.

### Step 4: Horizontal Write / Delete IDOR Verification
1. Prepare a modification request targeting `DOC_1001` (e.g. changing title to `'MUTATED_BY_B'`).
2. Transmit the modification request authenticated as `user_b`.
3. If the server responds with 200/204:
   - Re-fetch `DOC_1001` authenticated as `user_a`.
   - Confirm that the title rendered to `user_a` now reads `'MUTATED_BY_B'`.
   - If the victim's view shows the change, the Write-IDOR is mathematically verified.

### Step 5: GraphQL BOLA & Unbound Root Auditing
GraphQL applications frequently enforce authorization on top-level REST routes while resolvers in GraphQL accept arbitrary IDs:
1. **Test GraphQL Surface**: Test introspection queries or candidate root fields in custom scripts or via `repeat_request` to detect field suggestions and accessible unbound root queries (`viewer`, `user(id: ...)`, `invoice(id: ...)`).
2. **GraphQL IDOR Queries**: Replay queries supplying `user_a`'s entity ID using `user_b`'s authentication token:
   ```graphql
   query {
     organization(id: "org_user_a") {
       members { email role }
       billing { creditCardLast4 balance }
     }
   }
   ```
3. **GraphQL Mutation BOLA**: Probe mutations that mutate object state directly via input arguments:
   ```graphql
   mutation {
     updateUserProfile(input: { userId: "user_a_id", email: "attacker@metis.local" }) {
       user { id email }
     }
   }
   ```

---

## 3. Defense Evasion & Authorization Bypasses

When naive object-level authorization checks block direct replacement, test common bypasses:

### 1. HTTP Method Tunneling & Verb Tampering
- If `DELETE /api/orders/1001` is blocked:
  - Test `POST /api/orders/1001/delete`
  - Test `POST /api/orders/1001` with header `X-HTTP-Method-Override: DELETE`
  - Test `PUT /api/orders/1001?_method=DELETE`

### 2. Zonal Transmutation & Content-Type Switching
- If `application/json` enforces authorization via modern JSON schema middleware or edge filters:
  - Convert request to `multipart/form-data` using `repeat_request(request_id, modifications={"transmute_zone": "multipart"})`
  - Convert request to `application/x-www-form-urlencoded` using `repeat_request(request_id, modifications={"transmute_zone": "form"})`
  - Check whether legacy body parsers bypass authorization filters while mutating the database.

### 2b. Dynamic Token Correlation & Omni-Zone ERG Replay
- When replaying requests across distinct principals using `replay_across_principals`:
  - Metis automatically swaps authentication headers/cookies AND injects the target principal's `csrf_token`.
  - With `substitute_entities=True`, Metis substitutes identifiers across Zone 1 (Path), Zone 2 (Query), Zone 3 (Headers e.g. `X-User-ID`), and Zone 4 (JSON & raw bodies) using the Entity Relationship Graph.
- **Source Map Route Mining**: Call `harvest_source_maps(script_url=...)` on client `.js` bundles to unpack original TypeScript sources, exposing unlinked IDOR routes (`/api/v1/workspaces/{id}/audit_logs`), hidden parameter keys, and UUID schemas that standard crawlers miss.

### 3. Automated Semantic Mutation & Array Smuggling
- **HTTP Parameter Pollution**: Test query vs body parameter precedence (`?id=1002&id=1001`) via custom script or `repeat_request` to bypass authorization gateways.
- **JSON Schema Tampering & Array Wrapping**: Send `{"id": [1001]}` via custom script or `repeat_request`. Many frameworks bypass authorization middleware when receiving an array while the database query executes `WHERE id IN (...)`.
- **Batch & Bulk Endpoints**: Test `{"ids": [1002, 1001]}` where authorization middleware only checks ownership of the first element (`1002`) while the worker processes all entries.

### 4. Case Variation & Composite Keys
- Parameter casing: `userId`, `userid`, `USER_ID`, `user_id`.
- Tenant / Org scoping headers: Add `X-Tenant-ID`, `X-Organization-Id`, or `X-Workspace-Id` to
  test if cross-tenant scoping can be manipulated.

### 5. Modern ORM Type-Safety Fallacies & Relational BOLA
Modern cloud applications heavily utilize Object-Relational Mappers (Prisma, TypeORM, Drizzle, SQLAlchemy, Hibernate). Developers frequently assume TypeScript compilation or ORM schema constraints guarantee access control:
- **Unscoped Primary Key Lookups**: Endpoints frequently query `prisma.document.findUnique({ where: { id } })` without adding the session tenant filter (`where: { id, tenantId: session.tenantId }`). An attacker simply swaps the UUID/ID.
- **Relational Parent-Child Disconnection (Foreign Key Tampering)**:
  Nested endpoints such as `/api/workspaces/{workspace_id}/projects/{project_id}` often validate that the authenticated user has access to `{workspace_id}` (attacker's workspace), but the backend ORM query mutates `{project_id}` directly (`Project.update({ where: { id: project_id }, data: ... })`) without verifying that `project.workspace_id == workspace_id`.
  - **Attack Probe**: Send `PUT /api/workspaces/<attacker_workspace_id>/projects/<victim_project_id>` with attacker credentials. If the victim project mutates, relational BOLA is confirmed.
- **Nested Relation & ORM Connect Injection**:
  Modern ORMs allow nested relational updates in JSON request bodies (e.g. Prisma's `connect` syntax). During creation or update requests, inject relational connect objects:
  ```json
  {
    "name": "Audit Report",
    "organization": {
      "connect": { "id": "<victim_org_id>" }
    },
    "ownerId": "<victim_user_id>"
  }
  ```
  If the backend binds the entity to the victim's tenant or reassigns ownership, cross-tenant data hijacking is achieved.

### 6. Global Object ID (Relay / Base64 Encodings) Dissection
Enterprise GraphQL and modern REST APIs frequently expose opaque strings intended to obscure direct object references (e.g., `gid://shopify/Customer/12345` or `VXNlcjoxMDQy`):
- Inspect all opaque identifiers for Base64, Hex, or UUID encoding.
- Decode Base64 identifiers (e.g. `echo -n "VXNlcjoxMDQy" | base64 -d` -> `User:1042`).
- Tamper with the internal type name or numeric identifier (`User:1041` -> `VXNlcjoxMDQx`), and replay across principals.
- Probe cross-type substitution: replace an `Invoice:999` ID with `User:999` or `Organization:999`.

### 7. Second-Order IDOR in Async Tasks, Webhooks & Exports
In mature SaaS applications, immediate synchronous endpoints may enforce authorization, but asynchronous background task systems (Celery, BullMQ, Sidekiq, Temporal) run with ambient system authority:
- **Webhook Subscriptions**: Subscribe an attacker-controlled endpoint to events while passing victim entity filters (`"filters": {"project_id": "<victim_project_id>"}`). If the webhook worker emits event notifications containing victim data, second-order IDOR is verified.
- **Asynchronous Data Exports & Reports**: Initiate a bulk export request (`POST /api/export/csv`) supplying victim resource IDs (`{"export_scope": {"workspace_id": "<victim_workspace_id>"}}`). Retrieve the resulting download link when processing completes.

---

## 4. Exploitation & Chaining

1. **Leaked UUID + IDOR Chaining (XBOW Recipe)**:
   When IDs are UUIDs, use `synthesize_attack_chains` to chain a leaked UUID from a public profile,
   analytics API, or search endpoint with the IDOR sink.
2. **IDOR to Account Takeover (Critical)**:
   Target password reset endpoints, email update endpoints, or MFA disable endpoints referencing
   `user_id`:
   `POST /api/user/1001/change-email` with `{"email": "attacker@metis.local"}`.
3. **Mass Assignment + IDOR**:
   Combine IDOR parameter modification with mass assignment to overwrite privileged role fields
   (`is_admin`, `role`).

---

## 5. Verification Checklist Before Reporting

Before calling `create_vulnerability_report`, ensure your proof meets the highest evidentiary standard:

- [ ] **Dual-Principal Evidence**: Provide full request and response traces for both `user_a`
      (owner) and `user_b` (attacker).
- [ ] **Data Disclosure Proof**: Demonstrate that sensitive data belonging to `user_a` is returned
      to `user_b`.
- [ ] **Victim ID Acquisition**: Document how `user_a`'s identifier was obtained or enumerated.
- [ ] **Write Confirmation**: For mutation/deletion flaws, confirm the state change was verified
      from `user_a`'s session.
- [ ] **HTTP Exchange IDs**: Attach Caido exchange IDs for both sessions (`http_exchange_ids=[...]`).
- [ ] **CWE Tagging**:
  - Insecure Direct Object Reference: Set `cwe="CWE-639"`.
  - Improper Access Control: Set `cwe="CWE-284"`.
