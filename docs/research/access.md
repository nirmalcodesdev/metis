# Access-Control & Logic Classes — Exploitation and Reliable Detection (2024-2026)

Research input for `metis/skills/vulnerabilities/recipes/{idor,broken_function_level_authorization,mass_assignment,shadow_api,race_conditions,business_logic}.yaml`.

Each technique below is one candidate `where:` row. Column order matches the recipe kill mapping:
**technique | exact probe | oracle | positive control | kill mechanism | source + date**.

Two contract rules from `metis/skills/recipes/kill_control.py` shape every row and must survive editing:

1. `mechanism` may not contain an absolute quantifier (`every `, `everyone`, ` all `, `always`, `never`, `none`, `nothing`, `regardless of`, `in all cases`) — lint rejects a coverage claim in place of a named control.
2. `observation` and `control` must each name a checkable outcome (a status code, or a verb such as returns/rejects/persists/omits/differs). The `control` must describe what a *weak* target returns, not repeat the observation.

Evidence tiers used throughout: **[V]** verified by fetching the cited page this run; **[I]** inference from a verified mechanism applied to a target class, no direct source; **[U]** unverified — do not cite as fact.

---

## 0. The measurement layer: three principals and a field-level oracle

Every row in sections 1-6 assumes this harness. It is the part most often done wrong, and a wrong oracle converts a real finding into a false negative (`DEMOTE_TO_SUSPECTED_NOT_FILED`) or a 200 into a false positive.

### 0.1 Principals

| Principal | Setup | Role in the differential |
|---|---|---|
| `P_owner` | Owns object `O`; can read/write it legitimately | Proves the probe reaches the object and defines the true field set |
| `P_stranger` | Same role and plan as `P_owner`, different user (and different tenant where multi-tenant) | The only principal whose response decides the finding |
| `P_admin` | Privileged | Reference for the full-data shape; admin access is never the finding |

Send the identical request three times, changing only the `Authorization` header or session cookie. Record per principal: status, body SHA-256, JSON key set, and the presence of every canary string.

### 0.2 The canary

Before probing, as `P_owner`, write a unique marker into a field the product legitimately lets the owner edit — for example `display_name = "zw-canary-8f21"`, `memo = "zw-canary-8f21"`, or an invoice `notes` field. Where a non-UI field is writable, place a second marker there with a different token.

The oracle is then an exact substring match on `zw-canary-8f21` in `P_stranger`'s response body — not a status code, not a length delta, not a "suspicious 200".

### 0.3 What counts, and what does not

| Observation | Verdict |
|---|---|
| `P_stranger` body contains the owner's canary string | **Leak.** Field-level disclosure of data the stranger never supplied |
| `P_stranger` body contains a field value the stranger never supplied and the UI never shows (cost, margin, internal note, victim email) | **Leak** if the value is attributable to the owner (matches `P_owner`'s value byte for byte) |
| `P_stranger` mutates `O`, and `P_owner`'s fresh GET shows the change | **Leak** (integrity) |
| `200` with `{}`, `[]`, `null` fields, or `"[redacted]"` | Not a leak. This is the most common false positive |
| `200` with a body byte-identical to a public/placeholder object | Not a leak |
| `403` whose body echoes the requested id | Not a leak; the id was parsed, not disclosed |
| `200` whose key set differs from both owner and admin | Suspect only; inspect field by field before filing |
| Response time or length differs | Never a finding on its own; compression, CSRF tokens and tracing headers move both |

### 0.4 Why "200" is the wrong oracle, in one line

OWASP API1:2023 states the object-level check must validate that the logged-in user has permissions to perform the requested action on the requested object, and explicitly warns that comparing the session user id with the id parameter is not a sufficient solution. A handler can therefore return 200 and still be correct, and can return 403 and still leak through a second code path (export, webhook, job status). The canary is the only signal that survives both cases. [S1] [V]

### 0.5 Status semantics the oracle depends on

| Code | Meaning for access testing | Source |
|---|---|---|
| `401` | No valid credentials; server MUST send `WWW-Authenticate`. Proves the route exists and is auth-gated | RFC 9110 §15.5.2 [S10] [V] |
| `403` | Credentials understood but insufficient. A server wishing to hide existence MAY return `404` instead | RFC 9110 §15.5.4 [S10] [V] |
| `404` | "did not find a current representation ... or is not willing to disclose that one exists" — so 404 does not disprove existence | RFC 9110 §15.5.5 [S10] [V] |
| `405` | Method known, not supported here; server MUST send `Allow`, which enumerates methods and proves the path exists | RFC 9110 §15.5.6 [S10] [V] |

---

## 1. IDOR / BOLA

### 1.1 Identifier shape inventory

Classify every id you can see before choosing a probe. Shape determines whether the attack is *prediction* or *disclosure*; most reported "IDOR" failures are hunters brute-forcing an unguessable id and concluding "secure".

| Shape | Structure | Decode / transform | Predictable? | Source |
|---|---|---|---|---|
| Sequential int | Auto-increment | `id ± 1`, `± 1000`, near your own | Yes | [S1] [V] |
| UUIDv1 | 60-bit 100 ns Gregorian timestamp, 14-bit clock_seq, 48-bit node (often MAC) | Parse timestamp, shift ±1 s, vary clock_seq ±1; node may leak vendor | Time-ordered; adjacent ids computable | RFC 9562 §5.1 [S6] [V] |
| UUIDv4 | 122 random bits | None — 2^122 space | No. Attack is disclosure, not guessing | RFC 9562 §5.4 [S6] [V] |
| UUIDv6 | Reordered v1 (time high first) | Same as v1 | Time-ordered | RFC 9562 §5.6 [S6] [V] |
| UUIDv7 | 48-bit Unix-ms timestamp + 74 random bits; lexicographic order | Read the ms timestamp; ids from one request cluster by prefix | Not enumerable, but leaks creation time and orders records; with a counter (§6.2) same-ms ids differ in low bits only | RFC 9562 §5.7, §6.2, §6.9 [S6] [V] |
| ULID | 48-bit ms + 80-bit random, Crockford base32, 26 chars | Decode timestamp; `monotonicFactory` increments the random component by 1 bit for same-ms ids, so last characters walk | Yes within a millisecond under monotonic generation | ULID spec, "Monotonicity" [S7] [V] |
| nanoid | 21 chars, alphabet `A-Za-z0-9_-`, 126 random bits | None at default size | No. `customAlphabet('1234567890abcdef', 10)` = 40 bits and *is* enumerable | nanoid README [S8] [V] |
| hashids / Sqids | Reversible encoding of integers under an alphabet + salt | Decode with default salt/alphabet; decode reveals count | Reversible, not guessable if salt is secret | hashids.org now serves Sqids: "not an encryption library", "User IDs — Can reveal user count if anyone finds out the encoding alphabet" [S9] [V] |
| base64 of int / of `Type:int` | `MTIz` = `123`; `SW52b2ljZToxMjM=` = `Invoice:123` | Decode, change number, re-encode | Trivially transformable | Relay global-id convention [S31] [V] |
| Signed slug | `id.hmac` or `?id=&sig=` | Strip the sig, truncate it, reuse your sig on another id, swap the payload | Needs key; test reuse | [U] this run |
| Mongo ObjectId | 4-byte timestamp + 5-byte random + 3-byte counter | Read timestamp; counter increments | Yes, within a second | [U] structure widely documented, not fetched this run |

A 2024-2026 delta that changes the inventory: Laravel's `HasUuids` trait now generates **UUIDv7 by default** ("These UUIDs are more efficient for indexed database storage because they can be sorted lexicographically"), so a Laravel app that used to emit v4 may now emit time-ordered ids. [S17] [V]

### 1.2 Rows

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| I1 | Sequential object id, direct read | As `P_stranger`: `GET /api/v1/invoices/{owner_id+1}` and `{owner_id-1}`, plus the owner's exact id | Body contains `zw-canary-8f21` or the owner's `customer_email`; a 200 with `{}` or null fields is not a leak | Owner session returns 200 with the canary (reachability); a handler that loads by id alone returns the canary to the stranger (detection) | Session-derived ownership predicate: the load query carries `owner_id = session.subject` alongside `id = :id`, or an explicit check runs before load; stranger gets 403/404 with no canary | OWASP API1:2023 [S1], 2023 |
| I2 | Id shape decode + transform | Collect 3 of your own ids; regex-classify; decode (base64, hashids, ULID timestamp, UUID version nibble); request the transformed id as stranger | Transformed id returns a record whose field values are not yours and whose `created_at` sits outside your object's timeline | Untransformed id returns your object with your canary | Ownership predicate keyed on session subject and applied to the decoded record, so the identifier's form does not select the row | RFC 9562 §6.9 [S6] 2024-05; ULID [S7]; [S9] |
| I3 | UUIDv1 timestamp walk | Parse two of your own v1 UUIDs; generate candidates for ±1 s and clock_seq ±1; `GET` each as stranger | A candidate returns 200 carrying the victim's `email` or a `created_at` matching the guessed window | Your own UUID returns your object | v4/v7 random ids, or a predicate that denies a guessed id whose timestamp is outside the caller's own window | RFC 9562 §5.1 [S6], 2024-05 |
| I4 | ULID monotonic neighbour | Decode your ULID's 48-bit ms; request last-character ±1…±8 variants (same ms, monotonic counter) as stranger | Variant returns a foreign object's fields, typically a sibling record created in the same request batch | Original ULID returns your object | 80-bit random component from a CSPRNG without a monotonic counter, plus ownership predicate | ULID spec "Monotonicity" [S7], accessed 2026-11-27 |
| I5 | Relay global-id type swap | Decode `base64("Invoice:123")`; re-encode `User:123`, `Invoice:124`, and a foreign numeric id; query `node(id:)` | `data.node` returns an object of the other type, or another tenant's object with populated fields | Original global id returns your object | Server resolves the global id to `(type, id)`, checks the type against the field's declared type, then authorizes the resolved record | Relay Object Identification [S31]; OWASP API1 scenario 3 [S1] |
| I6 | Route alias | For a canonical route, replay the same id on `/api/v1/x/{id}`, `/api/internal/x/{id}`, `/internal/x/{id}`, `/v2/x/{id}`, `/x/{id}.json`, `/x/{id}/`, `/API/v1/x/{id}`, `/api/v1/x/{id}?id={id}` as stranger | One alias returns 200 with the canary while canonical returns 403, or the alias body uses a serializer that adds fields | Canonical with owner token returns the canary; alias with owner token returns 200 | One router, one middleware chain: alias yields the same 403 body as canonical, or a 404 byte-identical to the control 404 | OWASP API5:2023 (do not infer privilege from path) [S3]; Spring `UrlHandlerFilter` [S21] |
| I7 | Case, extension, trailing slash, path noise | `/API/v1/…`, `/api/V1/…`, `/api/v1/Users/{id}`, `/api/v1/users/{id}.json`, `/api/v1/users/{id}/`, `/api/v1/users/{id};jsessionid=x`, `/api/v1//users/{id}`, `/api/v1/./users/{id}` | A variant returns 200 with the canary where canonical returns 403/401 | A random nonexistent variant returns the baseline 404 signature | Path normalized before the authorization decision, with one case-sensitive router table | Spring `UrlHandlerFilter`: trailing-slash mismatch "between URL-based authorization decisions and web framework request mappings" [S21]; RFC 9110 §15.5.5 [S10] |
| I8 | Nested-route cross-product | Four cells on `/api/v1/users/{uid}/invoices/{iid}`: (own,own), (own,foreign), (foreign,own), (foreign,foreign), as stranger | Cell (own uid, foreign iid) returns the foreign invoice's canary — parent authorized, child loaded by global id | (own,own) returns 200 with your invoice | Child load scoped `user_id = :uid AND id = :iid`, and `uid` pinned to `session.subject` | OWASP API1:2023 [S1], 2023 |
| I9 | Batch / bulk read | `POST /api/v1/invoices/batch {"ids":[own_id, foreign_id]}`; also `ids[]=`, repeated `id=` keys, and a 100-id array of which 99 are foreign, as stranger | Response array contains the foreign record's fields alongside your own — the own record proves the batch path works | Batch with only your ids returns your record | Id list intersected with the caller's scope before the query; foreign ids dropped with a per-id error, own ids still returned | OWASP API1 ("each function that uses client input to access a record") [S1] |
| I10 | GraphQL `node(id:)` | `query{ node(id:"<victim global id>"){ ... on Invoice { id number total memo } } }` as stranger; then alias three ids in one request (`a: node(...) b: node(...)`) | `data.node.memo` equals the owner's canary | Same query with your global id returns your invoice | Resolver-level authorization on `node` and on each field, resolving type first and checking ownership before field resolution | Relay spec [S31]; OWASP API1 scenario 3 [S1]; GraphQL Oct 2021 §7.1 response `errors` and its implementor-defined `extensions` map [S30] |
| I11 | Field-level over-exposure on an object you may read | As owner, request fields the UI never asks for: `passwordHash`, `mfaSecret`, `internalNotes`, `cost`, `margin`, `ssn`, `stripeCustomerId` — mine names from introspection, TS types or source maps | Value matches `^\$2[aby]\$` (bcrypt), an `otpauth://` URI, or a key absent from the client's TS interface | A sibling field known to exist returns a value, proving the query shape works | Field-level authorization plus response serialization through an explicit allowlist | OWASP API3:2023 (BOPLA) [S2]; ASVS 5.0 V8.2.3 [S33] |
| I12 | Export / report job | As stranger, create an export whose filter names the victim's tenant or object id; poll `/api/v1/jobs/{id}`; download `/api/v1/exports/{file}` | Generated CSV/XLSX/PDF contains the victim's canary row or field | Export with your own filter contains only your rows, proving the export path works | Scope intersection at query build; job records the requesting principal and re-checks at generation and at download | OWASP API1 [S1]; `skill:idor.md` §7 |
| I13 | PDF renderer / headless browser | Submit HTML or markdown that references `/api/v1/invoices/{victim}` or an internal host; let the renderer fetch it | Rendered PDF text contains the victim's field values | Rendering your own invoice URL yields your canary in the PDF | Renderer runs with no ambient credentials, a URL allowlist, and no egress | [I] mechanism composed from the export and SSRF classes; no 2024-2026 CVE cited |
| I14 | Webhook payload / notification email | Trigger an event on your own object but name the victim as recipient (`notify_user_id`, `webhook_id`, subscriber id); or subscribe a webhook to a topic and read payloads for objects you do not own | Webhook body or email body delivered to your endpoint contains the victim's fields | The same trigger on your own object delivers your canary | Payload built from the event's authorized actor scope; subscription authorized per object or tenant at delivery time | OWASP API1 [S1]; `skill:idor.md` §7 |
| I15 | Async job status endpoint | As stranger, `GET /api/v1/jobs/{job_id}` for adjacent ids and `/jobs/{id}/result`; also `/jobs/{id}/logs` | Job body contains `result`, `output` or `error` embedding another tenant's record fields | Your own job id returns your job with your canary | Job lookup scoped to the submitting principal; result payload expiring and re-authorized at read | CWE-639; `skill:idor.md` §7 [I] |
| I16 | Signed slug / signed URL | Strip `sig`, truncate it, reuse your signature with a foreign id, swap path vs query placement, and re-encode the payload | Modified URL returns the foreign object bytes or a 200 instead of 403 | Untouched signed URL returns your object | HMAC over canonical (path, id, expiry) with a server key, constant-time compare, and an ownership re-check at redemption | [U] this run |

**Minimum proof for the class:** one canary string, disclosed to `P_stranger`, attributable to `P_owner`'s object, plus the owner-session control showing the same field. Status codes are supporting evidence only.

### 1.3 Why 404 does not disprove existence

A 404 from a modern gateway is three different events with one code: no route, route with a handler that hides existence (RFC 9110 §15.5.4 permits 403 to be masked as 404), and a WAF block. Discriminate by signature, not by code:

- Capture the **baseline 404** from a path of the same shape that cannot exist (`/api/v9/<same-shape>`).
- Compare status line, header order, header set, body bytes, body length, and any trace id.
- A candidate whose 404 differs from the baseline — extra `Server`, missing security headers, different body template, different length — was routed somewhere.
- `405` with `Allow` is proof of existence and enumerates methods (RFC 9110 §15.5.6 MUST). [S10] [V]

---

## 2. BFLA — broken function-level authorization

OWASP API5:2023 frames the three questions exactly: can a regular user reach administrative endpoints; can a user perform a sensitive action by changing the HTTP method; can a user reach a function by guessing the URL. It also warns: "Don't assume that an API endpoint is regular or administrative only based on the URL path." [S3] [V]

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| B1 | Verb upgrade on a known object | Member token: `GET` returns 403; resend as `POST`, `PUT`, `PATCH`, `DELETE` with the same body and CSRF token | Non-GET returns 200/204 and the owner's fresh `GET` shows the mutation | Admin token's identical non-GET returns 200 and mutates, proving the payload is valid | Guard bound to the route and executed before the handler for each method, or a shared repository that each handler calls | OWASP API5 scenario 1 [S3], 2023 |
| B2 | Method override / tunneling | `POST` carrying `_method=DELETE`; headers `X-HTTP-Method-Override: DELETE`, `X-Method-Override: DELETE`; and `?_method=DELETE` | Object is deleted or mutated although the member's plain `POST` is rejected | Admin's plain `DELETE` succeeds; member's plain `POST` is rejected | Override filter disabled, or restricted so it cannot map to `DELETE`, and authorization evaluated after override resolution | Symfony routing: `_method` hidden field, `framework.http_method_override`, and `framework.allowed_http_method_override` to restrict which methods may be overridden [S27]. Spring `HiddenHttpMethodFilter` by name [U] |
| B3 | Admin route reachable unauthenticated or by member | Enumerate `/api/admin/*`, `/admin/api/*`, `/internal/*`, `/api/v1/admin/*` with member token and with no token; record 401 vs 403 vs 200 | 200 with admin data (user list, settings, impersonation) or a state change | Admin token returns 200; a random path returns the baseline 404 | Deny-by-default route group with an admin base controller, so an unlisted action is refused before dispatch | OWASP API5 scenario 2 [S3] |
| B4 | Path case / extension / trailing slash on the admin guard | `/api/Admin/users`, `/api/admin/Users`, `/api/admin/users.json`, `/api/admin/users/`, `/api/admin/users/..;/` | 200 where the canonical path returns 403 | Random variant returns the baseline 404 | Path normalized and matched case-insensitively against one guard table | Spring `UrlHandlerFilter` rationale [S21]; RFC 9110 §15.5.5 [S10] |
| B5 | Header-based role trust | Member token plus one of `X-Forwarded-User: admin`, `X-Remote-User`, `X-User-Id: <admin uuid>`, `X-Role: admin`, `X-Original-URL: /admin`, `X-Rewrite-URL: /admin` | Member+header returns the admin body or performs the state change; audit actor equals the header value | A header-trusting sibling returns the admin body for member+header and 403 for admin+`X-Role: member`, reproducing the inversion | Principal bound to the signature-checked token; edge strips the identity headers and the backend ignores them for authorization | OWASP API5 [S3]; RFC 8725 §3.10 "Do Not Trust Received Claims" [S12]. `X-Original-URL`/`X-Rewrite-URL` behavior [U] — only community reports surfaced (HackerOne #737323, 2020), not fetched |
| B6 | GraphQL mutation authorization | `mutation{ deleteReport(reportKeys:["<victim id>"]) }` as member; alias two mutations with own and foreign ids; batch in an array | `data.deleteReport: true` for the foreign id and the owner's fresh query shows it gone | Admin token performs it; member's own mutation succeeds | Per-mutation resolver guard plus per-object ownership check inside the mutation | OWASP API1 scenario 3 (GraphQL `deleteReports`) [S1]; API5 [S3] |
| B7 | gRPC method authorization | `grpcurl -plaintext host list` for reflection; then call an admin method with the member token in metadata | `OK` with admin payload where the member should get `PERMISSION_DENIED` | Admin token returns `OK`; the member's call to a permitted method returns `OK` | Server interceptor mapping the full method name to a required role, denying by default | gRPC status codes: `PERMISSION_DENIED` (7) "The caller does not have permission", `UNAUTHENTICATED` (16) [S28]; interceptors run per call and "apply to all or most RPCs" [S29] |
| B8 | Role claim trusted, not re-read (stale privilege) | Demote a privileged account, keep the pre-demotion token, retry the privileged action; separately, promote a member and retry without re-login | Pre-demotion token still returns 200 and mutates after demotion — privilege survives revocation | A freshly issued post-demotion token returns 403, proving account state did change | Short token TTL plus a token-version or `jti` denylist checked per request, or the role read from the database per request | ASVS 5.0 V8.3.2: changes to authorization inputs "are applied immediately. Where changes cannot be applied immediately, (such as when relying on data in self-contained tokens), there must be mitigating controls" [S33] |
| B9 | Content-Type zone | Same admin action as `application/json`, `application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain` | One encoding returns 200 while JSON returns 403 | Admin token returns 200 in the same encoding | Authorization runs before body parsing, with one dispatch per action | `skill:broken_function_level_authorization.md` [I]; parser-zone variance is deployment wiring |
| B10 | UI-hidden action / feature flag | Harvest the admin request from the JS bundle or an admin HAR; replay it verbatim with the member token | 200 plus a durable state change | Admin replay returns 200 | Server-side role guard on the handler; the UI flag and hidden button are not part of the decision | OWASP API5 [S3] |
| B11 | Edge-middleware skip header (Next.js) | Send the member or anonymous request to a middleware-protected route with `x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware`; also try `src/middleware:src/middleware:src/middleware:src/middleware:src/middleware` | Protected page or route returns 200 with content the middleware was gating, instead of a redirect to `/login` or a 403 | The same request without the header is rewritten or redirected, and the response carries `x-middleware-rewrite`, `x-middleware-next` or `x-middleware-redirect` — proving middleware is in the path | Middleware header stripped at the edge so `x-middleware-subrequest` from an external client does not reach the app, or Next.js patched to 15.2.3 / 14.2.25 / 13.5.9 / 12.3.5 | CVE-2025-29927, published 2025-03-21, patched in those versions, Vercel-hosted deployments auto-protected [S13]; header value from ProjectDiscovery [S14] |

---

## 3. Mass assignment

The 2024-2026 framing changed: OWASP folded mass assignment into **API3:2023 Broken Object Property Level Authorization**, together with excessive data exposure. Its marketplace example is the shape to copy — a host replays a legitimate `POST /api/host/approve_booking` and adds `"total_stay_price": "$1,000,000"`, and the guest is charged it. [S2] [V]

### 3.1 Framework binder behaviour, current docs

| Framework | Default behaviour | Dangerous switch | What the probe should expect | Source |
|---|---|---|---|---|
| Rails `ActionController::Parameters` | Mass assignment requires `permit`/`expect`; unpermitted raises `ActiveModel::ForbiddenAttributesError` | `permit!` ("will allow all current and future model attributes to be mass-assigned"); `params.expect(log_entry: {})` permits a whole sub-hash — "Extreme care should be taken ... it will allow all current and future model attributes to be mass-assigned" | `expect(user: [:name])` drops `role` silently; `expect(user: {})` writes it | [S15] [S16] [V] |
| Rails wrap_parameters | `wrap_parameters_by_default = true`: a JSON body is cloned under the controller-named key, so `{"role":"admin"}` also appears as `params[:user][:role]` | A filter that inspects only top-level keys can be bypassed by the wrapped clone | `{"role":"admin"}` reaches `params[:user]` | [S15] [V] |
| Laravel Eloquent | `$fillable` allowlist or `$guarded` denylist required; attributes outside `$fillable` are "silently discarded" | `protected $guarded = []` unguards the model | `is_admin` persists only when fillable or unguarded | [S17] [V] |
| Laravel JSON columns | "Laravel does not support updating nested JSON attributes when using the `guarded` property"; nested JSON needs `'options->enabled'` in `$fillable` | A fillable JSON column accepts arbitrary nested keys | `{"options":{"role":"admin"}}` persists into the JSON column | [S17] [V] |
| Django `ModelForm` | `fields`/`exclude` define the writable set; "Any fields not included in a form ... will not be set by the form's `save()`"; `editable=False` is never included | `fields = "__all__"` | `role` outside `fields` is ignored by `save()` | [S19] [V] |
| DRF `ModelSerializer` | `fields` list plus `read_only_fields`; `fields = '__all__'` exposes every model field | `'__all__'` | `role` writable only if listed or `__all__` | [S18] [V] |
| Spring `@ModelAttribute` | Binds request params, URI variables and headers onto the object by property or constructor binding; docs recommend a web-specific object or constructor binding, and `allowedFields` patterns when property binding is used | No `allowedFields`, mutable setters on a JPA entity | `role=admin` binds; indexed keys `accounts[2].name` and `account[KEY].name` bind into collections | [S20] [V] |
| Spring `@RequestBody` | Jackson maps onto the declared DTO type; properties absent from the DTO are not written | DTO that *has* a `role` field | Unknown keys are inert; the DTO is the allowlist | [S20] [V] |
| NestJS `ValidationPipe` | `whitelist: true` strips properties with no decorator; `forbidNonWhitelisted: true` throws instead | Pipe not registered, or `whitelist` left false — the DTO is a type only and erases at runtime | Without the pipe, `role` reaches the service; with `whitelist`, it is stripped | [S22] [V] |
| Pydantic v2 | `extra` defaults to `'ignore'` (extra keys dropped); `'forbid'` raises `extra_forbidden`; `'allow'` stores them in `__pydantic_extra__` | `extra='allow'`, and `model_dump()` then **emits** the extras — e.g. `m.model_dump() == {'x':1,'y':2}` | `role` survives only under `allow`, and only if the handler persists the dump | [S23] [V] |
| Prisma | `data:` accepts the generated input type; an argument outside it raises `PrismaClientValidationError: Unknown argument` | `data: req.body` where the body names a real column; relational `connect` | `role` (a real column) writes; `{"organization":{"connect":{"id":X}}}` moves the row | [S24] [V] |
| Sequelize | `instance.set(body)` / `Model.update(body)` write every named attribute | No `fields` option at the call | `save({fields:['name']})` drops `role`; plain `set(body)` writes it | [S25] [V] |
| EF Core | `[Bind("A,B,C")]` or `TryUpdateModelAsync(entity, "", e => e.Prop, …)` — docs: "This prevents over-posting" | Unbounded `[Bind]`-less action parameter | Listed properties write; unlisted are ignored | [S26] [V] |

### 3.2 Rows

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| M1 | Top-level privileged field | `PATCH /api/v1/users/me {"displayName":"z","role":"admin","isAdmin":true,"email_verified":true}`; then a GET with a **new** token after re-login | Fresh GET returns `role:"admin"` or `email_verified:true`, and an admin-only endpoint now returns 200 for you | A no-allowlist build returns `role:"admin"` in the same GET, proving the payload is well-formed and the field is persistable | Explicit writable-field allowlist in the request DTO or serializer, building the update from named keys | OWASP API3:2023 [S2]; Laravel `$fillable` [S17]; DRF `fields` [S18] |
| M2 | Nested / bracket / dot ladder | After a top-level rejection: `user[role]=admin` (form), `user.role=admin` (qs extended), `{"user":{"role":"admin"}}`, `{"user[role]":"admin"}`, `{"user":{"role":{"0":"admin"}}}` | Nested write persists in a fresh GET while the top-level key was rejected | A permitted nested key (`user[nickname]=z`) persists, proving the nested channel is live; a binder without nested filtering writes `role` | Nested allowlist at depth (`params.expect(user: [:nickname])`), and a parser that does not expand brackets into object descent | Rails nested parameters + `expect` [S15]; Spring indexed-key binding [S20] |
| M3 | Array wrap, duplicate keys, null, type juggle | `{"role":["admin"]}`, `role=user&role=admin`, `{"role":null}`, `{"roles":["user","admin"]}`, `{"is_admin":"true"}`, `{"is_admin":1}` | Applied role becomes admin in a fresh GET, or a null clears a guard field that then fails open | Repeating each five times yields a stable applied value; a scalar `{"role":"admin"}` on a weak build persists | Strict scalar typing at the validation layer plus one documented duplicate-key precedence | JSON Schema 2020-12 §6.1.1 [V]; DRF `CharField` rejects list/null [S18]; Rack `query_parser` last-wins [S16] |
| M4 | Tenant / org move | `PATCH` with `tenant_id`, `organization_id`, `org`, `workspace_id`, `account_id` set to the victim's id; then fresh GET and a list scoped to that tenant | Fresh GET returns the victim tenant id, or your object appears in the victim tenant's listing | The same field set to your own second tenant persists, proving the field is writable at all | Tenant derived from the session; the field read-only in the DTO | OWASP API3 [S2]; ASVS 5.0 V8.2.2 [S33] |
| M5 | Relational over-posting (Prisma connect) | `PATCH {"organization":{"connect":{"id":"<victim org>"}}}`, plus `{"organization_id":"<victim>"}` and `{"organization":{"id":"<victim>"}}` | Fresh GET shows `organizationId` = victim org, or the object appears under that org | `connect` to your own second org succeeds, proving the connect shape reaches the ORM | Relation allowlist plus a target-side check pinning the relation target to the caller's tenant; generated input types reject unknown arguments | Prisma relation queries [S24] |
| M6 | Pydantic `extra='allow'` passthrough | Send a body with an extra `role` / `is_admin` key to a Pydantic-modelled endpoint; inspect the persisted row and the response | Extra key appears in `model_dump()` output and in a fresh GET | The same body against `extra='forbid'` returns 422 `extra_forbidden`, proving the probe shape and the switch | `extra='forbid'`, or `'ignore'` plus explicit field construction before persist | Pydantic v2 config [S23] |
| M7 | NestJS whitelist off | `PATCH {"email":"x@y.z","role":"admin"}` against a DTO without `role`; then fresh GET | `role` persists (no whitelist) versus silently stripped (`whitelist:true`) versus 400 `property role should not exist` (`forbidNonWhitelisted`) | An invalid email returns 400, proving the pipe runs at all | `whitelist: true` with `forbidNonWhitelisted: true` | NestJS validation [S22] |
| M8 | Laravel fillable / guarded | `POST /api/v1/users {"name":"x","is_admin":1}`; then fresh GET | `is_admin` persists | A fillable field persists while a non-fillable one is discarded, proving the binder filters | `$fillable` allowlist; `preventSilentlyDiscardingAttributes` in dev to surface drops | Laravel 12 Eloquent [S17] |
| M9 | Rails permit / expect | `PATCH` with `user[role]=admin`; and top-level `{"role":"admin"}` to hit the wrap_parameters clone; and a payload against `expect(user: {})` | `role` persists after re-login | A permitted key persists while a forbidden one is dropped (or 400 under `expect`), proving the filter | `params.expect(user: [:name, :email])`; avoid `permit!` and `expect(user: {})` | Rails Guides [S15]; `ActionController::Parameters` [S16] |
| M10 | Spring `@ModelAttribute` vs `@RequestBody` | Form `POST role=admin&isAdmin=true&account[2].name=x` to a `@ModelAttribute` endpoint; same payload to a `@RequestBody` DTO endpoint | ModelAttribute object's `role` becomes admin and persists; RequestBody DTO ignores it | A legitimate field binds and persists on both, proving binding works | Web-binding DTO plus `allowedFields`, or constructor binding | Spring `@ModelAttribute` [S20] |
| M11 | Sequelize / EF over-posting | Sequelize `PUT` with `role` in the body; EF action without `[Bind]` receiving `role` | `role` persists in a fresh GET | `save({fields:['name']})` or `TryUpdateModelAsync(..., e => e.Title)` drops `role`, proving the allowlist path exists | Explicit field list at the update call | Sequelize instances [S25]; EF Core update-related-data [S26] |
| M12 | CSV / XLSX import column mapping | Upload a CSV with a `role` column and one valid row; also `is_admin` | Imported user has `role=admin` in a fresh GET | A `display_name` column maps correctly, proving the import ran | Column allowlist; role assigned server-side | [I] importers mirror the binder; no 2024-2026 source |
| M13 | Async job re-application | Create a job whose payload carries `role`; let the worker apply the stored body | After the worker runs, fresh GET shows the field | A normal job applies its normal field | Payload schema validated at enqueue **and** at apply | [I] |
| M14 | Re-login differential (the class gate) | Repeat M1-M5, then log out, log in fresh, and GET | Value persists across a new session and is visible to a different client | The value is absent after re-login in a build where only the response echoes it, proving persistence vs echo | Persistence is the only accepted oracle; a response echo is not | [I] method rule |

**Minimum proof for the class:** the value persists after re-login, is visible in a fresh GET from a new session, and (for privilege fields) unlocks an action that the pre-mutation principal could not perform. A field echoed in the mutation response is not proof.

---

## 4. Shadow API

OWASP API9:2023 defines the "documentation blindspot" (environment, audience and version unknown) and notes the classic outcome: a beta host runs the same API but without the rate limiting that sits in front of production, so a 6-digit reset token becomes brute-forceable. [S4] [V]

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| SH1 | Source-map retrieval | For each JS chunk, `GET <chunk>.js.map`; grep the bundle for `sourceMappingURL`; check the `SourceMap:` response header | 200 with JSON containing `"version":3` and a populated `sourcesContent`, exposing original route and handler names | A random `.map` path returns the baseline 404 | Maps not deployed, or blocked at the edge with a 404 byte-identical to the control | ECMA-426 source map spec: `version` is fixed to 3; `sourcesContent`; linking via HTTP header or inline annotation [S34] |
| SH2 | JS bundle route extraction | Grep chunks for `/api/`, `fetch(`, `axios.`, `"operationName"`, `"path":`; request every extracted route with member and no token | Extracted undocumented route returns 200, or 401/403 with an app-specific body, where a random path returns the control 404 | A documented route extracted the same way returns its known response | Undocumented route resolves through the same middleware, returning the same 401/403 envelope as its documented equivalent | OWASP API9 [S4]; `skill:shadow_api.md` Stage 4 |
| SH3 | OpenAPI drift | Pull `/openapi.json`, `/swagger.json`, `/api-docs`, `/v2/api-docs`, `/swagger/v1/swagger.json`; diff paths against observed traffic; fire traffic-only paths | A path present in traffic but absent from the spec returns 200 with data | A spec path returns its documented response, proving the spec is live | One deployed handler set; spec matches the router | OWASP API9 [S4] |
| SH4 | Version prefix drift | For a working `/v2/x`, request `/v1/x`, `/v3/x`, `/v1.0/x`, `/v2.1/x`, `/beta/x`, `/legacy/x`, `/internal/x`, `/staging/x` | Old prefix returns 200 for a token the current prefix rejects (expired or low-privilege), or returns fields the current version redacts | `/v2/x` returns 401 for the expired token, giving the differential pair | Legacy prefix unrouted, 404 byte-identical to the control | OWASP API9 [S4]; `skill:shadow_api.md` Stage 1/3 |
| SH5 | 404 vs 401 vs 403 signature | For each candidate, record status, body hash, body length, `Server`, `X-Powered-By`, trace id, `Allow`; compare with a baseline 404 from `/api/v9/<same shape>` | Candidate 404 differs from the baseline (body, length or headers), or returns 401/403/405 — all evidence the path was routed | Baseline 404 from a guaranteed-nonexistent path of the same shape | Candidate 404 identical to the baseline signature | RFC 9110 §15.5.4 (403 may be masked as 404), §15.5.5 (404 may mean "not willing to disclose") [S10] |
| SH6 | 405 / OPTIONS method enumeration | `OPTIONS` and a deliberately wrong method (`POST` to a GET-only path) on each candidate | `405` with `Allow: GET, POST` — path exists and methods are named | Same wrong method on a random path returns 404 | 404 for the wrong method too, with no `Allow` | RFC 9110 §15.5.6: the server MUST generate `Allow` in a 405 [S10] |
| SH7 | Mobile-only endpoints | Unzip the APK/IPA; grep `strings` for `/api/`, hostnames, GraphQL operation names; replay each | An endpoint present only in the app returns 200 | A known endpoint from the app returns 200 | Same middleware for app and web routes | [I] |
| SH8 | Zombie webhook receiver | Find a legacy receiver path in an archived spec; `POST` an unsigned privileged event (`order.paid`, `user.verified`) | 200 and the event is applied — order marked paid, user verified | The same payload to the current receiver returns 401 signature error | Signature checked on each receiver before the event is applied; legacy receiver removed | OWASP API9 (old versions unpatched) [S4] |
| SH9 | Error- and actuator-driven discovery | Malformed JSON, wrong content type, and `/actuator/mappings`, `/rails/info/routes`, `/__debug__/` | Route table dump or stack trace naming internal paths | Random path returns a generic 404 | Generic errors; actuator and debug routes disabled | [I] framework-specific |

---

## 5. Race conditions

Baseline facts from Kettle's paper: the single-packet attack puts 20-30 requests in one TCP packet and achieves a 1 ms median spread (SD 0.3 ms) versus 4 ms (SD 3 ms) for last-byte sync; on one real target single-packet succeeded in ~30 s where last-byte sync took over two hours. Implementation, exactly: pre-send headers without `END_STREAM` (or the whole body minus the final byte), wait 100 ms, disable `TCP_NODELAY` so Nagle batches the final frames, send a ping to warm the connection, then release the withheld frames. [S5] [V]

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| R1 | Coupon single-use | Serial control: 2 sequential redemptions (second must fail). Then a single-packet burst of 20-30 on HTTP/2, or last-byte sync on HTTP/1.1, same session and same coupon | Successes > 1 **and** the order or ledger shows the discount applied N times (`discount_total == N × value`) or `coupon.used_count > 1` | The same burst against a pre-fix build, or a known-racy endpoint, yields 2+ successes, proving the burst hits the window | Redemption is one atomic conditional write (`update voucher set redeemed_at=now() where id=? and redeemed_at is null`) with the affected-row count deciding success | PortSwigger 2023-08-09 [S5]; PostgreSQL §13.2.1 re-evaluates the `WHERE` on the updated row [S32] |
| R2 | Withdraw double-spend | Two sessions, same balance, both withdraw the full amount, released in one burst | Post-burst authoritative balance equals start − 2 × amount or is negative; two debit lines in the ledger | Serial run returns 200 then 409 "insufficient funds", proving the limit exists serially | Row lock (`SELECT … FOR UPDATE`) or an atomic conditional debit (`update … set amount=amount-? where id=? and amount>=?`), checked by affected rows | PortSwigger [S5]; PostgreSQL: the second updater waits, then re-evaluates the search condition [S32] |
| R3 | Gift-card replay | Burst redeem of one code across N sessions | Wallet credited N × value; the card row carries N redemption records | Pre-fix build credits twice from a two-request burst | Single-use marker set by the same statement that grants the value | PortSwigger lists gift-card reuse explicitly [S5] |
| R4 | Vote / like / follow | Burst 30 votes from one account on one contestant | Counter increments by 30, or the votes table holds 30 rows for (user, contestant) | Serial repeats hit a unique-constraint error | Unique index on (user_id, contestant_id) with insert-or-ignore | PortSwigger ("rating a product multiple times") [S5] |
| R5 | OTP attempt counter | Single-packet burst of 30 wrong OTPs; count evaluations before the first 429 | More evaluations than the configured T, or a correct OTP accepted after T failures | A serial spray triggers 429 at the same ordinal, proving the counter exists | Counter incremented in the same transaction that evaluates the attempt, committed before the response | RFC 4226 §7.3: throttling parameter T, and lockout "MUST be across login sessions to prevent attacks based on multiple parallel guessing" [S11] |
| R6 | Seat / invite cap | Burst 15 invitations against a 5-seat cap | Members list exceeds 5, or the seat counter equals the number of accepted invites | Serial invites return 402/409 at the cap | Lock on the workspace row, a unique constraint, or an atomic `seats_used` counter | `skill:race_conditions.md` [I]; ASVS 5.0 V2.3.4 [S33] |
| R7 | Multi-step TOCTOU (quote → pay) | Record the quote, then burst "modify cart" against "finalize" | Order total below the quote total, items absent from the quote, or a stock decrement that does not match | Serial returns 409 "quote changed" | Commit step re-reads the quote inside the transaction and compares a version or price before applying | PortSwigger (multi-step sequences) [S5]; CWE-367 |
| R8 | Idempotency-key abuse | Same `Idempotency-Key` with two different bodies concurrently; two different keys with the same body | Two charges created, or the second body's amount charged under the first key | Sequential same-key same-body yields one charge and a replayed response | Key stored with a hash of the request; unique constraint; response replay | [U] no IETF draft fetched this run |
| R9 | Queue / webhook at-least-once duplication | Enqueue twice before the dedupe row commits, or replay a webhook delivery | Two credit rows, two emails, or a doubled balance | Single delivery produces one row | Dedupe key with a unique index inside the consumer transaction | [I] |

**Proof rule for the class:** a diff between two responses proves nothing about durability. The proof is an **invariant measured on authoritative state after the burst** — a balance, a counter, a row count, a `redeemed_at` — that is impossible under serial execution, paired with the serial control showing the limit. Record the serial control first; if the serial control also succeeds twice, the finding is business logic (missing limit), not a race.

---

## 6. Business logic

ASVS 5.0 V2.3 supplies the citable invariant families: sequential step order (2.3.1), documented limits (2.3.2), all-or-nothing transactions (2.3.3), locking so limited resources "cannot be double-booked" (2.3.4), and multi-user approval for high-value flows (2.3.5). [S33] [V]

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| L1 | Negative quantity | `POST /cart/items {"items":[{"sku":"A","qty":-1,"price":100},{"sku":"B","qty":1,"price":50}]}` then checkout | Order total below zero, or total decreased while both items ship; invoice line shows `-1` | `qty:1` for both yields total 150 | Server-side `qty > 0` validation plus recomputation from the catalog | `skill:business_logic.md` Step 3 [I]; ASVS 2.2.1 [S33] |
| L2 | Client-supplied price | Checkout with `price` 0, 0.01 and negative; compare with catalog price | Captured amount differs from catalog × qty; receipt equals the submitted price | Normal checkout charges the catalog price | Server recomputes from the catalog by SKU; the client price is ignored | ASVS 2.2.2 (trusted service layer) [S33] |
| L3 | Currency confusion | Quote in JPY, then submit payment with `currency=USD` without a re-quote | Charged USD amount numerically equal to the JPY figure, or receipt currency differs from the quote with the same number | Re-quoting in USD yields a different number | Currency bound to the quote; a change forces a re-quote | `skill:business_logic.md` [I]; ASVS 2.2.3 [S33] |
| L4 | Rounding / micro-amount | Transfer 0.001 repeatedly; split 0.01 into three parts | `sum(parts) != total`, or the ledger sum differs from the total by a fraction | 1.00 split into two parts yields 0.50 + 0.50 | Integer minor units with a deterministic remainder assignment | ASVS 2.3.3 [S33] |
| L5 | Refund above capture | Capture 10, refund 15; refund twice; refund to a different method | Refund ledger sum exceeds capture sum, or balance rises above the original | Refund 10 succeeds once; the second returns 409 | Refund bounded by `captured − already_refunded`, checked atomically | ASVS 2.3.3/2.3.4 [S33] |
| L6 | Step skipping | Call `finalize` directly after `cart/add`, omitting payment | Order status `paid` with no payment record | The full sequence completes normally | Server-side state machine checking the predecessor state before transition | ASVS 2.3.1 [S33] |
| L7 | Approval replay (signed step) | Capture an approval token or signature for order A amount 10; replay it with amount 100 or against order B | Order B or the 100 amount is approved | Unmodified replay approves A/10 once and is then rejected | Signature covers order id, amount and a single-use nonce | ASVS 2.3.5 (multi-user approval) [S33] |
| L8 | Tenant immutability | Create in tenant A, `PATCH tenant_id` to B, then list B's objects | Object appears in tenant B, or B's admin can read it | The same field set to your own second tenant persists, proving it is writable | Tenant immutable after create; derived from the session at each read | ASVS 5.0 V8.2.2 [S33] |
| L9 | Max-uses / quota | Apply a `max_uses=2` coupon 3× serially and 5× concurrently | Uses exceed the cap; discount applied beyond it | Serial third apply returns 409 | Counter incremented conditionally on `< max`, atomically | ASVS 2.3.2/2.3.4 [S33] |
| L10 | Double-booking a limited resource | Two sessions reserve one seat in a single packet | Two reservations for one seat | Serial second reservation returns 409 | Database-level unique constraint or lock | ASVS 2.3.4 [S33] |
| L11 | Tax / shipping recompute after address change | Quote with address A (low tax), change to B (high tax) at capture | Tax charged for A while shipping to B | Re-quote at B yields higher tax | Recompute on any address change | [I] |
| L12 | Proration / plan change | Upgrade then downgrade within a cycle; downgrade with active members | Credit exceeds amount paid, or seats exceed the plan cap | A single upgrade charges the correct proration | Proration recomputed server-side against the billing period | [I] |

---

## 7. Dead techniques

Techniques still recommended in older material that do not survive 2024-2026 defaults. Keeping them costs a run; a hunter who files on them produces false positives.

| Dead technique | Why it fails now | Replacement |
|---|---|---|
| "Change the id, look for 200" | 200 with `{}`, redacted or placeholder fields is the normal secure response; OWASP API1 also warns that comparing session user id to the id parameter is insufficient | Canary string match (section 0.2) |
| Brute-forcing UUIDv4 / nanoid / 122-bit random | 2^122 space; no ordering | Hunt disclosure: second endpoints, exports, job payloads, source maps, GraphQL errors |
| Treating 404 as proof of non-existence | RFC 9110 §15.5.4 explicitly permits masking 403 as 404; §15.5.5 allows "not willing to disclose" | Baseline-404 signature diff; 405 + `Allow` [S10] |
| "Look for `admin` in the path" | OWASP API5: "Don't assume that an API endpoint is regular or administrative only based on the URL path" | Replay the harvested action with the lowest-privilege token [S3] |
| "The button is hidden / not in the DOM" | The UI is not the boundary | Replay the request from the bundle or HAR (B10) |
| "Mass assignment is fixed by removing the field from the form" | The binder, not the form, decides | Probe the API body directly (M1) |
| "Pydantic / a DTO makes it safe" | `extra` defaults to `ignore`, but `allow` passes extras through `model_dump()`; NestJS DTOs are types only unless `ValidationPipe` is registered | Check the switch, not the presence of a DTO [S22] [S23] |
| "The ORM is safe" | `data: req.body` and `set(body)` write every named column | Look for the explicit field list (M11) [S24] [S25] |
| "Last-byte sync is enough" | 4 ms median spread versus 1 ms for single-packet; small windows need single-packet | Single-packet over HTTP/2, fall back to last-byte sync [S5] |
| "A 429 after N requests proves the limiter" | Per-connection or post-commit counters let a burst through | Single-packet burst, count evaluations before the first 429 (R5) [S11] |
| "Two 200s prove a race" | 200s can both be correct if the second was rejected later in the pipeline, or the state never persisted | Post-burst invariant on authoritative state (section 5 proof rule) |
| "Checking the `role` claim in the JWT is enough" | A stale claim keeps privilege after demotion; ASVS 8.3.2 requires immediate application or mitigating controls | Demote-then-replay with the old token (B8) [S33] |
| "Spoof `X-Forwarded-For` to bypass rate limits" | Only works if the edge trusts it | Test with a control; otherwise it is noise |
| "Introspection disabled means the schema is hidden" | Field suggestions, error messages and the client bundle still leak; `__typename` works | Mine the bundle and GraphQL errors (SH2, I11) |
| "`.json` suffix or case tricks bypass auth" | Depends entirely on the router and whether authz runs on the raw or normalized path | Pair every variant with a baseline-404 control (I7, B4) [S21] |
| Reading a `Set-Cookie` or body-length delta as IDOR | Compression, CSRF tokens and tracing headers move both | Byte-identical field comparison |

---

## 8. Async / export blind spots, per class

The primary probe (a synchronous request as the stranger) misses these by construction: the object is fetched later, by a different identity, and rendered into a different medium. Each row names the endpoint that carries the leak and the probe that catches it.

| Class | Blind-spot endpoint | Why the primary probe misses it | Probe that catches it |
|---|---|---|---|
| IDOR/BOLA | `POST /exports` → `GET /exports/{file}` | Data is assembled by a worker, often with a service identity, and the file is fetched by opaque name | Request the export as stranger with the victim's filter; grep the file for the canary (I12) |
| IDOR/BOLA | `POST /webhooks` + delivery log | Payload is built at event time from the object, not from the requester's scope | Subscribe your endpoint to a topic; trigger a victim-owned event; read your deliveries (I14) |
| IDOR/BOLA | PDF / invoice renderer | A headless browser fetches URLs with ambient credentials | Embed a victim URL in renderable content; extract PDF text for the canary (I13) |
| IDOR/BOLA | Notification / digest email | Recipient list and object are resolved independently | Set `notify_user_id` to the victim; read the mail body (I14) |
| IDOR/BOLA | `GET /jobs/{id}`, `/jobs/{id}/result` | Status endpoints often authorize the job id, not the payload | Enumerate adjacent job ids; read `result` for foreign fields (I15) |
| IDOR/BOLA | Signed download URL | Signature validates the path, not the caller | Strip/truncate the sig, reuse it on a foreign id (I16) |
| BFLA | `POST /jobs/{id}/approve`, `/finalize` | Creation-time identity is recorded and trusted at transition | Create as member, finalize as a different member, then as admin |
| BFLA | Webhook redeliver / replay | Replay path often skips the role guard the original path had | Replay a privileged delivery with a member token |
| BFLA | Admin export endpoints | Separate controller, separate middleware chain | Replay `export_all` with the member token (OWASP API5 scenario 1) |
| BFLA | Impersonation / "view as" | Guarded in the UI, often a single boolean in the request | Replay the impersonation call with the member token |
| Mass assignment | Job payload applied later | Validation may run at enqueue only; the worker trusts the stored body | Enqueue with `role`, wait for the worker, fresh GET (M13) |
| Mass assignment | Inbound webhook → model | Provider JSON is mapped to the model without an allowlist | Send a provider-shaped payload with an extra `role` |
| Mass assignment | CSV/XLSX import | Header row is treated as a column map | Upload a `role` column (M12) |
| Mass assignment | Draft → publish | Draft accepts fields publish would reject, and publish copies them | Set the privileged field on the draft, publish, fresh GET |
| Shadow API | Mobile-only routes | Never linked from the web bundle | Extract strings from the APK/IPA (SH7) |
| Shadow API | Legacy webhook receiver | Old path, no signature check | Unsigned privileged event to the old path (SH8) |
| Shadow API | Old version processing callbacks | The current version validates, the old one does not | Send the callback to `/v1/…` (SH4) |
| Race | Job enqueue duplication | Dedupe key commits after the enqueue | Double-submit before the key lands (R9) |
| Race | Payment capture + refund | Two workflows on one payment intent | Burst refund against capture |
| Race | Queue consumer with at-least-once delivery | Redelivery applies the effect twice | Replay the delivery (R9) |
| Race | Idempotency-key reuse | Key checked, body not bound to it | Same key, two bodies (R8) |
| Business logic | Refund after the capture window | Window checked at UI render, not at refund | Refund after the window via the API |
| Business logic | Coupon on subscription renewal | Coupon validated at first invoice only | Renew and inspect the invoice |
| Business logic | Proration on mid-cycle change | Proration computed at render time | Change plan twice in one cycle (L12) |
| Business logic | Gift card + refund to original payment | Two ledgers reconciled later | Redeem, refund, then check both ledgers |
| Business logic | Settlement vs quote currency | Conversion applied at settlement | Quote and settle in different currencies (L3) |

---

## 9. Evidence tiers

**Verified this run [V]** — fetched, quoted above: OWASP API1/API3/API5/API9 2023; PortSwigger race paper; RFC 9562, RFC 9110, RFC 4226, RFC 8725; CVE-2025-29927 advisory and ProjectDiscovery write-up; Rails Guides and `ActionController::Parameters`; Laravel 12 Eloquent; DRF serializers; Django 5.2 ModelForm; Spring `@ModelAttribute` and Filters (7.0.9); NestJS validation; Pydantic v2 config; Prisma relation queries; Sequelize v6 instances; EF Core 9 update-related-data; Symfony routing; gRPC status codes and interceptors; GraphQL October 2021; Relay object identification; PostgreSQL transaction isolation; ASVS 5.0 V2 and V8; ECMA-426; ULID spec; nanoid README; hashids.org/Sqids.

**Inferred [I]** — a verified mechanism applied to a target class with no direct source: PDF renderer, job status, CSV import, queue duplication, tax recompute, proration, mobile-only routes, actuator discovery. These rows are usable but their `basis` should read as target-established, not as a standard.

**Unknown [U]** — surfaced but not fetched, so not citable: `X-Original-URL` / `X-Rewrite-URL` behaviour (HackerOne #737323, 2020 appeared in search only); Spring `HiddenHttpMethodFilter` by name; signed-slug/HMAC id schemes; Mongo ObjectId layout; IETF idempotency-key draft.

---

## 10. Row-writing notes for the recipe author

- One table row maps to one `where:` entry: `situation` from the technique, `mistake` from the gap between probe and kill, `probe` from the exact probe column, `kill` from the last three columns.
- Keep the canary in the `observation` string. Lint needs an observable token, and a status code alone is both lint-passing and analytically wrong.
- The `control` must describe the **weak** outcome (what a build without the control returns), not the owner-session baseline. Where both matter, phrase it as two clauses: reachability, then detection.
- Do not put "every", "all", "always", "never", "none", "nothing", "regardless of" or "in all cases" in `mechanism`. Name the control; let the observation carry the breadth.
- Reuse the row's own nouns in `mechanism` (the loader, the predicate, the counter) so the weak-coupling check in `kill_control.py` finds shared vocabulary.
- For IDs, prefer rows keyed to *shape* (I2-I5) over rows keyed to a specific product; shape rows survive target changes.
- For races, `expected_max` belongs in the gate, not the prose: coupon 1, withdrawal 1, vote 1, seat `cap − current`.

Existing recipe coverage to avoid duplicating: `idor.yaml` already carries the alias-route, second-id-type, per-verb and scoped-filter rows; `broken_function_level_authorization.yaml` carries the hidden-UI, per-transport, header-trust, verb/alias and job-finalize rows; `mass_assignment.yaml` carries the top-level, nested-ladder, Prisma-connect, Mongo-operator, type-juggling and response-over-exposure rows; `shadow_api.yaml` carries version retirement, spec diff, auth-strength, rate-limit and undocumented-route rows; `race_conditions.yaml` carries coupon, transfer, OTP, seat-cap and TOCTOU rows; `business_logic.yaml` carries step-skip, quote-lock, price/quantity, currency, coupon-stacking and tenant-selector rows. The new material here is the identifier-shape decoders, the nested-route cross-product, the batch endpoint, the three-principal canary method, the 404-signature discriminator, the 405/`Allow` proof, the framework binder matrix with its switches, the stale-token demotion test, and the blind-spot table in section 8.

---

## 11. Source ledger

| ID | Source | Date | URL |
|---|---|---|---|
| S1 | OWASP API Security Top 10 2023 — API1:2023 Broken Object Level Authorization | edition 2023; accessed 2026-11-27 | https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization |
| S2 | OWASP API Security Top 10 2023 — API3:2023 Broken Object Property Level Authorization | edition 2023 | https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization |
| S3 | OWASP API Security Top 10 2023 — API5:2023 Broken Function Level Authorization | edition 2023 | https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization |
| S4 | OWASP API Security Top 10 2023 — API9:2023 Improper Inventory Management | edition 2023 | https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management |
| S5 | PortSwigger Research, "Smashing the state machine: the true potential of web race conditions" (J. Kettle) | published 2023-08-09, updated 2023-09-18 | https://portswigger.net/research/smashing-the-state-machine |
| S6 | RFC 9562, Universally Unique IDentifiers (UUIDs) | 2024-05 | https://www.rfc-editor.org/rfc/rfc9562.html |
| S7 | ULID specification (`ulid/spec`) | living; accessed 2026-11-27 | https://github.com/ulid/spec |
| S8 | Nano ID README (`ai/nanoid`) | living; accessed 2026-11-27 | https://github.com/ai/nanoid |
| S9 | hashids.org (now serving Sqids) | accessed 2026-11-27 | https://hashids.org/ |
| S10 | RFC 9110, HTTP Semantics (§15.5.2-15.5.6) | 2022-06 | https://www.rfc-editor.org/rfc/rfc9110.html |
| S11 | RFC 4226, HOTP (§7.3 Throttling) | 2005-12 | https://www.rfc-editor.org/rfc/rfc4226.html |
| S12 | RFC 8725, JSON Web Token Best Current Practices (§3.10) | 2020-02 | https://www.rfc-editor.org/rfc/rfc8725.html |
| S13 | GitHub Advisory GHSA-f82v-jwr5-mffw / CVE-2025-29927, Next.js middleware authorization bypass | published 2025-03-21, updated 2026-03-02 | https://github.com/advisories/GHSA-f82v-jwr5-mffw |
| S14 | ProjectDiscovery, "CVE-2025-29927: Next.js Middleware Authorization Bypass" (`x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware`) | 2025-03 | https://projectdiscovery.io/blog/nextjs-middleware-authorization-bypass |
| S15 | Rails Guides, Action Controller Overview (strong parameters, nested parameters, wrap_parameters) | Rails 8.1 docs; accessed 2026-11-27 | https://guides.rubyonrails.org/action_controller_overview.html |
| S16 | Rails API, `ActionController::Parameters` | v8.1.4.1; accessed 2026-11-27 | https://api.rubyonrails.org/classes/ActionController/Parameters.html |
| S17 | Laravel 12.x, Eloquent: Getting Started — Mass Assignment (`$fillable`, `$guarded`, JSON columns, UUIDv7 default) | accessed 2026-11-27 | https://laravel.com/docs/12.x/eloquent#mass-assignment |
| S18 | Django REST framework, Serializers (`fields`, `read_only_fields`, `__all__`) | accessed 2026-11-27 | https://www.django-rest-framework.org/api-guide/serializers/ |
| S19 | Django 5.2, Creating forms from models (`ModelForm` field selection) | accessed 2026-11-27 | https://docs.djangoproject.com/en/5.2/topics/forms/modelforms/ |
| S20 | Spring Framework 7.0.9, `@ModelAttribute` (property vs constructor binding, `allowedFields`, indexed keys) | accessed 2026-11-27 | https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-controller/ann-methods/modelattrib-method-args.html |
| S21 | Spring Framework 7.0.9, Filters (`UrlHandlerFilter` trailing-slash rationale) | accessed 2026-11-27 | https://docs.spring.io/spring-framework/reference/web/webmvc/filters.html |
| S22 | NestJS, Validation (`ValidationPipe`, `whitelist`, `forbidNonWhitelisted`) | accessed 2026-11-27 | https://docs.nestjs.com/techniques/validation |
| S23 | Pydantic v2, Configuration (`extra` = ignore/allow/forbid; `model_dump` emits extras) | accessed 2026-11-27 | https://docs.pydantic.dev/latest/api/config/ |
| S24 | Prisma ORM, Relation queries (nested `connect`, generated input types) | accessed 2026-11-27 | https://www.prisma.io/docs/orm/prisma-client/queries/relation-queries |
| S25 | Sequelize v6, Model instances (`set`, `save({fields})`, change-aware save) | accessed 2026-11-27 | https://sequelize.org/docs/v6/core-concepts/model-instances/ |
| S26 | ASP.NET Core 9 / EF Core, Update related data (`[Bind]`, `TryUpdateModelAsync` prevents over-posting) | accessed 2026-11-27 | https://learn.microsoft.com/en-us/aspnet/core/data/ef-mvc/update-related-data?view=aspnetcore-9.0 |
| S27 | Symfony, Routing (`_method`, `framework.http_method_override`, `allowed_http_method_override`, route aliasing) | accessed 2026-11-27 | https://symfony.com/doc/current/routing.html |
| S28 | gRPC, Status Codes (`PERMISSION_DENIED`, `UNAUTHENTICATED`, `NOT_FOUND` guidance) | accessed 2026-11-27 | https://grpc.io/docs/guides/status-codes/ |
| S29 | gRPC, Interceptors (server-side authentication and authorization, per call) | accessed 2026-11-27 | https://grpc.io/docs/guides/interceptors/ |
| S30 | GraphQL Specification, October 2021 (response map, `errors`, `extensions`) | 2021-10 | https://spec.graphql.org/October2021/ |
| S31 | Relay, Object Identification (`node(id:)`, global ids, plural identifying root fields) | accessed 2026-11-27 | https://relay.dev/graphql/objectidentification.htm |
| S32 | PostgreSQL, Transaction Isolation §13.2.1 (Read Committed re-evaluates `WHERE` on the updated row) | current docs; accessed 2026-11-27 | https://www.postgresql.org/docs/current/transaction-iso.html |
| S33 | OWASP ASVS 5.0 — V2 Validation and Business Logic; V8 Authorization | 5.0.0 released 2025-05 | https://github.com/OWASP/ASVS/blob/master/5.0/en/0x11-V2-Validation-and-Business-Logic.md and https://github.com/OWASP/ASVS/blob/master/5.0/en/0x17-V8-Authorization.md |
| S34 | ECMA-426, Source map format specification (`version` 3, `sourcesContent`, header/inline linking) | draft 2026-05-27 | https://tc39.es/ecma426/ |
