---
name: nestjs
description: "NestJS security testing: guard gaps across decorator stacks, ValidationPipe bypasses, cross-transport auth drift, serialization leaks, and ORM injection"
---

# NestJS

Test NestJS applications. Enforcement is decorator-driven (guards, pipes, interceptors), so findings come from gaps in decorator stacks, metadata mismatches, and auth that exists on HTTP but not on WebSocket/microservice transports. Each default below is paired with the check that catches it.

## Version Triage

Resolve installed Nest (v11 requires all `@nestjs/*` packages in lockstep), adapter (Express v5 / Fastify v5), and GraphQL driver (Apollo Server v4) versions:

- **Express 5 adapter**: path-to-regexp breaking changes — `*` wildcard route patterns and optional params behave differently; auth middleware registered with old-style patterns can silently stop matching. Verify whether middleware/guards actually cover the routed paths, including root vs child path registration ([migration reference](https://nestjs.io/tutorials/what-s-new-in-express-5-eeb51579)). Resolve the effective query-parser setting (`extended` vs `simple`) before applying `qs` nested-operator attacks.
- **Fastify 5 adapter**: schema enforcement is stricter; verify whether route schemas are actually enforced before relying on DTO declarations ([migration guide](https://fastify.dev/docs/v5.0.x/Guides/Migration-Guide-V5/)).
- **Standard Schema routes**: `@Body({ schema })`, `@Query({ schema })`, `@Param(..., { schema })`, `@RawBody({ schema })` attach metadata; enforcement requires `StandardSchemaValidationPipe`. Probe schema-decorated routes for accepted invalid values when the pipe is absent. Outgoing enforcement uses `StandardSchemaSerializerInterceptor` — check actual output, not class-transformer decorators.
- **GraphQL transport**: inspect installed packages, enabled IDE, WebSocket subprotocol; recheck connection and per-operation auth on the deployed transport ([migration guide](https://docs.nestjs.com/migration-guide)).

Mark version-unresolved checks unverified rather than skipped.

## Reconnaissance

Purpose: build the route inventory that feeds `discover_api_surface` and later `query_surface`. Artifacts and what each proves:

- Swagger probes (`/api`, `/api-docs`, `/api-json`, `/swagger`, `/docs`, `/v1/api-docs`, `/api/v2/docs`) → path list, DTO schemas, auth schemes, examples. `@nestjs/swagger` often exposes internal/deprecated/admin routes not visible in the UI. Docs enabled in production is itself a finding.
- GraphQL playground/sandbox probe at `/graphql` → IDE exposure plus schema availability.
- Health/metrics probes (`/health`, `/metrics`, terminus) → component topology without auth.

Guard mapping (white-box or inferred): identify global guards (`main.ts`/app module), controller-level `@UseGuards`, method-level guards, and any `@Public()`/`@SkipThrottle()` metadata that opts out.

Recon is done when: Swagger presence/absence recorded, all transports (HTTP/WS/microservice) enumerated, and guard layout mapped.

## Defaults → Checks

### Guard gaps

- **Method missing `@UseGuards`**: global → controller → method order means a method-level route without a guard relies on controller/global coverage. New methods added to controllers without inheriting the guard are the #1 finding. Check: hit every schema operation unauthenticated; diff against siblings.
- **`@Public()` over-application**: composed decorators can apply public metadata broadly (controller level) while developers assume method scope. Check: read the `applyDecorators` composition in white-box; in black-box, test whether routes believed protected return data anonymously.
- **Reflector key mismatch**: guard reads `SetMetadata('roles', ...)` while decorator sets `'role'` (singular) — guard sees no metadata and defaults to allow. Check: request admin-only routes with a user token; a 200 with a silent metadata miss is the signature.
- **ExecutionContext switching**: guards handling only HTTP (`getRequest()`) may fail open (return `true`) on WS/RPC contexts. Check: replay the same operation over WebSocket and microservice transport (`replay_across_principals`).
- **Guard-before-pipe desync**: guards execute before `ValidationPipe`. Any guard inspecting raw `req.body`/`req.query`/`req.params` evaluates unvalidated, untransformed input — audit custom ownership/tenant guards for desynchronization from the transformed DTO the controller receives. Check: send payloads whose raw and transformed shapes differ (type coercion, `@Transform`, whitelist stripping) and observe whether the guard's decision changes.

### ValidationPipe defaults

- **`whitelist: true` without `forbidNonWhitelisted: true`**: extra properties are silently stripped — but only after guards/interceptors have seen them. Check: send privileged fields (`role`, `tenantId`); if business logic mutates, earlier stages consumed them.
- **Missing `@Type(() => ChildDto)`**: `@ValidateNested()` without `@Type` never validates nested objects; `@IsArray()` alone doesn't validate elements (`@ValidateNested({ each: true })` + `@Type` required). Check: inject objects/arrays whose nested fields violate all constraints; acceptance proves the gap.
- **`transform: true` coercion**: strings→numbers, `"true"`→bool, `"null"`→null — exploit truthiness downstream.
- **`@ValidateIf()` / validation groups**: paths where fields skip validation entirely.
- **Missing parse pipes**: `@Param('id')` without `ParseIntPipe`/`ParseUUIDPipe` passes raw strings into ORM queries.
- **Structured filter pass-through**: DTOs without strict `@ValidateNested` + `@Type` may let `where`/`select`/`relations`/Prisma `connect` clauses reach repository calls. Check: send structured filter shapes into list/detail routes and diff returned rows.

### Passport / JWT defaults

- Pin `algorithms` (no `none`, no HS/RS confusion), `ignoreExpiration` false, audience/issuer enforced (cross-service token reuse otherwise).
- `validate()` returning the full DB record leaks sensitive fields into `req.user` and downstream serialization.
- Multiple strategies (JWT + session) — one may bypass the other's restrictions.
- Custom guards returning `true` for unauthenticated as "optional auth" — verify they truly fall through safely.
- Plain string comparison instead of bcrypt/argon2 in the local strategy → timing attack.

### Serialization defaults

- **Missing global `ClassSerializerInterceptor`** → `@Exclude()` fields (password hashes, internal IDs) returned raw. Check: diff response fields against DTO declarations.
- **`@Expose()` groups** not enforced per-request → admin-only fields leak to users.
- **Eager relations** exposing whole object graphs; incomplete response-mapping interceptors leaking entity fields.

### Interceptor & cache defaults

- `CacheInterceptor` without user/tenant identity in the cache key serves one user's response to another. Check: authenticated request then unauthenticated/different-user request returning cached data (`verify_boolean_differential` on identity-dependent fields).

### Transport parity (highest-yield Nest class)

- **WebSocket gateways**: HTTP guards do not auto-apply — `@UseGuards` must be explicit per gateway/handler; auth deferred from `handleConnection` to message handlers allows unauthenticated messages; room/namespace joins without authorization.
- **Microservice transports** (`@MessagePattern`/`@EventPattern`): handlers treated as "internal" and left unguarded; if Redis/NATS/Kafka/gRPC are network-reachable, messages bypass all HTTP security. `ValidationPipe` may be HTTP-only — microservice payloads skip validation. Check: white-box read the handlers; black-box, note when transport reachability is out of scope.
- **GraphQL field resolvers**: `@UseGuards()` on a root `@Query()` does not protect `@ResolveField()` resolvers when the parent `@ObjectType()` is reachable via an alternate query or federation `_entities`. Check: reach guarded objects through sibling queries and compare field-level authorization.
- **Singleton scope leakage**: `Scope.DEFAULT` services caching request-specific tenant state across concurrent requests; conversely REQUEST-scoped providers mis-scoped as DEFAULT.

### ORM injection

- **TypeORM**: `QueryBuilder`/`.query()` with template-literal interpolation; query-param-driven relation loading.
- **Prisma**: `$queryRaw`/`$executeRaw` string interpolation (tagged templates are safe); `$queryRawUnsafe`.
- **Mongoose**: operator injection `{ password: { $gt: "" } }` via unsanitized bodies (requires `qs`-style nested parsing — confirm parser setting); `$where`/`$regex` from user input.

### Rate limiting & CRUD generators

- `@SkipThrottle()` on login/reset/OTP; in-memory throttler storage (per-instance, resets on restart); `trust proxy` misconfiguration making all requests share one IP or making the IP header spoofable.
- `@nestjsx/crud` auto-generated endpoints not inheriting guards; bulk ops (`createMany`/`updateMany`) bypassing per-entity authorization; query-param injection (`filter`, `sort`, `join`, `select`) exposing unauthorized data.

### Module & config boundaries

- `@Global()` modules exposing admin/internal providers everywhere; `ConfigService` secrets reachable from untrusted modules; request-scoped state bleeding across concurrent requests.

## Bypass Techniques

- Composed decorators applying `@Public()` metadata wider than intended.
- Route param pollution: `/users/123?id=456` — which wins in guards vs handlers.
- Version routing: v1 registered without the guard added to v2.
- `X-HTTP-Method-Override`/`_method` processed before guards (Express adapters).
- Content-type switching (form vs JSON) to bypass JSON-specific validation.
- Exception-filter differences: guard failures leaking route-existence info.

## Testing Methodology

1. **Enumerate** — Swagger, GraphQL, gateways, transport config → `record_coverage`.
2. **Guard audit** — map decorator stack per method (global/controller/method levels, metadata keys).
3. **Matrix** — unauth/user/admin × HTTP/WS/microservice (`replay_across_principals`).
4. **Validation probing** — extra fields, wrong types, nested objects, arrays, structured filters.
5. **Transport parity** — same operation via HTTP, WebSocket, microservice transport.
6. **Serialization check** — raw entity fields vs API response fields.

## Validation Requirements

- Guard bypass: request to guarded endpoint succeeding anonymously, showing the exact break point in the guard chain.
- Validation bypass: extra/malformed fields affecting business logic (persistence, not just echo).
- Cross-transport inconsistency: authorized via HTTP, exploitable via WS/microservice.
- Serialization leak: response containing excluded fields (passwords, internal metadata).
- IDOR: side-by-side requests from different users.
- ORM injection: user-controlled raw query returning unauthorized data or error-based structure evidence.
- Cache poisoning: unauthenticated/different-user response matching a prior user's cached response.

## False Positives

- Global guards (`APP_GUARD`) covering all controllers and transports, with `@Public()` scoped as intended.
- `whitelist + forbidNonWhitelisted` both enabled and nested DTOs fully typed.
- Cache interceptor keyed by user/tenant identity.
- Microservice transports confirmed network-isolated (out of reach for the attacker).
- GraphQL field resolvers individually guarded or object-level checks applied in every branch.

## Tooling

- **semgrep**: `semgrep scan --config p/typescript --config p/nodejs --metrics=off --json --output semgrep_nestjs.json --quiet /workspace`
- **ast-grep**: audit controllers/DTOs for missing `@UseGuards` and `@ValidateNested` without `@Type`.

## Pro Tips

1. Guard-before-pipe ordering means anything a guard reads from the raw request is attacker-shaped — audit guards, not just pipes.
2. Transport parity is the Nest-specific goldmine: WS gateways and `@MessagePattern` handlers are almost always weaker than HTTP.
3. Reflector metadata key mismatches fail silently open — a 200 from an admin route with a user token is the signature.
4. Version-routed apps: enumerate every version prefix; older versions keep weaker decorators.
5. Compare Swagger-declared auth schemes with observed enforcement per operation.
