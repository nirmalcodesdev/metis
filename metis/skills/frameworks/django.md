---
name: django
description: "Django/DRF security testing: permission-class gaps, session/JWT defaults, DEBUG and settings leakage, serializer mass assignment, ORM and raw-query injection"
---

# Django

Test Django applications and Django REST Framework (DRF) APIs. Django's core defaults (CSRF middleware, template autoescape, ORM parameterization) rarely produce findings alone; findings come from deployment settings and API-layer defaults that opt out of those protections. Each default below is paired with the check that catches it.

## Version Triage

Resolve the installed Django/DRF versions from lockfiles, requirements, or `X-Frame-Options` + `Set-Cookie: sessionid,csrftoken` fingerprints before applying version-gated checks:

- Django < 5.0 lacks async security hardening; 5.2/6.0 carry current fixes (Django 6.0 shipped Dec 2025; check the release weblog for active branches).
- Apply advisory-specific checks only for the installed branch. Two current input paths:
  - **ASGI header collision** — under ASGI, compare underscore/hyphen forms of proxy-injected identity headers (`X-Client-IP` vs `X-Client_IP`) through `ASGIRequest` normalization into `request.META`. Only meaningful if the app trusts such headers for auth/rate-limit decisions ([advisory](https://www.djangoproject.com/weblog/2026/apr/07/security-releases/)).
  - **GeoDjango spatial lookups** — trace attacker-controlled spatial lookup strings/dicts into `GDALRaster` (server-side requests, file writes). Include custom filter APIs and admin changelist filtering ([advisory](https://www.djangoproject.com/weblog/2026/aug/04/security-releases/)).
- `pip-audit -r requirements.txt` for known CVEs in Django/DRF/djangorestframework-simplejwt.

Mark version-unresolved checks as unverified rather than skipped.

## Reconnaissance

Purpose: build the endpoint inventory that feeds `discover_api_surface` and later `query_surface` checks. Artifacts and what each proves:

- `GET /admin/login/` → 200 proves `django.contrib.admin` is mounted; also fingerprints Django.
- `GET /api/schema/`, `/swagger.json`, `/docs` (drf-spectacular/drf-yasg) → path list, authentication classes, and per-route security declarations. Compare declared auth vs observed enforcement later.
- A forced 404 / exception (`/%27%22><`, `?x='`) → if the yellow debug page returns, it leaks settings, `SECRET_KEY`, DB credentials, installed apps. This single artifact upgrades the whole engagement — treat settings leakage as a finding and mine it for session engine, `ALLOWED_HOSTS`, middleware stack.
- `OPTIONS` on API routes → DRF returns metadata including allowed methods and auth requirements.

Recon is done when: every URLconf prefix is probed, schema (or its absence) is recorded, DEBUG status is established, and admin presence is confirmed. Do not start authorization testing without at least two principals.

## Defaults → Checks

### DRF permission defaults

- **`AllowAny` fallback**: DRF's global default is `DEFAULT_PERMISSION_CLASSES = AllowAny`; ViewSets that never set `permission_classes` (or `@api_view` without `@permission_classes`) are open. Check: unauthenticated `GET`/`POST` against every route in the schema; `replay_across_principals` to separate public-by-design from open-by-omission.
- **`is_authenticated`-only custom permissions**: they check identity, not ownership → IDOR. Check: swap object IDs between two principals on `retrieve`/`update`/`destroy` (`evaluate_differential_access`).
- **`has_object_permission` is only invoked via `self.get_object()`**: custom `@action(detail=True)` or `APIView` handlers that call `Model.objects.get(pk=pk)` directly bypass object-level permission classes entirely. Check: hit every `@action` and non-generic detail route with a foreign ID and compare against the sibling list route's behavior.
- **Partial method coverage**: `get_permissions()` branching on `self.action` — `list` protected but `destroy`/custom actions return a weaker class. Check: enumerate actions via the schema, then request each with the lowest-privilege principal.

### Serializer defaults

- **`fields = '__all__'`** on `ModelSerializer` exposes `is_staff`, `is_superuser`, `role`, `balance`, `email_verified`. Check: POST/PATCH such fields as a normal user; accept-and-persist proves mass assignment.
- **Writable relational fields** (`PrimaryKeyRelatedField`/`SlugRelatedField`): verify the field's `queryset` is tenant-scoped (`Project.objects.all()` vs filtered by organization). Unscoped querysets allow cross-tenant FK association on POST/PATCH — schema-level validation passes; only the differential shows the leak.
- **`read_only_fields` omissions** on sensitive columns; nested writes updating foreign keys across tenants.

### ORM lookup exposure

- `.filter(**request.query_params)` unpacking or broad `filterset_fields` / `OrderingFilter` without field whitelists → relational traversal (`?user__is_staff=true`, `?ordering=password`) leaks restricted attributes via boolean/ordering differentials. Check: `verify_boolean_differential` on a traversal key that only an unauthorized state satisfies.
- Raw SQL / `extra()` / `RawSQL` with f-string or `%` interpolation (legacy code): time-based and error-based payloads; database-specific syntax.

### Session & auth defaults

- `SESSION_COOKIE_SECURE` defaults to `False`; `SESSION_COOKIE_SAMESITE` defaults to `Lax` (does not stop top-level POST CSRF). Check: cookie flags on `Set-Cookie`; cross-origin state-changing POST with a victim session.
- **Session fixation**: Django rotates the session key on login by default (`cycle_key`); a finding requires custom login flows or manually preserved sessions. Check: set a session pre-login, verify the key after login.
- **`SECRET_KEY` leaked** (debug page, repo, env dump): forge `signing.dumps()` values; the session-RCE path requires `PickleSerializer` sessions (`SESSION_SERIALIZER`) — JSON sessions only enable forgery of session contents, not code execution. Password-reset tokens use `PasswordResetTokenGenerator` (user state + timestamp digest), not generic signing — do not conflate the two.
- **simplejwt defaults**: `ROTATE_REFRESH_TOKENS = False` and `BLACKLIST_AFTER_ROTATION = False` by default → refresh tokens stay valid after rotation attempts; no server-side logout unless a blacklist app is installed. Algorithm confusion requires misconfiguration (algorithms list including HS256 alongside RS256). Check: replay a refresh token post-rotation; test token reuse after "logout".

### CSRF defaults

- DRF `SessionAuthentication` enforces CSRF on unsafe methods by default; `TokenAuthentication`/JWT deliberately does not. Findings appear when cookie-based auth is mixed with token-auth patterns, or `@csrf_exempt` is applied to session views. Check: cross-origin POST with only the session cookie; JSON bodies count.
- `CSRF_TRUSTED_ORIGINS` entries without scheme or with wildcards (`https://*.example.com`) broaden acceptance; Django ≥ 4.0 requires scheme in entries — misformatted entries silently fail or over-accept depending on version.

### Host header & password reset

- `ALLOWED_HOSTS = ['*']` or permissive subdomain entries → `Host`-header-driven absolute URLs. Password reset links built from `Host` → poisoned reset links sent to victims. Check: send reset with attacker `Host`, inspect the email body (use `check_mailbox` if test inboxes exist); also test `X-Forwarded-Host` when `USE_X_FORWARDED_HOST` is on.
- Cache poisoning via unkeyed `Host` on cached pages.

### DEBUG & admin defaults

- Yellow debug page (see Recon) — settings, `SECRET_KEY`, SQL queries on error.
- Admin at `/admin/`: brute force, and for low-priv staff users check `ModelAdmin.get_queryset` overrides — staff-only views frequently expose all rows regardless of org. Admin auth is separate from API auth; API tokens do not work there and vice versa.

### Channels / WebSocket

- Consumers with weaker auth than HTTP equivalents; group names from user input (subscribe to other users' channels); missing origin validation on handshake. Check: mirror every REST authorization rule over WebSocket (`replay_across_principals`).

### File handling & SSRF

- Path traversal in download views from user-supplied paths; SVG/HTML uploads served XSS-able; missing size/type validation.
- `requests.get(user_url)` in webhooks/imports/preview, and in Celery tasks (async SSRF is harder to observe — use `configure_callback_endpoint`/`check_callback_hits`).

## Bypass Techniques

- Content negotiation: JSON vs form hits different parser/permission paths.
- Trailing-slash and method-override routing to alternate views.
- Duplicate `id` in query + body; last-wins vs first-wins differences.
- Race on state transitions (coupons, inventory) — `send_race_burst`.
- Older API versions (`/api/v1/`) with weaker auth than v2.

## Testing Methodology

1. **Map surface** — schema, admin, static/media, versioned prefixes → `record_coverage`.
2. **Auth matrix** — unauth/user/staff × every endpoint × method (`replay_across_principals`).
3. **Object ownership** — swapped IDs on every CRUD route and `@action`.
4. **Serializer audit** — writable sensitive fields, unscoped relational querysets.
5. **Middleware order** — auth before business logic; CSRF on session APIs.
6. **Channel parity** — WebSocket vs REST for the same resource.
7. **Settings review (white-box)** — DEBUG, ALLOWED_HOSTS, SECRET_KEY, session flags.

## Validation

1. Side-by-side requests proving unauthorized access (IDOR, privilege escalation).
2. CSRF PoC executing state change with a victim session (session-authenticated endpoints only).
3. SQLi/SSTI with deterministic oracle (error, timing, `{{7*7}}`).
4. Name the exact view/serializer/permission class where enforcement failed.
5. Show admin/staff capability gained from a regular-user context.

## False Positives

- `queryset.filter(user=request.user)` applied consistently, including nested routes and `@action`s.
- Object-level permission class invoked via `get_object()` on all detail paths.
- DEBUG=False with generic error pages confirmed across routes.
- `mark_safe` only on server-generated content.
- CSRF enforced on all session-authenticated unsafe methods.

## Tooling

Static analysis is the fastest route to the sinks above in white-box scope. Sandbox ships `python`/`pipx`, `semgrep`, `bandit`, `ast-grep`, `ripgrep`.

- **bandit** — flags `mark_safe`, `extra()`, `RawSQL`, weak crypto, hardcoded secrets: `bandit -r . -ll`
- **semgrep** — framework-specific rules (`.extra()`, `|safe`, `csrf_exempt`, `ALLOWED_HOSTS=['*']`): `semgrep --config p/django .`
- **pip-audit** — dependency CVEs: `pipx install pip-audit && pip-audit -r requirements.txt`
- **ast-grep** — quick structural probes: `ast-grep run -p 'mark_safe($X)' -l python`

For the `SECRET_KEY` → signed-cookie path, use Django's own `django.core.signing` with the leaked key (match the app's `signing.dumps` salt and serializer). Verify `SESSION_SERIALIZER` before claiming code execution.

## Pro Tips

1. DRF ViewSets often protect `list` but forget `destroy` or custom `@action` routes — highest-yield check.
2. `OPTIONS` responses declare per-route auth; diff declared vs observed.
3. Test `?format=` and browsable-API HTML responses for CSRF on session auth.
4. `django.contrib.admin` is a separate auth realm — never assume API auth covers it.
5. Permission findings live in queryset scoping, not in authentication presence: a fully authenticated request can still cross tenants.
