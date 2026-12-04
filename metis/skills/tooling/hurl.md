---
name: hurl
description: Reproducible, reviewable HTTP request chains and response assertions with Hurl for authorized multi-step security validation, vulnerable-versus-fixed regression cases, captured values, and low-rate semantic oracles
---

# Hurl Security Regression Playbook

**Reach for Hurl** when a security proof requires an ordered HTTP session whose requests, captured values, and assertions should be code-reviewed and replayed — auth flows, redirects, cookie/CSRF token handling, upload lifecycles, vulnerable-vs-fixed regression pairs, low-rate semantic oracles. Hurl sends exactly what the file describes; it does not make state-changing requests safe. Review scope, methods, targets, and captured secrets before every run.

## Minimal Chain

```hurl
# lab-regression.hurl
GET {{base_url}}/session
HTTP 200
[Captures]
csrf: xpath "string(//input[@name='csrf']/@value)"
[Asserts]
header "Content-Type" startsWith "text/html"

POST {{base_url}}/action
Content-Type: application/x-www-form-urlencoded
[FormParams]
csrf: {{csrf}}
operation: noop
HTTP 204
```

Cookies persist across requests in one file — no explicit `Cookie` header needed here.

```bash
hurl --test --jobs 1 --connect-timeout 5s --max-time 15s \
  --variable base_url=https://lab.example lab-regression.hurl
```

Pass credentials via `--secrets-file local-secrets.env` (outside version control); `--variables-file` only for non-secret values. Avoid verbose/debug output that could expose headers or bodies.

## Designing a Security Regression

- Assert the security invariant, not just a status code: denied identity, final normalized location, presence/absence of a structural field, unchanged object state, exact benign result.
- Encode a malformed but non-triggering control alongside the suspected case.
- Run the same file against vulnerable and fixed builds via `base_url` or explicit variables.
- Keep state-changing methods in a clearly labeled lab file; prefer no-op actions, inert markers, cleanup requests.
- Check every redirect step when the vulnerability crosses routing/origin/auth boundaries — blind following hides the transition.
- Use unique canaries so cached or pre-existing state cannot create false positives.

## Chain Structure

Organize longer files around capability transitions: `fingerprint → establish session → reach boundary → prove primitive → verify state → cleanup`. At each response, assert the condition the next request depends on — a final success assertion cannot explain which earlier assumption failed. Features to use: captures from headers/cookies/JSONPath/XPath/regex, assertions over status/headers/body/JSON/XML/redirects/timing, `--test` with JSON/JUnit/TAP/HTML reports. Check the [Hurl manual](https://hurl.dev/docs/manual.html) for version-specific syntax instead of guessing an option.

## Safety Rules

- Explicit `base_url` only; never derive the destination from untrusted response data.
- Review POST/PUT/PATCH/DELETE and server-side side effects before replay.
- Bounded timeouts and retries; polling is not an unbounded brute-force loop.
- Not for raw HTTP parser/smuggling cases — Hurl's stack normalizes the bytes under test; use a raw harness in an isolated lab.
- Use `--path-as-is` when literal `/../` or `/./` segments are the behavior under test.
- Redact reports — HTML/JSON/JUnit artifacts carry URLs, headers, captures, and response snippets.
- Dedicated minimum-privilege test accounts; secrets stay in local secret storage.

## Validation Deliverable

1. reviewed `.hurl` file, variableized target, no embedded secrets
2. vulnerable/fixed/negative-control environment descriptions
3. assertion at every capability transition
4. deterministic results with tool version and timestamps
5. side effects, cleanup, residual-state check
6. redacted report appropriate for sharing
