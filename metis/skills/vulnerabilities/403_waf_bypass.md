---
name: 403-waf-bypass
description: Autonomous 403 Forbidden, Access Denied, WAF block, and 400 Bad Request error oracle bypass testing — path normalization desyncs, reverse proxy trust spoofing, HTTP verb tampering, and schema auto-repair
class: 403_waf_bypass
class_registry: false
recipe: none
tier: methodology
display_name: WAF & Access-Control Bypass (403 Bypass, Origin Discovery, Parser Desync)
cwe:
- 942
- 284
keywords:
- 403 bypass
- waf bypass
- origin ip
- path desync
- x-original-url
- verb tampering
- edge block
triggers:
- waf
- cloudflare
- akamai
- aws waf
- access denied
- forbidden
- '403'
- ip block
- rate limited
- rate limit
- edge security
closure: 4-Quadrant mutation suite (path desyncs, proxy headers, verb tampering, client context) exhausted on the 403 surface with the denying control named
aliases:
- bypass
---
# 403 Forbidden, WAF & Dynamic Obstacle Bypass Playbook

In mature bug bounty programs and enterprise architectures, commercial Web Application Firewalls (Cloudflare, Akamai, AWS WAF) and reverse proxy access control layers (Nginx, Envoy, Spring Security, Apache) sit in front of backend applications.

Traditional scanners see `403 Forbidden` or `400 Bad Request` and immediately abandon the target. Autonomous AI agents and elite human hunters treat these friction points as **confirmations of high-value restricted functionality** and systematically deploy bypass vectors.

---

## 1. The 4-Quadrant 403 / Access Denied Bypass Methodology

Target: An endpoint returning `HTTP 403 Forbidden` or `Access Denied` (e.g. `/admin`, `/api/v2/internal/users`, `/manage/env`).

### Quadrant 1: URL Path Normalization Desyncs
Front-end reverse proxies (Nginx/Envoy) and back-end application servers (Spring Boot, Tomcat, Express, Flask, ASP.NET) parse URL paths with different normalization engines:

1. **Trailing Slashes and Dot Segments:**
   - `/admin/` (Proxy matches rule on `/admin`, backend serves directory handler)
   - `/admin/.` or `/admin/./` (Self-referencing dot segment resolved by backend)
   - `//admin//` (Double leading/trailing slash bypasses exact string matching)
   - `/dummy/../admin` (Directory traversal desync)

2. **Framework Matrix Parameters (Spring Boot, Tomcat, Pivotal):**
   - Spring MVC and Tomcat support matrix parameters delimited by `;`.
   - `/admin;` or `/admin;foo=bar` (Reverse proxy sees path `/admin;`, does not match `/admin`, passes to Spring. Spring strips `;foo=bar` and routes to `@GetMapping("/admin")`).
   - `/api/;/v1/admin` (Matrix parameter inserted into intermediate segment).

3. **URL-Encoded Characters and Dot Extensions:**
   - `/%2e/admin` or `/admin/%2e/` (URL-encoded dot)
   - `/admin.json` or `/admin.html` or `/admin.action` (Content negotiation desync)
   - `/admin%20` or `/admin%09` (Appended whitespace characters)

### Quadrant 2: Reverse Proxy & Trust Header Spoofing
Many API gateways and reverse proxies trust specific headers to represent the original client request path or IP:

1. **Path-Rewrite Headers:**
   - Request to `/` with `X-Original-URL: /admin`
   - Request to `/` with `X-Rewrite-URL: /admin`
   - Request to `/` with `X-Override-URL: /admin`
   *Mechanism:* The proxy checks access control rules on `/` (which is public), but rewrites the request to `/admin` before dispatching to the backend.

2. **Client IP & Localhost Spoofing:**
   - `X-Forwarded-For: 127.0.0.1` or `localhost`
   - `X-Real-IP: 127.0.0.1`
   - `X-Custom-IP-Authorization: 127.0.0.1`
   - `True-Client-IP: 127.0.0.1` (Cloudflare / Akamai header)
   - `X-Client-IP: 127.0.0.1` / `Client-IP: 127.0.0.1`
   - `X-Forwarded-Host: localhost`

### Quadrant 3: HTTP Verb Tampering & Method Overrides
Access control rules are frequently bound exclusively to specific HTTP verbs (e.g. `GET`), leaving alternative methods or overrides unguarded:

1. **Direct Verb Shifting:**
   - Swap `GET` $\rightarrow$ `POST`, `HEAD`, `OPTIONS`, `PUT`, `PATCH`, `TRACE`
2. **Method Override Headers (REST Frameworks):**
   - Send `POST` with `X-HTTP-Method-Override: GET`
   - Send `POST` with `X-Method-Override: GET`
   - Send `POST` with URL query `_method=GET`

### Quadrant 4: Client Context & Content Negotiation
1. **AJAX Header Injection:**
   - Many administrative and internal endpoints reject requests lacking browser AJAX context:
   - `X-Requested-With: XMLHttpRequest`
2. **Origin & Referer Simulation:**
   - `Origin: https://target.com`
   - `Referer: https://target.com/`
3. **Accept Header Content Negotiation:**
   - `Accept: application/json, text/plain, */*`
   - Toggling `Content-Type: application/json` vs `application/x-www-form-urlencoded`

---

## 2. Autonomous Metis Tool Orchestration for 403 Bypasses

When any endpoint or request ID yields `403 Forbidden`:

1. **Execute Custom 4-Quadrant Bypass Script:**
   Write a tailored Python script in `/workspace` (using `httpx` or `requests`) or use `repeat_request` to test:
   - Path normalization desyncs: `/.;`, `//`, `/%2e/`, `/%20admin`, `/admin.json`
   - Reverse proxy headers: `X-Original-URL: /admin`, `X-Rewrite-URL`, `X-Forwarded-For: 127.0.0.1`
   - HTTP verb tampering: `POST`, `PUT`, `OPTIONS`, `HEAD`, `PATCH`
   - Client context simulation: `X-Custom-IP-Authorization`, `Host: internal.target.com`
2. **Evaluate Status Transitions:**
   - Evaluate responses for any transition from `403 -> 200/201/204/302` with non-identical body.
   - Record discovered bypasses via `record_primitive(primitive_type="acl_path_bypass", value=bypass_header_or_path, source_surface=route, description="Edge ACL or WAF path normalization differential")`.
3. **Exploit Behind the Bypassed Gate:**
   - Once a bypass vector is confirmed (e.g. `X-Original-URL: /admin` or `/admin;`), replay subsequent requests (such as BOLA/IDOR or Mass Assignment) using that working bypass prefix.

---

## 3. The 400 Bad Request & 422 Schema Oracle Methodology

When modifying JSON request parameters or fuzzing APIs, servers frequently return `HTTP 400 Bad Request` or `422 Unprocessable Entity`:

```json
HTTP/1.1 400 Bad Request
Content-Type: application/json

{"detail": [{"loc": ["body", "workspace_id"], "msg": "Field required", "type": "missing"}]}
```

### The Autonomous Schema Oracle Loop:
1. **Do NOT abandon the test:** A 400 response confirms that the server is actively parsing input and enforcing schema boundaries.
2. **Call `adapt_400_request`:**
   ```python
   adapt_400_request(request_id="req_456", max_repair_iterations=5)
   ```
3. **Iterative Diagnostics:**
   - `adapt_400_request` extracts missing parameter names (`workspace_id`), generates semantic dummy values (`00000000-0000-0000-0000-000000000001`), adapts Content-Types, and re-probes.
   - The loop continues until the status leaves 400 and enters `200 OK` or `403 Forbidden` (proving application business logic has been reached).

---

## 4. Web Application Firewall (WAF) Block Resilience

When commercial WAFs (Cloudflare 1020, Akamai Kona Reference blocks, AWS WAF 403) intercept testing payloads:

1. **Zonal Transmutation:**
   - WAFs inspect query strings and standard JSON bodies with strict regular expressions.
   - Replay via Caido with `repeat_request(request_id, modifications={"transmute_zone": "multipart"})`.
   - Streaming multipart parsers in backend frameworks (Django, Spring, Rails) parse parameters without triggering edge query-string regex rules.
2. **Payload Fragmentation & Comment Slicing:**
   - Craft evasion variants in your custom scripts: inline comment slicing (`UNION/**/SELECT`), double URL encoding (`%2527`), or hex literals (`0x61646d696e`).
3. **Origin IP Direct Probing:**
   - Invoke `discover_origin_ip(target_domain)` to uncover origin IP addresses via Certificate Transparency logs. Probing the origin IP directly with `Host: <target_domain>` bypasses CDN WAF rules entirely.

---

## 5. False Positives & Minimum Proof

- **Status Code Alone is Insufficient:** A status transition to `200 OK` is only a genuine bypass if the response body contains meaningful restricted content (admin dashboard HTML, user records, internal API data), not an identical empty body or a generic error page masked as 200.
- **Login Redirects:** A `302 Found` redirecting to `/login` or `/auth` is NOT a bypass; it is the authentication layer redirecting unauthenticated users.
- **Minimum Proof for ACL Bypass:** An HTTP exchange proving that a request to the restricted resource returned 403, accompanied by an exchange using the bypass mutation returning 200 with privileged data.
