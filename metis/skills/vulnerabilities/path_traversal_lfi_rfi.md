---
name: path-traversal-lfi-rfi
description: Path traversal and file inclusion testing for local/remote file access and code execution
class: path_traversal_lfi_rfi
recipe: path_traversal_lfi_rfi
tier: conditional
display_name: Path Traversal & File Inclusion (LFI/RFI, Arbitrary File Read)
cwe:
- 22
- 23
- 36
keywords:
- path traversal
- directory traversal
- lfi
- rfi
- file inclusion
- arbitrary file read
triggers:
- download file
- path parameter
- file=
- read file
- include
- filename
- filepath
- attachment path
- template path
closure: filesystem access normalizes or allowlists paths (no .. or absolute escape) on every reachable sink, or the out-of-root read is proven
---
# Path Traversal / LFI / RFI

Improper file path handling and dynamic inclusion enable sensitive file disclosure, config/source leakage, SSRF pivots, and code execution. Treat all user-influenced paths, names, and schemes as untrusted; normalize and bind them to an allowlist or eliminate user control entirely.

## Attack Surface

**Path Traversal**
- Read files outside intended roots via `../`, encoding, normalization gaps
- Write or create files outside intended roots, then evaluate framework-controlled resolution paths separately from direct web access

**Local File Inclusion (LFI)**
- Include server-side files into interpreters/templates

**Remote File Inclusion (RFI)**
- Include remote resources (HTTP/FTP/wrappers) for code execution

**Archive Extraction**
- Zip Slip: write outside target directory upon unzip/untar

**Normalization Mismatches**
- Server/proxy differences (nginx alias/root, upstream decoders)
- OS-specific paths: Windows separators, device names, UNC, NT paths, alternate data streams

> [!TIP]
> **Targeted Traversal Probing**: Write a custom Python script in `/workspace` (using `httpx` or `requests`) to test Unix `/etc/passwd`, Windows `win.ini`, and nested bypasses in parallel. Check for `/etc/passwd` root entries (`root:x:0:0`) and `win.ini` signatures (`[extensions]`).
> For deterministic reporting, verify the result using `verify_canary_or_math(probe_request_id="...", baseline_request_id="...", signature_type="etc_passwd")` or `signature_type="win_ini"`.

## High-Value Targets

**Unix**
- `/etc/passwd`, `/etc/hosts`, application `.env`/`config.yaml`
- SSH keys, cloud creds, service configs/logs

**Windows**
- `C:\Windows\win.ini`, IIS/web.config, programdata configs, application logs

**Application**
- Source code templates and server-side includes
- Secrets in env dumps, framework caches

## Reconnaissance

### Surface Map

- HTTP params: `file`, `path`, `template`, `include`, `page`, `view`, `download`, `export`, `report`, `log`, `dir`, `theme`, `lang`
- Upload and conversion pipelines: image/PDF renderers, thumbnailers, office converters
- Archive extract endpoints and background jobs; imports with ZIP/TAR/GZ/7z
- Server-side template rendering (PHP/Smarty/Twig/Blade), email templates, CMS themes/plugins
- Reverse proxies and static file servers (nginx, CDN) in front of app handlers

### Capability Probes

- Path traversal baseline: `../../etc/hosts` and `C:\Windows\win.ini`
- Encodings: `%2e%2e%2f`, `%252e%252e%252f`, `..%2f`, `..%5c`, and Unicode lookalikes only where a documented conversion layer maps them to path syntax
- Normalization tests: `..../`, `..\\`, `././`, trailing dot/double dot segments; repeated decoding
- Absolute path acceptance: `/etc/passwd`, `C:\Windows\System32\drivers\etc\hosts`
- Server mismatch: `/static/..;/../etc/passwd` ("..;"), encoded slashes (`%2F`), double-decoding via upstream
- **Client Normalization Caution**: Standard HTTP clients (`curl`, browsers, `requests`) collapse `../` segments in URL paths before sending the request. Always pass `--path-as-is` when testing URL-path traversal with `curl` (e.g. `curl --path-as-is "https://target/static/../../etc/passwd"`), or use Caido `repeat_request` followed by `verify_canary_or_math(probe_request_id="...", baseline_request_id="...", signature_type="etc_passwd")` which transmits raw request paths without client-side dot-segment normalization.

## Detection Channels

### Direct

- Response body discloses file content (text, binary, base64)
- Error pages echo real paths

### Error-Based

- Exception messages expose canonicalized paths or `include()` warnings with real filesystem locations

### OAST

- For RFI or URL-capable resource loaders, a correlated callback confirms server-side resolution/fetch. It does not by itself prove inclusion or execution; use a separate response or side-effect oracle for that claim.

### Side Effects

- Archive extraction writes files unexpectedly outside target
- Verify with directory listings or follow-up reads

## Key Vulnerabilities

### Path Traversal Bypasses

**Encodings & Normalization**
- Single URL-encoding of dots: `%2e%2e/` or `%2e%2e%2f` to bypass standard `../` string matchers.
- Double URL-encoding: `%252e%252e%252f` (double encoded dots and slash) and `..%252f` for multi-tier reverse proxies that decode paths before passing upstream.
- Semicolon matrix delimiters (Tomcat / Spring Boot): `..;/` (e.g. `/static/..;/..;/etc/passwd`), exploiting Tomcat parsing of matrix path parameters `;jsessionid=...` which strips semicolons while Spring interprets `..` segments.
- Overlong UTF-8: `..%c0%af` for platforms decoding malformed multibyte sequences to `/`.
- Single/double URL-encoding, mixed case, UTF-16 or Unicode conversion only when present in the stack, and path normalization oddities

**Mixed Separators & Dot Tricks**
- `/` and `\\` on Windows; `//` and `\\\\` collapse differences across frameworks.
- Nested strip bypass: `....//` and `....\/` (recursive stripping of `../` leaves `../` intact).
- Trailing dots and spaces on Windows: `..\..\boot.ini.` or `win.ini::$DATA`.

**WAF Evasion via Custom Scripts**
- When edge firewalls block traversal sequences, craft evasion mutations in your `/workspace` scripts:
  - Overlong UTF-8 encodings (`..%c0%af..%c0%afetc/passwd`)
  - Double URL encoding (`%252e%252e%252f`)
  - Path truncation and nested traversal (`....//....//etc/passwd`)
- Evaluate baseline differentials across all traversal variants in custom Python scripts.

**Absolute Path Injection**
- Bypass joins by supplying a rooted path

**Alias/Root Mismatch**
- nginx alias without trailing slash with nested location allows `../` to escape
- Try `/static/../etc/passwd` and ";" variants (`..;`)

**Upstream vs Backend Decoding**
- Proxies/CDNs decoding `%2f` differently; test double-decoding and encoded dots

### LFI Wrappers and Techniques

**PHP Wrappers**
- `php://filter/convert.base64-encode/resource=index.php` (read source)
- `zip://archive.zip#file.txt`
- `data://text/plain;base64`
- `expect://` (if enabled)

**Log/Session Poisoning**
- Inject PHP/templating payloads into access/error logs or session files then include them

**Upload Temp Names**
- Include temporary upload files before relocation; race with scanners

**Proc and Caches**
- `/proc/self/environ` and framework-specific caches for readable secrets

**Legacy Tricks**
- Null-byte (`%00`) truncation in older stacks; path length truncation

### Template Engines

- PHP include/require; Smarty/Twig/Blade with dynamic template names
- Java/JSP/FreeMarker/Velocity; Node.js ejs/handlebars/pug engines
- Seek dynamic template resolution from user input (theme/lang/template)

### RFI Conditions

**Requirements**
- Remote includes (`allow_url_include`/`allow_url_fopen` in PHP)
- Custom fetchers that eval/execute retrieved content
- SSRF-to-exec bridges

**Protocol Handlers**
- http, https, ftp; language-specific stream handlers

**Exploitation**
- Host a minimal payload that proves code execution
- Prefer OAST beacons or deterministic output over heavy shells
- Chain with upload or log poisoning when remote includes are disabled

### Archive Extraction (Zip Slip)

- Files within archives containing `../` or absolute paths escape target extract directory
- Test multiple formats: zip/tar/tgz/7z
- Verify symlink handling and path canonicalization prior to write
- Impact: overwrite config/templates or drop webshells into served directories

**Python extraction filters:** Determine the effective `filter` and `TarFile.extraction_filter` from the installed Python runtime, caller configuration, and matching documentation; verify patch/backport status against current advisories ([documentation](https://docs.python.org/3/library/tarfile.html#extraction-filters)). Filters do not eliminate link-handling bugs: test archive link ordering and post-extraction reads for outside-file disclosure or permission/timestamp changes, separately from content overwrite ([security advisory](https://mail.python.org/archives/list/security-announce@python.org/thread/EFJWGAZJA56AKSBR2WHMHQZO7RRLZPRH/)).

### File Write to Execution

Characterize the write primitive before choosing a payload:

- create vs overwrite vs append; atomic replace vs streamed write
- absolute vs relative path; controllable directory, filename, extension, and bytes
- text encoding, newline conversion, templating, compression, or report generation applied before write
- target process permissions and whether symlinks are followed
- immediate load, hot reload, cache invalidation, restart, scheduled task, or user action required

Then inventory generic execution and influence surfaces:

- view/template search paths and implicit rendering
- module, controller, plugin, package, or class autoload directories
- application bootstrap files and language package initializers
- server/user configuration that changes handler or interpreter behavior
- job definitions, hooks, startup scripts, cron/task inputs, and CI workspace files
- logs, sessions, caches, generated sources, and compiled-template directories later included or evaluated

Do not require the malicious file to be directly web-accessible. An HTTP extension allowlist can block `/path/payload.ext` while an internal view engine, autoloader, or interpreter still opens and executes that file through a clean route. Trace public request filtering and internal file resolution as separate security boundaries.

Test search order with candidate marker files or filesystem traces. Trigger the normal route/action that causes internal resolution. Record whether the framework creates, compiles, caches, or executes the artifact and what reload condition is required.

## Autonomous Metis Tool Orchestration for Path Traversal

In mature programs with edge WAFs (Cloudflare, AWS WAF, Akamai), naive `../../etc/passwd` probes are blocked at the edge. Autonomous agents must pivot to mutation, transmutation, and deterministic signature checks.

### 1. Autonomous WAF Evasion Engine
When a WAF returns `403 Forbidden` or blocks traversal sequences:
- Craft evasion mutations in custom scripts (e.g. `..%c0%af..%c0%af`, `%252e%252e%252f`, path truncation).
- Replay the returned variants via `repeat_request`:
  - **Double URL Encoding**: `%252e%252e%252f` (decodes once at WAF, once at backend)
  - **Overlong UTF-8 Encoding**: `%c0%ae%c0%ae%c0%af`
  - **Nested Strip Evasion**: `....//....//etc/passwd` (bypasses naive recursive string replacement)
  - **Reverse Slash & Semicolon Tricks**: `..\\..\\` on Windows, or `..;/` behind Nginx/Tomcat reverse proxies

### 2. Zonal Transmutation
- If a path parameter is inspected and blocked inside query parameters or JSON bodies:
  - Transmute the request zone to multipart using `repeat_request(request_id, modifications={"transmute_zone": "multipart"})`.
  - WAF inspection rules frequently skip deep inspection of multipart form boundaries, while backend frameworks seamlessly deserialize the parameter into the file-handling controller.

### 3. Deterministic File Signature Verification
Never report a path traversal based solely on status codes:
- Validate Unix target files: Call `verify_canary_or_math(probe_request_id=probe_id, baseline_request_id=base_id, signature_type="etc_passwd")` (or pass `probe_body=resp, signature_type="etc_passwd"`).
- Validate Windows target files: Call `verify_canary_or_math(probe_request_id=probe_id, baseline_request_id=base_id, signature_type="win_ini")`.
- For blind path resolution differentials (e.g. existing vs non-existing relative paths), use `verify_boolean_differential(baseline_request_id=valid_id, true_request_id=traversal_valid_id, false_request_id=traversal_invalid_id)`.

### 4. Primitive Recording for Exploit Chaining
- When a file-read primitive is confirmed:
  - Invoke `record_primitive(primitive_type="lfi_readable_file", value=file_path, source_surface=path, description="Arbitrary file read confirmed via path traversal")`.
  - Call `synthesize_attack_chains()` to chain LFI with log poisoning, session file execution, or source credential extraction into RCE.

## Testing Methodology

1. **Inventory file operations** - Downloads, previews, templates, logs, exports/imports, report engines, uploads, archive extractors
2. **Identify input joins** - Path joins (base + user), include/require/template loads, resource fetchers, archive extract destinations
3. **Probe normalization** - Separators, encodings, double-decodes, case, trailing dots/slashes
4. **Compare behaviors** - Web server vs application behavior
5. **Characterize writes** - Determine create/overwrite/append, path and byte control, permissions, and reload/trigger conditions
6. **Map resolvers** - Test template/view search paths, autoloaders, plugins, configs, jobs, and other internal consumers separately from direct file serving
7. **Escalate** - From disclosure (read) to influence (write/extract/include), then to execution through a proven resolver or interpreter

## Validation

1. Show a minimal traversal read proving out-of-root access (e.g., `/etc/hosts`) with a same-endpoint in-root control
2. For LFI, demonstrate inclusion of a benign local file or harmless wrapper output (`php://filter` base64 of index.php)
3. For RFI, prove remote fetch by OAST or controlled output; avoid destructive payloads
4. For Zip Slip, create an archive with `../` entries and show write outside target (e.g., marker file read back)
5. For file-write chains, first prove a canary is created at the intended path, then prove the normal resolver loads it; document cache/reload requirements
6. Provide before/after file paths, exact requests, and content hashes/lengths for reproducibility

## False Positives

- In-app virtual paths that do not map to filesystem; content comes from safe stores (DB/object storage)
- Canonicalized paths constrained to an allowlist/root after normalization
- Wrappers disabled and includes using constant templates only
- Archive extractors that sanitize paths and enforce destination directories

## Impact

- Sensitive configuration/source disclosure → credential and key compromise
- Code execution via inclusion of attacker-controlled content or overwritten templates
- Persistence via dropped files in served directories; lateral movement via revealed secrets
- Supply-chain impact when report/template engines execute attacker-influenced files

## Pro Tips

1. Compare content-length/ETag when content is masked; read small canonical files (hosts) to avoid noise
2. Test proxy/CDN and app separately; decoding/normalization order differs, especially for `%2f` and `%2e` encodings
3. For LFI, prefer `php://filter` base64 probes over destructive payloads; enumerate readable logs and sessions
4. Validate extraction code with synthetic archives; include symlinks and deep `../` chains
5. Use minimal PoCs and hard evidence (hashes, paths). Avoid noisy DoS against filesystems
6. When direct execution is blocked, enumerate internal search paths before assuming the write is low impact

## Summary

Eliminate user-controlled paths where possible. Otherwise, resolve to canonical paths and enforce allowlists, forbid remote schemes, and lock down interpreters and extractors. Normalize consistently at the boundary closest to IO.
