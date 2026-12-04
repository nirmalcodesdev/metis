---
name: path-traversal-lfi-rfi
description: Path traversal and LFI — absolute-path override, proxy normalization gaps, php filter-chain RCE, Zip Slip
class: path_traversal_lfi_rfi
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

## When this applies

- Download, preview, attachment, export, or "open in browser" endpoints with `file`, `path`, `name`, `doc`, `template`, `theme`, `lang`, `log`, `dir` parameters.
- File names that survive into a path join: upload names, archive entries, report titles, tenant slugs, backup names.
- Template or view resolution where the *selector* is user-controlled (`?view=`, `?layout=`, `?partial=`).
- Archive import/extract (ZIP, TAR, 7z, GZ) and any "restore from backup" flow.
- Object-store key construction: `key`, `prefix`, `object`, presigned-URL parameters.
- Reverse proxies in front of static handlers — nginx `alias`, Tomcat/Spring `..;/`, CDN path normalization.

## Mature-program reality

`../../../../etc/passwd` is blocked at the edge and by `path.normalize` + prefix checks in every framework shipped since 2016. The class still pays through five gaps:

1. **Absolute-path override.** `os.path.join('/app/static', user_input)` returns `/etc/passwd` when the input starts with `/` — Python and Java (`new File(base, user)`) both discard the base. Node `path.join` does not, but `path.resolve` does. This is the most common surviving bug and scanners rarely send a bare absolute path.
2. **Prefix checks without a separator.** `if (p.startsWith('/app/static'))` admits `/app/static_backup/...`; `if ('/app/static' in p)` admits anything containing the string.
3. **Normalization differentials between two components.** nginx `alias` off-by-slash, `%2f` decoded once at the edge and once at the app, `..;/` stripped by Tomcat but interpreted by Spring, `merge_slashes` on one hop and off on the next.
4. **Archive extraction.** Zip Slip is alive in import features because the extractor is a library call nobody reviewed, and symlink entries turn a write into an arbitrary read/write.
5. **LFI → RCE.** `php://filter` chains generate arbitrary file content without an upload, and `/proc/self/fd/N` exposes upload temp files before they are moved.

RFI in PHP is dead: `allow_url_include` was removed in PHP 8.0. RFI now only exists in custom fetchers that `eval()` a remote body — rare, and usually an RCE finding in its own right.

## Fingerprint first

| Probe | Answer | Implication |
|---|---|---|
| `?file=/etc/hostname` | content | Absolute-path override — no `../` needed, no WAF |
| `?file=../../../../etc/hostname` | content | Naive join, no normalization |
| `?file=....//....//etc/hostname` | content | Recursive strip of `../` leaves `../` |
| `?file=%2e%2e%2f%2e%2e%2fetc%2fhostname` | content | Single decode after validation |
| `?file=%252e%252e%252f...` | content | Double decode across two tiers |
| `?file=/app/static/../etc/hostname` | 400 vs 200 | Prefix check present; test the separator bypass next |
| `?file=/etc/hostname` returns the *basename* only | app uses `basename()` | Traversal dead at this sink; try archive or template resolution |
| `?file=nonexistent` | error naming a full path | Error channel leaks the root — use it to calibrate |

Use `/etc/hostname` and `c:/windows/win.ini` as the read targets. `/etc/passwd` is the most signatured string in the class and adds nothing.

Client-side note: `curl`, browsers, and `requests` collapse `../` in the URL path before sending. Use `--path-as-is`, or `repeat_request` so the raw path reaches the target. A "negative" result from a normalizing client is not a negative.

## Test ladder

**Rung 1 — absolute path (1 request).** `?file=/etc/hostname`. Oracle: content. This bypasses every `../` filter, every WAF rule, and most prefix checks that only look for `..`.

**Rung 2 — join semantics (2 requests).** `?file=/etc/hostname` succeeded but `?file=etc/hostname` failed → absolute override. Both succeed → the base is prepended and normalized; go to rung 3.

**Rung 3 — separator-aware prefix bypass (3 requests).** If `/app/static/../etc/hostname` is rejected, try `/app/static_backup/../../etc/hostname`, `/app/static/..%2f..%2fetc/hostname`, and `/app/static/%2e%2e/%2e%2e/etc/hostname`. Oracle: any read outside the root proves the check is a `startsWith` without a trailing separator.

**Rung 4 — proxy normalization (4 requests).** Run these against the *path*, not a query parameter:

```
/static/..;/..;/etc/hostname          Tomcat strips ;jsessionid, Spring resolves ..
/static/%2e%2e/%2e%2e/etc/hostname    edge decodes once
//etc/hostname                        merge_slashes off on one hop
/static/..%5c..%5cetc/hostname        Windows separator at the app
```

Oracle: 200 with content where the canonical form returns 404. This is a differential between two components, so also send the canonical form as the control.

**Rung 5 — archive extraction (Zip Slip).** Build a ZIP with an entry named `../../../../tmp/metis_probe.txt` containing a canary, upload it to the import endpoint, then read the canary through a normal feature. Oracle: the file exists outside the extract root. For symlink variants, order matters — the symlink entry must precede the file written through it.

**Rung 6 — template/view resolution.** `?view=../../../../etc/hostname`, `?theme=../../etc/passwd`, `?lang=../../../../etc/hostname`. Oracle: the engine includes the file (content appears) or errors with the resolved path. This is LFI even when the read endpoint is locked down, because the template loader has its own root.

**Rung 7 — LFI to RCE (only after a confirmed include).**

```
php://filter/convert.base64-encode/resource=index.php      source disclosure
php://filter/convert.iconv.UTF8.CSISO2022KR|convert.base64-encode|...   filter chain
/var/lib/php/sessions/sess_<PHPSESSID>                     poisoned session
/proc/self/fd/<n>                                          upload temp file
/usr/local/lib/php/pearcmd.php                             +config-create write
```

The filter chain is the important one: it synthesises arbitrary bytes from `php://filter` conversions, so an `include()` becomes RCE with no upload and no writable directory. `php_filter_chain_generator` emits the chain; `CVE-2024-2961` (glibc `iconv`) made the same primitive cheaper and more reliable on affected images. For `/proc/self/fd`, race the read against the upload — `send_race_burst` with the upload and the include in the same window.

**Rung 8 — header-driven read.** `X-Accel-Redirect: /etc/hostname` and `X-Sendfile: /etc/hostname` when the app sets those headers from user input and nginx/Apache serves the result. Oracle: content returned by the proxy, not the app.

### Non-obvious techniques

- **Absolute-path override** is the highest-yield single probe in the class and the one scanners skip. One request, no encoding, no WAF signature.
- **`..;/`** works because Tomcat strips matrix parameters before Spring resolves `..` — the two components disagree about what the path means. Same family: `%2f` decoded by the edge but not the app.
- **`php://filter` chain** converts a read-only LFI into code execution without touching the filesystem. If `include()` is reachable at all, this is the escalation.
- **`/proc/self/fd/N`** reads an upload that has not been moved yet — the window is milliseconds, so burst it.
- **S3/object-store key traversal.** `key=../other-tenant/report.pdf` or `prefix=../` against a shared bucket crosses tenant boundaries even when the HTTP layer is clean; the SDK normalizes differently than the authorization check.
- **`pearcmd.php`** writes an arbitrary file via `+config-create` when `register_argc_argv=On` — a one-request webshell from LFI on older PHP images.

### Stop rules

- Every form returns the same 400 and the app resolves `file` through a database lookup → the path is a key, not a path. Stop.
- `basename()` is applied (you get `hostname` back from `/etc/hostname`) → traversal dead at this sink; move to archive extraction or template resolution.
- Absolute path and all four traversal encodings fail identically → the sink is a virtual filesystem (object store, DB blob). Stop; this is `idor`, not traversal.
- No `include`/`require`/template sink reachable after a confirmed read → do not grind wrappers; file read is the finding.

## Verification discipline

- **Baseline** is an in-root file (`?file=logo.png`) returning 200 with a known body. **Control** is an out-of-root path that does not exist, which must 404/400 differently from the real target.
- The read must come from the same endpoint and the same parameter as the baseline — a different route proves a different bug.
- For Zip Slip: the canary must be read back through a *normal* feature, not through the extractor.
- For filter-chain RCE: the command output or a written file you can then fetch. A `500` on the chain proves nothing.
- For `X-Accel-Redirect`: the response must come from the proxy (check `Server`, headers, and that the app's own handler never sees the path).
- Never file on a 200 with a different body length alone — compress, gzip, and error pages all change length without a read.

## Evidence to file

- Raw request path (not the client-normalized one) plus the exchange ID.
- Baseline in-root read and probe out-of-root read, side by side.
- The exact file content and path, or the canary and the path it was written to.
- For archives: the archive itself, the entry name, and the read-back request.
- For filter chains: the chain string (or a hash of it), the generated payload, and the command output.
- For proxy differentials: both the canonical and the bypassed request, showing the two components disagree.

## Dead ends

- `../../../../etc/passwd` as the first probe — signatured at the edge, logged, and blocked by default normalization.
- Overlong UTF-8 (`%c0%af`) — invalid per RFC 3629; only ancient IIS decoded it.
- NUL byte (`%00`) truncation — dead on PHP 5.3.4+, Java 7+, and every modern runtime.
- RFI via `http://` in PHP — `allow_url_include` was removed in 8.0.
- Log poisoning in a container — no stable log path, no readable file, and the app usually logs to stdout.
- `/proc/self/environ` for secrets — readable only if the include sink can read `/proc`, which is the same primitive as `/etc/passwd`; it adds nothing on modern images.
- Trailing-dot Windows tricks (`win.ini.`) against a Linux target, and vice versa.
- Guessing paths for an hour — one error message naming the root is worth fifty guesses.

## Chain opportunities

| Primitive | Chains into |
|---|---|
| `lfi_readable_file` | `.env`, `config.php`, `~/.ssh/id_rsa`, cloud credentials → `ssrf` / `rce` via key reuse |
| `lfi_include` | `php://filter` chain → `rce` with no upload |
| `path_traversal_write` (Zip Slip) | overwrite a template, cron file, or autoloaded class → `rce` on next request |
| `template_path_control` | SSTI if the included file contains template syntax → `ssti` |
| `s3_key_traversal` | cross-tenant object read → `idor`-equivalent impact without an object ID |
| `x_accel_redirect` | arbitrary read through the proxy, bypassing app-level authorization entirely |

Record `lfi_readable_file`, `lfi_include`, `zip_slip_write`, `template_path_control`, and `proxy_path_differential`. The read primitive is worth recording even when it only reaches `/etc/hostname` — one config file usually names the next host, and that is the pivot to internal SSRF.
