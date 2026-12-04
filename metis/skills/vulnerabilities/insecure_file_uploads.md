---
name: insecure-file-uploads
description: File-upload testing for presigned-policy gaps, served-content execution, key traversal, and processing-pipeline abuse
class: insecure_file_uploads
tier: conditional
display_name: Insecure File Uploads (Unrestricted Upload, Content-Type Confusion)
cwe:
- 434
keywords:
- file upload
- unrestricted upload
- upload bypass
- arbitrary file
triggers:
- upload
- file upload
- attachment
- avatar
- import file
- media upload
- dropzone
closure: upload handling validates content, extension, storage location, and serving headers on every path, or code or layout execution is proven
---
# Insecure File Uploads (Unrestricted Upload, Content-Type Confusion)

## When this applies

- The application accepts a file and later serves it back: avatar, attachment, document, media, import, template, export.
- Uploads go direct to object storage via a presigned URL or multipart session, with the app only receiving a key or an `uploadId` afterwards.
- A background consumer parses the file: thumbnailer, PDF renderer, office converter, OCR, AV, EXIF extractor, archive unpacker.
- The served asset lives on a different hostname than the app (`cdn.`, `assets.`, `files.`, a bucket endpoint) and is rendered inline in a browser.
- Filenames, keys, or `Content-Type` are influenced by the client at any stage — presign request, PUT, or finalize callback.
- Bulk import accepts archives (zip/tar) or spreadsheets that are expanded server-side.

## Mature-program reality

Extension blacklists and `shell.php.jpg` are dead. Uploads on a mature target are direct-to-S3/GCS/Azure with server-issued presigned policies, an AV/CDR stage, and a CDN. The bug moved to four places:

1. **The presigned policy is under-specified.** The client still controls `key`, `Content-Type`, `Content-Disposition`, `acl`, `cache-control`, or `success_action_redirect`, and the policy conditions do not pin them. Result: HTML or SVG uploaded under a key the CDN serves inline, or an object written into another tenant's prefix.
2. **The serving path is the vulnerability, not the upload.** The file is inert at rest. It becomes an attack when the asset host returns `Content-Type: image/svg+xml` or `text/html` with no `Content-Disposition: attachment` and no `X-Content-Type-Options: nosniff`. Stored XSS on the asset origin is the most common payout here.
3. **The consumer trusts the file more than the uploader did.** The validator inspects magic bytes; the thumbnailer parses the full SVG, the PDF engine follows an external stream, the office previewer fetches a remote template. Detector and consumer disagree, and the consumer has network access.
4. **The key is mutable after validation.** Upload a clean file, let it pass the scan, then overwrite the same key with active content — or read it before the scanner finishes. Both are TOCTOU on storage.

The classic RCE paths (ImageMagick delegates, Ghostscript `%pipe%`, `.htaccess`/`.user.ini`) still exist but are rare on modern managed runtimes. Test them once against a self-hosted target; do not grind them against a serverless stack.

## Fingerprint first

Upload the smallest valid file of each type the app claims to accept — a 1×1 PNG, a 3-line PDF, an SVG with a comment, a plain text file — then fetch each back and read the response headers. This single pass answers most of the class:

- `Content-Type`: server-set from the stored metadata, or reflected from the upload? `image/svg+xml` and `text/html` are the two that matter.
- `Content-Disposition`: `attachment` (safe) or `inline`/absent (renderable)?
- `X-Content-Type-Options: nosniff`: present on the asset host, or only on the app host?
- `Content-Security-Policy` on the asset host: does it block inline script, and is it `sandbox`?
- The asset hostname and its cookie scope: is it `files.example.com` under `.example.com`, so a script there reads parent-domain cookies?

Then capture the presign response once. If it contains a policy document, read the conditions: which fields are pinned, and which are `["starts-with", "$key", "users/123/"]`. That is the whole attack surface in one JSON blob.

## Test ladder

**Rung 1 — serving-header audit.** Upload benign files, fetch them, record headers and host. Oracle: inline SVG/HTML on a host with no `nosniff`. Proves the precondition for stored XSS without any payload. If every type comes back `attachment` + `nosniff` + `sandbox`, stop this branch.

**Rung 2 — presigned policy tampering.** Replay the PUT with one changed field at a time: `Content-Type: text/html`, `Content-Disposition: inline`, `acl: public-read`, `cache-control`. Oracle: `204`/`200` from the bucket instead of `403 SignatureDoesNotMatch` or `AccessDenied`. Proves the policy does not pin the field. This is the cheapest high-value probe on cloud-native targets.

**Rung 3 — key traversal and cross-tenant write.** Change the key to `users/<victim_id>/avatar.png`, `../other/`, an absolute path, or a key you observed for `user_b`. Oracle: the object lands outside your prefix, or `user_b`'s asset changes. Proves missing prefix enforcement. Test with a second principal so the impact is an actual cross-tenant write, not a guess.

**Rung 4 — active content on the asset origin.** Upload `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(document.domain)">`, and an HTML file with a script. Fetch in the browser context and check the origin, cookie access, and whether the response executes. Oracle: script runs on `files.example.com` and can read a `.example.com` cookie. Proves stored XSS. If CSP sandboxes it, the finding drops to content spoofing.

**Rung 5 — detector vs consumer.** Build a polyglot that satisfies the validator and the consumer differently: `GIF89a` header followed by HTML; a PDF with a JavaScript action; an SVG with an external `<image href>`; a JPEG with an oversized EXIF block. Oracle: the consumer acts on the part the validator ignored — a callback, a rendered page, a parsed script. Proves two parsers disagree. This is the technique that survives a mature upload filter.

**Rung 6 — filename and header injection.** Put `"`, `;`, CRLF, Unicode, or `..` in the filename. Oracle: the `Content-Disposition` header on download contains your injected bytes, or the stored filename differs from the served one. Proves header injection or a sanitizer gap; can escalate to response splitting on old stacks.

**Rung 7 — archive extraction.** Upload a zip with `../../canary.txt`, a symlink to `/etc/passwd`, and a nested zip. Oracle: the canary path is written outside the extraction directory, or the symlink target is readable through the app. Proves Zip Slip. Use a path you can read back; never write to a system location.

**Rung 8 — processing sink callback.** SVG `<image href="http://<oast>/x">`, an HTML-to-PDF `<iframe src>`, an office document with a remote template, a PDF with an external stream. Oracle: a callback hit from the renderer's egress. Proves the consumer fetches attacker-controlled URLs, which is SSRF with a file as the delivery vehicle.

**Rung 9 — scan-window race.** Upload active content and immediately loop a GET on the asset URL for a few seconds; separately, upload a clean file, wait for the scan to pass, then overwrite the same key. Oracle: the payload is served before quarantine, or after a clean verdict. Proves the scanner is advisory, not gating.

## Verification discipline

- A file that is accepted but never served is not a finding. Prove the serving path, the headers, and the browser context.
- For stored XSS, the control is the same payload served with `Content-Disposition: attachment`: it must not execute. Without that control you may be looking at your own browser's behaviour.
- For cross-tenant writes, use two principals and show the victim's read after the attacker's write.
- For pipeline SSRF, the control is the same file with the external reference removed: no callback. The callback must come from the target's egress, not your browser.
- For archive traversal, prove the write with a canary you can read back through the app; do not rely on an error message.
- Never upload a functional web shell, malware, or a payload that persists. A one-line proof of execution (a DNS callback or an arithmetic result) is sufficient and keeps the report inside scope.

## Evidence to file

- Upload exchange, presign exchange, and the fetch exchange IDs.
- The exact response headers from the asset host, verbatim.
- The key or filename used, and the key or filename the server stored.
- For XSS: the executed payload, the origin, and the cookie or DOM read it achieved.
- For policy bypass: the presign policy JSON and the tampered PUT that the bucket accepted.
- For pipeline SSRF: the callback hit with timestamp and source, plus the file that triggered it.
- For traversal: the canary path and the read-back proving it landed outside the intended directory.

## Dead ends

- `.php`, `.jsp`, `.aspx` uploads against object storage or a managed runtime: nothing executes.
- `shell.php.jpg`, double extensions, and mixed case against a framework that validates content: dead since the 2010s.
- ImageMagick `msl:`/`ephemeral:` and Ghostscript `%pipe%` on a host with a modern `policy.xml`: usually blocked; one probe, then stop.
- Client-side MIME checks, `accept=` attributes, and JS extension filters: not a control, not a finding.
- SVG upload that is served as `attachment` with `nosniff`: no execution, no report.
- "Upload accepted" as a standalone finding: triagers want the sink.
- Zip bombs and resource exhaustion: usually out of scope and ethically risky; do not run them on production.

## Chain opportunities

- `upload_inline_render` — active content served from a trusted asset host; chains into `xss` (cookie theft on the parent domain), `csrf` (same-site requests from the asset origin), and `account_takeover`.
- `presign_policy_gap` — client-controlled key or headers; chains into cross-tenant overwrite (`idor`), cache poisoning, and `information_disclosure`.
- `renderer_fetch` — the consumer retrieves attacker URLs; chains into `ssrf` and, through it, cloud metadata.
- `archive_traversal` — write outside the extraction root; chains into config overwrite, `rce` on self-hosted stacks, and denial of service.
- `scan_bypass` — content served before or after the AV verdict; chains into malware distribution and stored XSS at scale.

Record the sink (`file_upload_sink`) with the serving host and the header set. The chain engine can only use what you can describe precisely.
