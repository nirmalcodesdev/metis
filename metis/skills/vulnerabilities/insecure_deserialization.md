---
name: insecure-deserialization
description: Deserialization gadgets in Java, PHP, .NET, Python, Ruby, Node — plus RSC Flight payloads and Laravel APP_KEY forgery
class: insecure_deserialization
tier: conditional
display_name: Insecure Deserialization (Object Injection, Pickle/Java/YAML Gadgets)
cwe:
- 502
keywords:
- deserialization
- insecure deserialization
- pickle
- object injection
- unserialize
- viewstate
triggers:
- pickle
- java serialization
- marshal
- yaml load
- serialized object
- base64 blob
- viewstate
- binary formatter
- serialize
closure: deserialized input is type-validated and integrity-protected (no gadget reach) on every accepting path, or gadget execution is proven
---
# Insecure Deserialization

## When this applies

- Cookies and tokens that are opaque base64 with a recognisable prefix: `rO0AB` (Java), `O:`, `a:`, `s:` after decode (PHP), `AAEAAAD` (.NET BinaryFormatter), `gASV` (Python pickle).
- A `state`, `data`, `object`, `payload`, `session`, or `token` parameter that round-trips unchanged between requests.
- Frameworks with a known envelope: Laravel `laravel_session` + `XSRF-TOKEN`, Rails `_session_id`, ASP.NET `__VIEWSTATE`, JSF `ViewState`, Spring `SPRING_SECURITY_REMEMBER_ME_COOKIE`.
- Endpoints that import or restore state: backup restore, saved views, workflow definitions, "import project", cache warm.
- ML/model loading, notebook execution, and data-science APIs (`torch.load`, `joblib`, `pandas.read_pickle`, `numpy.load(allow_pickle=True)`).
- React Server Components / Next.js App Router — `Next-Action` header plus a `text/x-component` body is a deserialization surface, not a JSON API.

## Mature-program reality

`rO0` blobs to a random endpoint are usually rejected by JEP 290 filters on modern JDKs, and `BinaryFormatter` throws on .NET 9. The class still pays through:

1. **PHP framework cookies.** Laravel encrypts and serializes the session cookie with `APP_KEY`. One `.env` read (traversal, debug page, backup file) turns into RCE: decrypt, swap the serialized payload for a `phpggc` chain, re-encrypt, send. This is the most reliable 2024-2026 deserialization path in the wild.
2. **Signed-blob trust.** Applications verify an HMAC and then deserialize without checking the algorithm, the key id, or whether the signature covers the whole blob. Strip the signature, change the algorithm to `none`, or reuse a signing key from another context.
3. **Second-order.** A serialized object is stored in a database column or a cache and deserialized later by a worker with a different, richer classpath.
4. **Platform-native surfaces.** `__VIEWSTATE` with a leaked `machineKey`, JSF `ViewState` with `STATE_SAVING_METHOD=server` misconfig, Rails `Marshal.load` on a cache the app will read.
5. **RSC Flight.** CVE-2025-55182 (React2Shell) is unsafe deserialization of the Flight protocol in `react-server-dom-*` 19.0.0–19.2.0 — unauthenticated RCE on default Next.js App Router deployments. Fingerprint the framework before assuming it is patched.

JNDI is largely an oracle now, not an RCE: JDK 8u191+/11.0.1+ set `trustURLCodebase=false` and `trustSerialData=false` by default, so `ldap://` returns a reference the client refuses to instantiate. It is still a DNS/SSRF primitive and still worth recording.

## Fingerprint first

| Probe | Answer | Implication |
|---|---|---|
| Decode the cookie; first bytes `AC ED 00 05` | Java native serialization | `ysoserial` family; check JEP 290 first |
| First bytes `O:8:"stdClass"` | PHP `serialize()` | `phpggc`; check whether it is encrypted |
| Body is base64 of gzip of `rO0` | Java + compression | WAF bypass is already in place |
| `__VIEWSTATE` present and long | ASP.NET WebForms | Check `machineKey` and `ViewStateEncryptionMode` |
| Cookie is `eyJ...` but decrypts to binary | encrypted serialized blob | Key must be found (`.env`, `web.config`, debug) |
| `Next-Action` accepted, `text/x-component` echoed | RSC Flight | CVE-2025-55182 candidate |

The cheapest safe oracle is **URLDNS**: a `HashMap<URL,Integer>` triggers `URL.hashCode()` during `readObject()` on every JDK with no third-party dependency. Point it at a `configure_callback_endpoint` host; a DNS hit proves the sink without executing anything. `ysoserial URLDNS` generates it, and it needs no gadget library on the target.

For Python, the equivalent is a pickle whose `__reduce__` returns `(eval, ("1+1",))` or a callback — but only after you have confirmed the blob is actually unpickled.

## Test ladder

**Rung 1 — identify and decode (0 requests).** Base64-decode, then check the first 4–8 bytes. A Java stream, a PHP serialized string, and a .NET BinaryFormatter blob each have a distinct header. If it is encrypted (high entropy, no structure), stop decoding and look for the key.

**Rung 2 — URLDNS (1 request).** Send the blob with the URL pointing at your callback. Oracle: DNS hit. Proves deserialization happened, on the exact request, with no code execution. If there is no hit and no error, the endpoint is not deserializing (or egress is blocked — check for an error first).

**Rung 3 — filter probe (1 request).** Send a serialized object of a class that is definitely absent (`ysoserial` with a random class, or a hand-built `HashMap` with a bogus class descriptor). Oracle: `InvalidClassException: ... filter status: REJECTED` proves a JEP 290 filter; `ClassNotFoundException` proves no filter. The error text tells you which classes are allowed if the filter logs its pattern.

**Rung 4 — PHP cookie forgery (only with a key).** Given `APP_KEY`:

```
phpggc -b Laravel/RCE<latest> system id        # serialized payload
# encrypt with the framework's cipher (AES-256-CBC, APP_KEY, iv in the cookie)
```

Then replace the cookie value and replay. Oracle: command output in the response, or a callback. The same flow works for Symfony (`secret`), CodeIgniter (`encryption_key`), and any framework that encrypts-then-serializes. A `MAC mismatch` error means the key is wrong; a `unserialize(): Error at offset` means the key is right but the payload is malformed — that error is itself confirmation.

**Rung 5 — .NET ViewState.** If `__VIEWSTATE` validates with `Validation="None"` or a `machineKey` you can read from a leaked `web.config`, forge it with `ysoserial.net -g TypeConfuseDelegate` or `ObjectStateFormatter`. Oracle: a callback or command output on the postback. `ViewStateEncryptionMode` and `Page.MachineKey` are separate checks — do not assume one implies the other.

**Rung 6 — Python and ML.** `pickle.loads` on a user-controlled blob is RCE by design; `yaml.load` with `!!python/object/apply:os.system ['id']` is the YAML equivalent. For model files: PyTorch 2.6+ defaults `weights_only=True`, which blocks the classic `__reduce__` path — but `joblib.load`, `dill`, and `pandas.read_pickle` still execute. Check the loader before assuming the flag protects the target.

**Rung 7 — RSC Flight.** Send a POST with `Next-Action: <id>` and a `text/x-component` body. The bug is in how the Flight payload is revived into server references; a patched server returns a generic error, a vulnerable one executes. Only test this on a target whose `next` version you have fingerprinted (build id, `/_next/static` chunk names).

**Rung 8 — second-order.** Store a benign serialized object in a profile field, an import, or a saved view, then trigger the job that reads it (export, cache warm, nightly sync). Oracle: the callback fires on the *trigger*, not the write. This is the rung scanners never reach, because the write and the sink are days apart.

### Non-obvious techniques

- **URLDNS before any gadget.** One DNS hit proves the sink; a full chain on an unproven sink is noise and risk. It also works when every gadget library is absent.
- **Laravel `APP_KEY` → cookie → `phpggc`.** The highest-yield modern PHP chain, and it starts with a file read, not a payload. If you have traversal or a debug page, look for `.env` before you look for a deserialization endpoint.
- **Signature stripping and algorithm confusion.** If the blob is `base64(payload).hmac`, try removing the HMAC, changing the algorithm field, and replaying a signature from another user's blob. A verifier that checks "signature present" rather than "signature valid for this payload" is common.
- **Compression nesting.** `gzip(base64(serialized))` and `base64(gzip(serialized))` both appear in the wild and both bypass magic-byte WAF rules. Decode recursively until you hit structure.
- **JEP 290 error text.** `filter status: REJECTED` versus `ClassNotFoundException` tells you whether a filter exists and whether it is allowlist- or denylist-based. A denylist is bypassable with an unlisted gadget; an allowlist usually is not.

### Stop rules

- URLDNS produces no callback and no error after 2 attempts → either no deserialization or no egress. Check for an error; if neither, stop.
- `filter status: REJECTED` with an allowlist and no way to add classes → the sink is effectively closed. Stop.
- Cookie decrypts but every payload returns `MAC mismatch` → the key is wrong; stop guessing and go find it.
- `BinaryFormatter` on .NET 9 → throws unconditionally. Do not spend on gadget selection.

## Verification discipline

- **Baseline** is a valid blob of the same type with a benign value, round-tripped successfully. **Control** is the same payload with the dangerous class replaced by a harmless one, which must *not* fire.
- A DNS hit proves deserialization, not execution. For RCE, show command output, a written file you can fetch, or an OAST hit whose path carries the command output.
- For cookie forgery: the same cookie must be rejected by the app before you have the key and accepted after — that pair is the proof.
- For ViewState: show the forged postback executing on a page that requires auth, and the unmodified `__VIEWSTATE` as the control.
- Never file on a stack trace alone. `ClassNotFoundException` proves a class was requested, not that anything ran.

## Evidence to file

- The encoded blob, the decode chain (base64 → gzip → bytes), and the first 16 bytes in hex.
- The exact sink: cookie name, parameter, header, or ZIP entry.
- Exchange IDs for baseline, control, and probe.
- For URLDNS: the callback hit with timestamp and the hostname that carried it.
- For PHP: the key source (file path), the `phpggc` chain name, and the re-encrypted cookie.
- For RSC: the `Next-Action` id, the framework version, and the response.
- Library versions and gadget class names — the fix is per-dependency.

## Dead ends

- `rO0` to a JSON API with no Java deserialization — no sink.
- `BinaryFormatter` on .NET 9 — removed, throws `PlatformNotSupportedException`.
- JNDI `ldap://` remote codebase on JDK 8u191+/11.0.1+ — `trustURLCodebase=false` by default; it is an SSRF/DNS oracle only.
- `phar://` metadata deserialization on PHP 8+ — the stream wrapper no longer unserializes on open; only an explicit `getMetadata()` triggers it.
- `pickle` via `torch.load` with `weights_only=True` on PyTorch 2.6+ — the classic `__reduce__` path is blocked; check the loader version first.
- Prototype pollution in JSON bodies — that is `prototype_pollution`, not deserialization, even when the sink is a `JSON.parse` reviver.
- Log4Shell-style `${jndi:}` — a different input path; do not classify it here.
- Firing a full `CommonsCollections` chain on a production target before URLDNS — unnecessary risk and it usually fails on a modern classpath anyway.

## Chain opportunities

| Primitive | Chains into |
|---|---|
| `deser_sink_confirmed` (URLDNS) | gadget selection once the classpath is known |
| `deser_phpggc_rce` | direct `rce`, usually as the app user with DB and cloud credentials in env |
| `deser_laravel_key` | forge any session → `account_takeover` for an admin |
| `deser_viewstate` | auth bypass on a legacy ASP.NET admin panel |
| `deser_second_order` | worker-host RCE, often in a more privileged network segment |
| `rsc_flight_rce` | unauthenticated `rce` on the Next.js server, pre-auth |

Record `deser_sink_confirmed`, `deser_gadget_rce`, `deser_signed_blob_bypass`, and `rsc_flight` separately. The confirmed-sink primitive is worth recording even when no gadget fits — it tells `synthesize_attack_chains` that a classpath-dependent RCE is one dependency upgrade away, and it is the pivot when a later SSRF reaches an internal queue or cache.
