---
name: crypto_timing_oracles
description: Crypto and timing oracles — padding, MAC comparison, weak PRNG, length extension, nonce reuse, JWT key confusion; what still works.
class: crypto_timing_oracles
class_registry: false
tier: methodology
display_name: Cryptographic & Timing Oracles (Padding, MAC, Comparison Leaks)
cwe:
- 208
keywords:
- timing attack
- timing oracle
- padding oracle
- length extension
- mac verification
triggers:
- hmac
- mac verification
- padding
- decrypt
- encrypt
- crypto
- token compare
- ciphertext
- signature check
closure: comparison and decryption paths show constant-time or authenticated verification, or the oracle is proven byte-by-byte
aliases:
- padding_oracle
- length_extension
---
# Cryptographic & Timing Oracles

## When this applies

- A cookie, token, or URL parameter is high-entropy and decodes (Base64/hex) to a length that is a multiple of 8 or 16 bytes.
- Values that look encrypted: `session`, `remember_me`, `__VIEWSTATE`, `javax.faces.ViewState`, `laravel_session`, `_session_id`, `download?token=`, signed URLs, invite/reset tokens.
- A signature parameter (`sig`, `hmac`, `signature`, `mac`) or a JWT (`eyJ...`).
- Error responses differ for malformed ciphertext: `500` vs `403`, "invalid padding", "MAC check failed", JSON parse error vs auth error.
- Security-sensitive comparisons: login, API key, reset code, TOTP, token prefix.
- A token is generated per request and looks sequential, timestamped, or short.

## Mature-program reality

Mainstream frameworks have moved to AEAD (AES-GCM, ChaCha20-Poly1305) or encrypt-then-MAC, so textbook CBC padding oracles are largely gone from default session handling. What remains, and where the class still pays:

1. **Legacy encrypted state.** .NET `__VIEWSTATE` with a `machineKey` (especially `validation="AES"` and `decryption="Auto"`), Java JSF `javax.faces.ViewState` (often unencrypted, sometimes MAC disabled), Spring `remember-me` (Base64 of `username:expiry:md5(username:expiry:password:key)`), Rails `signed_id`/`secret_key_base` leaks, custom "remember me" cookies using AES-CBC + PKCS#7 without a MAC.
2. **Signed URLs with secret-prefix MACs.** `sig=md5(secret + path + expires)` or `sha1(secret + data)` — vulnerable to length extension, not to a padding oracle. Very common in CDN/image/download signing.
3. **JWT implementation flaws.** `alg:none`, `HS256` verified with the public key as the HMAC secret, `kid` path traversal or SQL injection selecting a key, `jku`/`x5u` pointing at an attacker JWKS, `ES256` with a reused `k` (same `r` in two signatures → private key recovery).
4. **Weak PRNG.** `math.random()`, `mt_rand()`, `uniqid()`, `rand()`, `time()`-seeded generators, UUIDv1 (timestamp + MAC) for reset/invite/OTP tokens.
5. **Non-constant-time comparison.** `==`/`!=` on HMACs, API keys, reset codes, or token prefixes; early-exit string compare. Remote timing is now practical with single-packet sync.
6. **ECB mode.** Repeated 16-byte blocks reveal structure; cut-and-paste across cookies or fields.
7. **Nonce/IV reuse.** GCM/CTR with a repeated nonce XORs keystreams; CBC with a fixed IV makes identical plaintexts identical ciphertexts.

Dead on modern stacks: TLS Lucky13/Bleichenbacher against current TLS stacks; a padding oracle against AES-GCM or encrypt-then-MAC; length extension against HMAC; ECB when a random prefix is prepended per request; a timing claim from one request pair.

## Fingerprint first

1. Decode the value. Base64/hex → byte length. A multiple of 16 with no visible structure suggests CBC; a 12-byte nonce + ciphertext + 16-byte tag suggests GCM; a `v1:`/`eyJ` prefix suggests a custom or JWT format.
2. Flip one byte in the last block and in a middle block. Compare status, body, and timing. Three distinct outcomes matter: padding error, MAC/auth error, and parse error. If all flips return the same generic page, there is no oracle at this endpoint.
3. Truncate the last block. A distinct error confirms block-based decryption; identical error suggests AEAD or a length check before decryption.
4. Identify the framework: `__VIEWSTATE` → ASP.NET; `javax.faces.ViewState` → JSF; `laravel_session` → Laravel (AEAD by default, likely dead); `_session_id` → Rails (encrypted + signed by default); `JSESSIONID` → opaque random, not encrypted.
5. For timing, measure 30 baseline requests and 30 candidate requests, compare the bottom quartile, and only then form a hypothesis.

## Test ladder

### Rung 1 — Error oracle (cheapest)

Send: valid token, token with last byte flipped, token with first block flipped, token truncated by one block. Record status/body/timing for each. Oracle: a stable distinction between "padding bad" and "MAC bad" (or "decrypt ok, parse fail"). That distinction is the precondition for everything below.

If the app returns the same generic 403 for every mutation, the oracle is closed — do not brute-force 256 values per byte.

### Rung 2 — CBC bit-flipping (no MAC)

If flipping a byte in `C_{n-1}` changes the corresponding byte in `P_n` without an auth error, the ciphertext is unauthenticated. Flip the byte that controls `role=user` → `role=admi`, or `uid=102` → `uid=902`. Oracle: the app accepts the modified plaintext (different role, different user, different price). This is a one-request finding, no oracle needed.

### Rung 3 — Padding oracle (byte-by-byte)

For a CBC token with a distinguishable padding error:

1. Split into 16-byte blocks `C_0..C_n`; the last block is `C_n`, the preceding is `C_{n-1}`.
2. To recover `P_n`, modify `C_{n-1}` from the last byte backwards. For byte `i`, set the known suffix to produce padding `0x01`, `0x02 0x02`, etc., and brute the 256 values for byte `i` until the oracle says "valid padding".
3. `P_n[i] = C'[i] XOR pad_value`. Then move to the previous block with `C_{n-2}` and `C_{n-1}` as the new target.
4. Automate with `repeat_request` and `verify_boolean_differential` per candidate; a valid-padding response must differ from the invalid baseline consistently across repeats.

Cost: 256 requests per byte, 16 bytes per block. Rate limits are the limiting factor; if the endpoint throttles at 10 req/s, a 16-byte secret is ~7 minutes per block. Budget accordingly and stop if the oracle is noisy.

### Rung 4 — ECB detection and cut-and-paste

Send two plaintexts that differ in one block (e.g., two usernames of the same length). If the ciphertext shares a 16-byte block, ECB is in use. Oracle: identical ciphertext blocks for identical plaintext blocks. Then reorder blocks to change fields (`role=user` block moved into an admin position) and see if the app accepts the structure. Detection is cheap; exploitation requires a parser that tolerates reordered fields.

### Rung 5 — Length extension (secret-prefix MAC)

If `sig = md5(secret || data)` or `sha1(secret || data)` (not HMAC), forge `data || padding || extra`. The padding is the Merkle–Damgård glue: `0x80`, zeros, and the 64-bit bit length of `secret||data`. Brute the secret length 1–64 and test each forged signature. Oracle: the server accepts the extended message with a new parameter (`&admin=1`). This is common in signed URLs and legacy download links; HMAC (`sha256(secret, data)`) is immune.

### Rung 6 — JWT checks

In order, cheapest first:

- `alg:none` with an empty signature; some libraries still accept it.
- `HS256` signed with the server's public key (PEM) as the HMAC secret — fetch `/.well-known/jwks.json` or the TLS cert, try both DER and PEM.
- `kid` path traversal (`../../dev/null` → empty key) or SQL injection selecting a key you control.
- `jku`/`x5u` pointing at your JWKS; the library fetches your key and verifies your token.
- `ES256` with two signatures sharing `r` → recover `k`, then the private key.

Oracle: the forged token is accepted for a privileged action. A decoded JWT with `"role":"user"` is not a finding; acceptance is.

### Rung 7 — Nonce/IV reuse

- **GCM/CTR:** if two ciphertexts reuse a nonce, XOR them to cancel the keystream and recover `P1 XOR P2`. Look for a fixed nonce in a cookie or a counter that resets.
- **CBC fixed IV:** encrypt the same plaintext twice; identical ciphertext means a fixed IV. Predictable IV lets you control the first block's XOR.
- **ECDSA/DSA:** collect signatures; two with the same `r` share `k`; recover the private key with `k = (z1-z2)/(s1-s2) mod n`.

Oracle: recovered plaintext, a forged signature, or the private key. This is rare but decisive when present.

### Rung 8 — Weak PRNG

Request 5–10 tokens in a row. Decode Base64/hex. Look for a timestamp prefix (first 4–6 bytes changing slowly), a monotonic counter, `uniqid`'s hex timestamp, or a UUIDv1 version nibble (`1` at the 13th hex digit). Oracle: predict the next token from the previous one and use it. `send_race_burst` is useful to collect tokens issued in the same millisecond; if they share state, the generator is not CSPRNG.

### Rung 9 — Timing comparison

Only after a hypothesis about a secret comparison. Use `verify_timing_differential` with interleaved baseline and candidate requests; 30 samples each; compare bottom quartiles. A real leak shows a consistent separation (z ≥ 3 or non-overlapping quartiles) that survives reordering and a second run. Single-packet sync (two requests in one TCP packet over h2) removes network jitter; use it when the target supports h2 and the difference is sub-millisecond.

## Verification discipline

- **Baseline:** a valid token / correct secret. **Control:** a random token of the same length. The oracle must separate them consistently.
- A padding oracle needs a stable, repeatable distinction, not one 500. Run each candidate 3×; discard if the response flips.
- For bit-flipping, the app must accept the modified plaintext (privilege change, different user). A decryption error is not a finding.
- For length extension, the forged signature must be accepted; a hash you computed locally proves nothing.
- For JWT, the token must be accepted by a privileged endpoint; decoding is not exploitation.
- For timing, report the distribution, sample size, and effect size; never a single pair. If the distributions overlap, it is noise.
- For PRNG, predict a token *before* requesting it and show the prediction matches; a "looks sequential" observation is not enough.
- For nonce reuse, show the recovered plaintext or key, not just two ciphertexts.

## Evidence to file

- The token format, decoded length, and block boundaries.
- Baseline, probe, and control exchanges with IDs.
- For padding: the byte offset, the recovered plaintext bytes, and the oracle response for each candidate.
- For bit-flipping: the modified ciphertext and the accepted privilege change.
- For length extension: the original message, the glue padding, the forged signature, and the server's acceptance.
- For JWT: the forged token, the key material used, and the privileged response.
- For timing: 30+ samples per side, bottom-quartile values, and the test statistic.
- For PRNG: the observed sequence, the predicted token, and the server's acceptance.
- `record_primitive(kind="crypto_padding_oracle"|"weak_prng"|"jwt_key_confusion", ...)`.

## Dead ends

- Padding oracle against AES-GCM/ChaCha20-Poly1305 or encrypt-then-MAC — the MAC fails before padding is examined.
- TLS Lucky13/Bleichenbacher on a current TLS stack — patched and impractical remotely.
- MD5/SHA1 length extension against HMAC — HMAC is not vulnerable; check the construction first.
- ECB cut-and-paste when a random prefix is prepended per request — block alignment is lost.
- Timing claims from one request pair, or from a shared/VPS network with millisecond jitter.
- `alg:none` on a library that rejects it (most current ones do); do not retry variants endlessly.
- "The cookie is Base64 and looks encrypted" — decode it first; it may be signed JSON, which is a different class.
- Brute-forcing a 32-byte CSPRNG token — the entropy is the defense; stop.

## Chain opportunities

- `record_primitive(kind="crypto_padding_oracle", ...)` → forge a session cookie for another user, escalate role, decrypt PII.
- `record_primitive(kind="weak_prng", ...)` → predict a reset/invite token → account takeover.
- `record_primitive(kind="jwt_key_confusion", ...)` → admin API access, tenant escape.
- A timing oracle on a reset-code comparison plus a weak PRNG is a full ATO chain.
- `synthesize_attack_chains` after the forged token is accepted; a decryption error is not a primitive.
