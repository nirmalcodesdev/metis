---
name: crypto_timing_oracles
description: Cryptographic implementation flaws, padding and timing oracles, weak PRNG tokens, and nonce/key reuse
class: crypto_timing_oracles
class_registry: false
recipe: none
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

Cryptographic vulnerabilities in web applications rarely require breaking primitives mathematically; they stem from **side-channel leaks** (padding error discrepancies, non-constant-time comparisons), **mode misuse** (ECB block shuffling, CBC IV reuse, GCM nonce reuse, unauthenticated encryption), or **predictable entropy** in security tokens.

## Core Vulnerability Classes & Verification

### 1. Padding & Decryption Oracles (CBC / PKCS#7)

Look for high-entropy cookies, `viewstate`, `remember_me`, or encrypted URL tokens whose length is a multiple of 8 or 16 bytes (after Base64/hex decoding) without a trailing HMAC signature.

- **Differential Error Oracle**:
  1. Decode the ciphertext into 16-byte blocks $C_0, C_1, \dots, C_n$.
  2. Mutate the last byte of $C_{n-1}$ (the block preceding the final block) and compare the server's response against mutating the first byte of $C_{n-1}$.
  3. Use `verify_boolean_differential` or `repeat_request` to check whether invalid PKCS#7 padding returns a distinct status code (`500` vs `200`/`403`), error message (`BadPaddingException`, `padding`), or response body compared to a valid-padding plaintext corruption.

### 2. Non-Constant-Time Secret Comparison (Timing Side Channels)

When source code uses `==`, `!=`, or early-exit string comparison on HMAC signatures, API keys, or reset codes instead of `hmac.compare_digest` / `crypto.timingSafeEqual`:

- **White-box First**: Locate the comparison in code and confirm whether length or prefix mismatches exit early before hashing or constant-time comparison.
- **Statistical Timing Verification**: Use `verify_timing_differential` with calibrated sample sizes to check whether latency distributions are statistically separable ($z \ge 3.0$) without overlapping jitter. Never file a timing side-channel finding from a single request pair.

### 3. Predictable PRNG & Reset Token Generation

Check token generation paths (password reset, magic links, OTPs, CSRF tokens, invite codes):

- **White-box Indicators**: `math.random()`, `random.randint()`, `uniqid()`, `rand()`, `mt_rand()`, `time.time()` seeded generators, or UUIDv1 (timestamp + MAC address) where UUIDv4 / CSPRNG (`secrets.token_urlsafe`, `crypto.randomBytes`) is required.
- **Black-box Verification**: Request multiple tokens in rapid succession (`send_race_burst` or sequential requests), decode Base64/hex wrappers, and inspect for shared timestamp prefixes, monotonic counters, or UUIDv1 version bits (`1` at the 13th hex digit). Record any predictable or leaked token format via `record_primitive`.

### 4. Cipher Mode Misuse & Integrity Bypass

- **Unauthenticated CBC Bit-Flipping**: If an encrypted cookie stores structured key-value pairs (`role=user;uid=102`) in CBC mode without an outer MAC, flipping a bit in byte $i$ of $C_{k-1}$ deterministically flips the corresponding bit in byte $i$ of plaintext block $P_k$.
### 5. Autonomous Metis Tool Orchestration for Crypto Flaws

- **Padding Oracle Verification**: Use `verify_boolean_differential(baseline_request_id=valid_padding_id, true_request_id=probe_id, false_request_id=invalid_padding_id)` (which automatically normalizes dynamic timestamps and nonces) to verify a deterministic distinction between valid and invalid padding states.
- **Timing Differential Analysis**: Use `verify_timing_differential(control_request_ids=[...], injected_request_ids=[...], expected_delay_ms=...)` across interleaved trials to statistically certify timing differences on secret comparison or padding verification.
- **Token Race Harvesting**: Dispatch synchronized requests via `send_race_burst(request_ids=[...], synchronize_last_byte=True)` to evaluate whether tokens issued within the same millisecond window share predictable state.
- **Attack Chain Synthesis**: Record confirmed oracles via `record_primitive(primitive_type="crypto_padding_oracle", value=cookie_or_param_name, source_surface=route, description="Distinguishable padding validation error oracle")`. Use `synthesize_attack_chains()` to evaluate downstream session integrity risks.
