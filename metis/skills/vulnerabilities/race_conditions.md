---
name: race-conditions
description: Race-condition testing for TOCTOU windows, single-packet HTTP/2 bursts, double-spend, and multi-step state collisions
class: race_conditions
tier: conditional
display_name: Race Conditions & TOCTOU (Single-Packet Attacks, Limit Bypass)
cwe:
- 362
- 367
keywords:
- race condition
- toctou
- double spend
- single packet attack
- race burst
triggers:
- limited stock
- coupon
- voucher
- one time
- nonce
- redeem
- withdraw
- transfer
- concurrency
- rate limit
- invitation
- referral
closure: finite-resource actions synchronize state checks under burst concurrency (barrier or serialized store), or the double-use is proven
---
# Race Conditions & TOCTOU (Single-Packet Attacks, Limit Bypass)

## When this applies

- A finite or single-use resource is consumed by a check-then-act sequence: coupon, gift card, voucher, referral credit, withdrawal, inventory unit, seat, OTP attempt, invite token.
- One object is written by two endpoints or two roles: change email + verify email, revoke invite + accept invite, downgrade plan + purchase add-on.
- An object is created in more than one statement: user row first, password or role second; order row first, price second.
- Two principals act on the same shared row: sender balance vs receiver withdrawal, seat allocation across an org, last-item purchase.
- A counter is enforced at the edge (WAF, API gateway, Redis) rather than in the datastore transaction.
- A background job later reconciles, expires, or re-derives what the request path wrote.

## Mature-program reality

The single-packet attack is public and most mature programs have already been hit with it on their obvious endpoints. What that means in practice:

- **Simple limit overrun is largely fixed.** Coupon redemption, gift-card apply, and vote counting now sit behind a unique constraint or an atomic `UPDATE ... WHERE used = false`. A 20-request burst returns one `200` and nineteen `409`s. That is the expected result, not a failure of technique.
- **The remaining windows are structural, not counters.** The bug lives where one request spans several statements and another request observes the middle: token issued but not bound, role set then overwritten, invite revoked while accept is in flight, object created before its guard field is written.
- **Deferred collisions need no timing at all.** Batch jobs, nightly reconciliation, and queue consumers process two conflicting writes minutes apart. Two email-change requests 20 minutes apart can still collide because the worker reads both before writing either. This class is under-tested because it does not look like a race.
- **Multi-endpoint races beat single-endpoint races.** The interesting collision is between two different handlers that touch the same row, not twenty copies of one request.
- **Edge rate limits are per-IP and per-second.** A single TCP packet arrives before the counter syncs, so OTP and login throttles are still worth one burst even when the business limit is atomic.

## Fingerprint first

1. **The serial pair.** Send the state-changing request twice, seconds apart. If the second succeeds, there is no limit: stop, this is `business_logic`, not a race. If the second is rejected with a specific error (`already used`, `quota exceeded`, `conflict`), a TOCTOU window is plausible and the burst is worth running. This one control decides whether you spend the next hour.
2. **Response-time baseline.** Measure the single request's latency. A burst response noticeably *shorter* than baseline suggests the work was handed to another thread (good sign). Noticeably *longer* suggests a lock or a queue (bad sign). Record both; you will need them as the control.
3. **Protocol and front-end.** Does the origin speak HTTP/2 end-to-end, or does a proxy terminate h2 and open one HTTP/1.1 connection per request to the backend? If it does, the single-packet advantage is lost at the proxy and you need server-side connection warming. `send_race_burst` with `protocol="h2"` tells you quickly; a `protocol="http1"` fallback tells you whether last-byte sync behaves differently.

## Test ladder

**Rung 1 — serial control (mandatory).** Two requests, seconds apart. Oracle: second rejected. Proves a limit exists and is enforced in the sequential path. If both succeed, stop and re-label.

**Rung 2 — single-packet burst.** `send_race_burst(request_id=..., concurrency=20, protocol="h2", expected_max_successes=1)`. Oracle: more than one `2xx` on an action that should succeed once, *and* a fresh read showing two rows, two credits, or a negative balance. Proves the check and the write are not atomic. If the burst returns exactly one success, the datastore is serializing; go to rung 4.

Mechanics that matter, because most failures are harness failures:
- HTTP/2: send headers and body but withhold the final fragment — the empty `DATA` frame with `END_STREAM` for a bodyless request, or the last body byte when a body exists. Do not rely on "full body without `END_STREAM`": servers that use `Content-Length` to detect completion will process early.
- Wait ~100 ms after the pre-send, disable `TCP_NODELAY`, and send a ping first so the OS does not put the first final frame in its own packet.
- 20–30 requests is the practical ceiling per packet; more does not fit and fragments the burst.
- PHP locks the session file per `sessionid` by default. Use a separate session per request or the "race" runs sequentially and you will report a false negative.
- A negative response timestamp means the response arrived before the request completed — usually a static file. Treat it as a detector, not a result.

**Rung 3 — reduce to two.** Once a burst wins, drop to two synchronized requests. Oracle: the same double effect with two. Proves it is a real window and not a burst artefact, and gives triage a PoC they can reproduce by hand. Fewer requests are more timing-sensitive; retry a handful of times before concluding.

**Rung 4 — multi-endpoint collision.** Pair the write with the conflicting write on a different handler: change email + confirm email, revoke invite + accept invite, set role + read role. Oracle: the end state is a combination the sequential flow cannot produce. If one handler is slower, a client-side delay defeats the single packet; instead trigger a **server-side** delay by saturating a leaky-bucket rate limit with dummy requests, then fire the pair. This keeps synchronization while offsetting execution order.

**Rung 5 — partial construction.** Find an object created across multiple statements, then hit the window where the guard field is unset. Probe with values that match an uninitialised field: `null` in JSON, an empty array in PHP, `""`, `0`, or a password that hashes to null. Oracle: authentication or authorization succeeds against a half-built object. This is the highest-severity shape in the class and the least tested.

**Rung 6 — session riding and session swap.** Send two logins for two different accounts inside one session simultaneously; then check which identity the session carries. Oracle: the session ends up authenticated as the wrong user, or a cookie jar contains a mix of both. Also test setting `user` and `require2fa` in the same request — a classic bypass of a flag that is written non-atomically.

**Rung 7 — deferred collision.** Send two conflicting writes minutes apart and read the reconciliation output, the next invoice, or the notification email. Oracle: the later batch applied both, or applied them in an order the API forbids. Proves the worker is not idempotent. No timing skill required; only patience and a second-order read.

**Rung 8 — edge throttle burst.** 30 OTP or login attempts in one packet against a per-IP limiter. Oracle: more than the allowed number reach the verification logic, visible as distinct error messages or a success. Proves the counter is at the edge and loses the race. Stop after one burst; do not brute force.

## Verification discipline

- The serial control is not optional. Without it you cannot distinguish a missing limit from a broken one, and the two carry different severities.
- The burst is a signal; the datastore is the proof. Re-read from a *fresh* request: `redeemed_at` count, ledger sum, seat count, inventory row. "Two 200s" is not a finding; "two redemption rows" is.
- Repeat the winning burst three times. A single win is scheduler luck; a reproducible win is a finding.
- Control for the mechanism: run the same burst against a non-limited endpoint. If that also produces duplicates, your harness is duplicating requests, not the target.
- Measure and report the timing distribution (min/median/max spread), not just "parallel". It is what distinguishes a real window from a proxy artefact.
- For multi-principal races, register both principals and pass the persona into the burst so cookies and CSRF tokens are correct for each stream.
- Stop when the invariant holds across three bursts. A negative on a properly synchronized burst is decisive for that endpoint; do not grind variants.

## Evidence to file

- Serial control exchange IDs: request 1 success, request 2 rejection, with the exact error text.
- Burst exchange IDs and the concurrency/protocol used, plus the timing spread.
- The authoritative read after the burst: the count, the balance, the seat list, the two rows with their timestamps.
- The invariant as a number: `1 coupon, 5 redemptions`, `balance -40 from a 50 balance`, `6 seats on a 5-seat plan`.
- A minimal two-request reproduction if rung 3 succeeded; triage will re-run that, not your 30-request burst.
- For deferred collisions: both write timestamps, the batch window, and the reconciled output.

## Dead ends

- Naive async loops, thread pools, or `for` loops with `aiohttp`: network jitter dominates and the window is missed. If you are not synchronizing the last byte, you are not racing.
- Racing a single atomic statement (`UPDATE ... WHERE balance >= ?`) or a unique index: the database wins. One burst, then stop.
- Racing a hosted checkout, a payment processor's own API, or a third-party SaaS: out of your control and usually out of scope.
- Racing static assets or CDN-cached responses: nothing to corrupt.
- Twenty requests against an endpoint with no limit: you have proven a missing limit, not a race, and the severity will not survive review.
- Treating a `429` as a negative: a `429` on some streams and `200` on others is exactly the signal you want.
- Re-running the same burst fifty times hoping for a different result. If three synchronized bursts fail, the window is not there.

## Chain opportunities

- `race_condition` — a proven double effect; chains into `business_logic` financial impact, refund fraud, and inventory abuse.
- `auth_state_race` — a session or flag written non-atomically; chains into `account_takeover` (2FA bypass, email takeover) and `authentication_jwt`.
- `partial_object` — a half-constructed record; chains into `idor` (claim the object before its owner is bound) and privilege escalation.
- `throttle_bypass` — edge counter overrun; chains into `mfa_bypass` and credential stuffing, but only report the bypass, not a brute-force campaign.
- `deferred_inconsistency` — batch-level duplication; chains into billing disputes and `information_disclosure` when the duplicate record crosses tenants.

Record the primitive with the endpoint, the invariant, and the observed count. The chain engine needs the number, not the narrative.
