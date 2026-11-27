---
name: race-conditions
description: Race condition testing for TOCTOU flaws, concurrent state manipulation, HTTP/2 single-packet attacks, and double-spending
class: race_conditions
recipe: race_conditions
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
# Race Conditions & Concurrency Specialist Playbook

Race conditions occur when an application processes multiple concurrent requests against shared, non-atomic resources—creating a Time-Of-Check to Time-Of-Use (TOCTOU) window. In web applications and cloud architectures, race conditions frequently enable high-severity financial fraud, authorization bypasses, rate-limit circumvention, and duplicate asset consumption (such as double-spending gift cards, redeeming single-use promo codes dozens of times, or bypassing transfer quotas).

As an autonomous penetration testing agent, your objective is to identify potential concurrency windows, synchronize parallel requests with sub-millisecond precision using HTTP/2 single-packet attacks, prove durable invariant violations, and file mathematically indisputable bug bounty reports.

---

## Core Rules for the Agent

1. **Always Use Synchronized Packet Delivery (Never Naive Loops)**:
   Naive sequential HTTP requests or uncoordinated async loops cannot exploit sub-millisecond race windows due to network jitter and TCP latency. You MUST use Metis's `send_race_burst`:
   - Over **HTTP/2 (`protocol="h2"`)**: Multiplexes 20–30 streams over a single TLS connection and synchronizes final completion frames inside a single TCP segment (0ms jitter).
   - Over **HTTP/1.1 (`protocol="http1"`)**: Uses last-byte synchronization with connection pre-warming and `asyncio.Barrier`.
2. **Execute Control Runs First (Serial vs Concurrent)** — this is a GATE, not advice:
   Before reporting a race condition, you MUST establish a baseline:
   - **Serial Test**: Send 2 sequential requests and verify the second FAILS (e.g. `400 Coupon Already Used`, `403 Quota Exceeded`, or an explicit business error).
   - **Race Burst Test**: Send 15–30 synchronized requests and prove multiple succeed on the same object.

   > **If both serial requests succeed, STOP and re-label: this is `business_logic`, not a race.**
   > A missing limit and a broken limit look identical in a burst and completely different serially.
   > Grinding a burst on an endpoint with no limit produces a finding whose severity you cannot
   > defend, and reviewers close it. `race/windows` encodes this as row `serial-control-first`, which
   > is why the recipe's `matrix` stage runs before any burst. Run the serial pair first, every time.
   >
   > **Match the mechanism to the protocol.** `single-packet-h2` (pre-send frames without END_STREAM,
   > wait ~100 ms, release together with TCP_NODELAY off) is the first thing to try on HTTP/2 — it is
   > the technique that turned a two-hour failure into a 30-second success. `last-byte-sync` is the
   > HTTP/1.1 equivalent. A 20-connection multi-socket burst is the fallback when neither applies; do
   > not reach for it first, because it is the least synchronized of the three.
3. **Prove Durable State Invariant Violation**:
   Multiple `200 OK` responses are a strong signal, but true proof requires showing that the authoritative state (database ledger, user balance, inventory, seat count) was corrupted:
   - Query the resource after the burst, from a **fresh** request — not the burst's own responses.
   - Prove the user received $200 from a single $50 gift card, or 5 enterprise seats from a 1-seat license.
   - Read the number that settles it: a `redeemed_at` count, a ledger sum, a `seat_count`. "Two `200`s"
     is a signal; "two rows in the redemption table" is the finding.
4. **Capture Caido HTTP Exchange IDs**:
   Attach the Caido request IDs for the control run and the winning race requests in `http_exchange_ids`.

---

## 1. High-Payout Bug Bounty Race Windows

Focus your testing on business transactions that involve check-then-act operations on finite or single-use assets:

| Attack Vector | Vulnerable Transaction Flow | Expected Single-Threaded Rule | Exploited Race State |
| :--- | :--- | :--- | :--- |
| **Coupon / Promo Replay** | POST `/api/cart/apply-coupon` | Single-use per account | Coupon applied 5–10 times; order total drops to $0.00 |
| **Gift Card / Voucher Double Spend** | POST `/api/wallet/redeem-voucher` | Redeem balance once | Balance credited multiple times before voucher marked redeemed |
| **Balance Transfer Overdraft** | POST `/api/transfers/send` | Sender balance $\ge$ transfer amount | Transfer executed concurrently from 2 sessions; balance drops negative |
| **Single-Use Invite Links** | POST `/api/teams/join?token=XYZ` | Token invalidated after 1 use | 10 accounts join workspace with the same single-use invitation |
| **Rate Limit / OTP Brute Force** | POST `/api/auth/verify-mfa` | Rate limited to 5 attempts | Burst of 30 attempts bypasses edge rate limiting before counter commits |
| **Multi-Tenant Seat Allocation** | POST `/api/workspace/members/invite`| Capped at plan seat limit (e.g. 5) | Burst of 15 invitations accepted before seat count checks clamp down |

---

## 2. Autonomous Testing Methodology & Tool Orchestration

### Step 1: Baseline Request Capture & Serial Verification
1. Identify a state-changing transaction in Caido (`list_requests`, `view_request`).
2. Run a serial control test:
   - Send Request 1: Observe success (`200 OK`, coupon applied or credit claimed).
   - Send Request 2 immediately after: Observe rejection (`400 Bad Request` or `409 Conflict`).
   - If Request 2 succeeds serially, the issue is a simple business logic flaw (lack of one-time constraint), not a race condition.
   - If Request 2 is rejected, a potential TOCTOU window exists.

### Step 2: Synchronized HTTP/2 Single-Packet Burst via `send_race_burst`
Use Metis's built-in barrier-synchronized race executor:
1. Call `send_race_burst`:
   ```python
   send_race_burst(
       request_id="<caido_request_id>",
       concurrency=20,
       protocol="h2",
       expected_max_successes=1
   )
   ```
2. **How `send_race_burst` Operates**:
   - Establishes a multiplexed HTTP/2 TLS session to the origin.
   - Pre-warms the connection by transmitting headers and partial frame data.
   - Holds the final frame on all 20 streams until synchronized by an internal barrier.
   - Flushes all final frames simultaneously in a single TCP packet using `TCP_NODELAY`.
   - All 20 requests arrive at the application thread pool in the same microsecond clock tick.
3. **Writing Custom Async Race Scripts in `/workspace`**:
   For complex multi-step concurrency logic (e.g. initiating transfer while concurrently revoking API keys, or streaming file uploads during validation), write an asynchronous Python script using `httpx.AsyncClient(http2=True)` with `asyncio.gather()` to coordinate requests with sub-millisecond precision.

### Step 3: Multi-Session & Principal Overlay Racing
For race conditions between competing principals (e.g. User A transferring balance while User B withdraws, or racing seat allocations):
1. Register both principals in the vault (`register_principal`).
2. Pass the principal persona into `send_race_burst(..., principal="user_b")` to overlay origin-scoped authentication headers and cookies onto the synchronized burst.

### Step 4: Multi-Step TOCTOU Workflow Racing
When race windows span across multiple steps (e.g. Step 1: `/checkout/prepare` $\rightarrow$ Step 2: `/checkout/apply_discount` $\rightarrow$ Step 3: `/checkout/commit`):
1. Record each workflow step using `record_workflow_state`.
2. Fire `send_race_burst` against Step 2 simultaneously while Step 3 is committing.
3. Review transition anomalies with `list_workflow_states`.

### Step 5: Post-Burst State Verification
1. Parse the output of `send_race_burst`:
   - Note total successful `2xx` responses vs rejected `4xx` responses.
   - If `successful_responses > expected_max_successes`, a race condition occurred.
2. Query the authoritative state:
   - Check the cart total, wallet balance, membership list, or database records.
   - Prove that multiple redemptions or transfers were recorded in the backend database.
3. Record the primitive using `record_primitive(primitive_type="race_condition", value=operation_name, source_surface=route, description="Concurrent state transition race window confirmed via synchronized burst")`.

---

## 3. Defense Evasion & Environment Optimization

1. **Overcoming Cloudflare / Edge Rate Limiters**:
   - Edge rate limiters often track IP-level request frequency across seconds. By releasing all requests in a single HTTP/2 TCP packet, the entire burst arrives before edge rate-counter synchronization fires.
2. **Connection Pre-Warming**:
   - `send_race_burst` automatically performs TLS handshake and initial HTTP/2 settings frame exchanges prior to releasing payloads, preventing connection latency from staggering arrivals.
3. **Database Lock Granularity**:
   - If row-level locks or pessimistic locks (`SELECT ... FOR UPDATE`) are missing, or if transactions use `READ COMMITTED` isolation, concurrent read-modify-write operations consistently succeed.

---

## 4. Verification Checklist Before Reporting

Before calling `create_vulnerability_report`, ensure your proof meets the highest evidentiary standard for bug bounty platforms:

- [ ] **Dual Evidence (Serial Control vs Concurrent Burst)**:
  - Prove that serial requests properly reject reuse.
  - Prove that `send_race_burst` produced multiple successful executions.
- [ ] **Authoritative State Proof**:
  - Show the final balance, invoice, or seat count reflecting multiple executions.
- [ ] **HTTP Exchange IDs**:
  - Attach the Caido request IDs for the burst exchanges (`http_exchange_ids=[...]`).
- [ ] **Business Risk & Financial Impact**:
  - State the financial or operational exposure (e.g. "Allows infinite coupon reuse, draining promotional budget", "Allows negative balance overdraft").
- [ ] **CWE Tagging**:
  - Concurrent Execution using Shared Resource: Set `cwe="CWE-362"`.
  - Improper Control of Generation of Code / Limit Bypass: Set `cwe="CWE-799"`.
