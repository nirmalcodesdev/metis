---
name: business-logic
description: Business-logic testing for multi-step state machines, quote-vs-settlement drift, idempotency abuse, and entitlement retention
class: business_logic
tier: core
display_name: Business Logic Flaws (Workflow Bypass, State Invariant Violations, Race Conditions)
cwe:
- 840
- 841
- 362
- 799
- 670
keywords:
- business logic
- workflow bypass
- domain invariant
- race condition
- state manipulation
- double spending
- price tampering
- step skipping
- coupon reuse
closure: multi-step workflows replayed with skipped, reordered, and tampered states and finite-resource actions raced without violating stated invariants, or the invariant check is named
---
# Business Logic Flaws (Workflow Bypass, State Invariant Violations)

## When this applies

- A stateful flow keeps a server-side object between steps: cart → quote → pay → fulfil, trial → convert, draft → submit → approve → pay, invite → accept → seat.
- Money-like values exist anywhere: price, credit, seat, quota, invoice, refund, coupon, referral, storage, API-call count, rate budget.
- The same object is reachable through two channels: `/v1` and `/v2`, REST and GraphQL, web and mobile build, customer and partner/admin API.
- Plan, role, or entitlement changes happen inside a billing period, or cancellation/downgrade/suspension exists as a state.
- An asynchronous job (invoice generation, renewal, reconciliation, webhook, export) re-reads state that was written earlier.
- The UI shows a total, a remaining allowance, or a "you cannot do this yet" gate that the API does not obviously enforce.

## Mature-program reality

Client-supplied `price`, negative `quantity`, `discount=100`, coupon stacking on a hosted checkout, and `is_admin` on public signup are fixed on any program worth testing. A mature target derives price server-side and redeems coupons atomically. The remaining money is in the places where the check and the effect are separated in time or in channel:

1. **Quote/settlement divergence.** The quote endpoint validates and signs; the settlement job re-derives from mutable rows (plan, quantity, address, tax region, coupon) at capture or at renewal. You cannot see the bug in the request you are holding; you see it in the second read.
2. **Idempotency key not bound to the body.** Retrying with the same `Idempotency-Key` and a different amount, recipient, or currency either replays the first response or creates a second effect. Stripe hashes key→params; most in-house implementations bind key→row only.
3. **Entitlement cached at session mint.** Downgrade, role removal, or licence revocation updates the database but not the already-issued JWT, session, or feature flag. The check becomes "does this session say `pro`?" instead of "does this user have `pro` now?".
4. **Pending-state accounting.** Seats, invites, refunds, and holds are counted only when accepted, so N pending objects exceed the cap, or the cap is checked at create against a count that has since changed.
5. **Approval identity.** Maker/checker is enforced in the UI route, not the API; the approver can be the creator through a second role, a replayed approval, or an amount changed after approval.
6. **Refund arithmetic.** Each partial refund is computed against the original total instead of the remaining balance; shipping/tax refunded twice; refund to store credit followed by withdrawal.
7. **Version and channel skew.** `/v2` fixes the check, `/v1` and the shipped mobile build still call the old handler; a GraphQL mutation bypasses the REST guard; a batch endpoint authorizes the first array element only.
8. **Currency and unit confusion.** Quote in minor units (cents) and capture in major units, or a zero-decimal currency (JPY, KRW, VND) treated as two-decimal.
9. **Trial and tenant recycling.** Delete the tenant, recreate it, the trial resets; plus-addressing resets a per-email limit; a re-verified SSO domain inherits old entitlements.

The common shape: one component owns the invariant, a second component owns the effect, and nobody made them agree.

## Fingerprint first

Two harmless requests decide which branch is worth your budget.

1. **Quote → mutate → re-quote.** Create the cheapest order, note the total, change quantity by one, request the quote again. If the total recomputes server-side, price is derived and price tampering is dead. If it stays fixed or is carried inside a signed token, you are in the interesting branch: change something *after* the quote and read the settlement record.
2. **Idempotency key replay.** Send the same key twice with an identical body, then twice with a different body. Identical response on the second pair = the key is replayable. A second effect or a `409` = the key is bound. Then vary one field at a time (`amount`, `recipient`, `currency`) to learn exactly what is hashed.

Fingerprint in passing: the payment processor (`js.stripe.com`, `pk_live`, Chargebee, Recurly, Adyen), the money representation (integer minor units vs float), the API version header (`Stripe-Version`, `/v1/`, `/v2/`), and whether the object exposes a readable `status`/`state`/`settled_at` field. That last field is your oracle for every later rung.

## Test ladder

Ordered cheapest and most decisive first. Each rung states the probe, the oracle, and what it proves.

**Rung 1 — state graph extraction.** Walk the flow in the browser and capture every transition with `list_requests`/`view_request`. Replay each transition directly against an object still in an earlier state. Oracle: the object's `GET`/`status` after the call, never the response code. Proves which gates are enforced server-side. Do this before any payload work; it usually finds one skipped gate for free.

**Rung 2 — out-of-order and replay.** Take the token or ID from step 2 and call step 4 directly. Then call step 1 again after step 3 and re-read step 4. Oracle: state advanced without the intermediate precondition, or the final amount reflects the re-added item while the step-2 discount persists. Proves the server trusts a client-carried stage marker.

**Rung 3 — idempotency body binding.** Same key, different `amount`/`recipient`/`currency`, one change at a time. Oracle: two ledger rows, or a response echoing the first body while the second was charged. Proves replay is keyed on the header, not the request. Then test key scoping: does `user_b`'s key collide with `user_a`'s?

**Rung 4 — settlement re-derivation.** Quote at price P, then change plan, quantity, coupon, or address; wait for the async settle (invoice generation, renewal, capture); read the invoice or ledger. Oracle: `settled_amount != quoted_amount`. Proves the quote is a suggestion. This is the highest-value non-obvious probe in the class: no concurrency, no payload, and it survives every WAF.

**Rung 5 — entitlement after revocation.** Hold a session, downgrade or cancel or remove the role, then use the feature without re-login; then force a token refresh and retry. Oracle: the feature still works with the old session but not the new one, or the reverse. Proves authorization is cached in the session rather than read per request.

**Rung 6 — pending-state caps.** Create N invites, seats, or holds without accepting; accept them; invite one more. Oracle: accepted count exceeds the plan cap, or the N+1th is accepted because the counter only increments on accept. Proves the cap is checked against committed, not reserved, state.

**Rung 7 — refund and credit arithmetic.** Issue two partial refunds that each equal 60% of the original; refund after the window via the API; refund a discounted order at list price; refund to a different destination than the payment. Oracle: sum of refunds > paid, or a positive credit balance after a full refund. Proves refunds are computed per request, not against the remaining balance.

**Rung 8 — approval and role invariants.** Create as A, approve as A through the second role or a replayed approval; change the amount between create and approve; approve an object you no longer own. Oracle: an audit row with `actor == approver`, or the changed amount is what executes. Proves maker/checker lives only in the UI.

**Rung 9 — mass assignment of business fields.** On profile, signup, checkout, and admin-adjacent endpoints, add `tier`, `plan`, `credits`, `max_seats`, `trial_ends_at`, `status`, `verified`, `discount_percent` one at a time. Oracle: the field appears in a subsequent read. Cheap, usually dead on public signup, still alive on partner and internal APIs.

**Rung 10 — numeric edges.** `2^31`, `2^53`, `-0`, `0`, `1e309`, `0.1+0.2`, quantity `0` next to a positive-priced sibling. Oracle: total < 0, a priced basket totalling 0, or a stored value that differs from the displayed one. Low hit rate on mature money paths; run it once and move on.

**Rung 11 — channel and version skew.** Replay the same mutation on `/v1` vs `/v2`, REST vs GraphQL, web vs mobile UA, partner API with the same token. Oracle: one channel enforces the invariant, the other does not. Proves the fix landed in one handler.

Stop rules: if rung 1 shows every gate enforced and rung 4 shows settlement equals quote, stop — this flow is not the one. If the serial control in rung 6 succeeds twice, the cap is simply missing: that is a plain logic flaw, not a race, and belongs in a different report.

## Verification discipline

- Write the invariant as an equation or inequality before testing: `sum(refunds) <= paid`, `settled == quoted`, `active_seats <= purchased`, `actor != approver`. If you cannot, you are not ready to report.
- Baseline and control for every claim: the legitimate flow must satisfy the invariant, the tampered flow must break it, and the same request with the tampered field removed must not.
- Read the authoritative sink, not the response: invoice, ledger row, `redeemed_at`, seat count, `GET` of the object. `200` with unchanged state is the normal case.
- Use one unit: one cheapest item, one seat, one currency unit. Two ledger rows prove a double spend as well as two hundred, and keep you inside the authorization boundary.
- For tenant or role claims, register both principals and use `replay_across_principals`, then show the owner's read after the attacker's write.
- Repeat the tampered sequence three times. A single success is a cache, a race, or a retry — not a logic flaw.
- Distinguish "allowed when it should be denied" from "denied when it should be allowed". Only the first is a security finding; the second is a bug report.

## Evidence to file

- The invariant as an equation and the observed values that violate it.
- Baseline exchange IDs and tampered exchange IDs in `http_exchange_ids`, plus the `GET` that reads the state back.
- The minimal reproducible sequence: endpoint, method, exact body, and the fields that matter. Strip everything else.
- Arithmetic in the report: `quoted 1200, settled 120, delta 1080` beats "price manipulation".
- Entitlement: the same session before and after revocation, plus a fresh login as the control.
- Approval: both principals' identities and the audit row showing `actor == approver`.
- `verify_canary_or_math` when the claim is arithmetic; `verify_boolean_differential` when the claim is allowed-vs-denied.

## Dead ends

- Client-side price, hidden form fields, and JavaScript validation: dead everywhere that matters.
- Negative quantity, `price=0`, `discount=100`, and coupon stacking on a hosted checkout: assume fixed; one probe, then stop.
- `is_admin`/`role` on public signup: dead on mature SaaS. One request on partner/internal APIs, then stop.
- Decimal rounding on a single transaction: micro-gain, usually informational.
- "The endpoint returned 200" with no state change: not a finding.
- A missing rate limit dressed up as business logic: it is a rate-limit finding and often out of scope.
- A logic flaw that "could lead to account takeover" without the takeover actually executed: triagers close it.

## Chain opportunities

Record the primitive, not the story:

- `business_logic_bypass` — a gate that can be skipped; chains into `idor` (act on a foreign object after skipping the ownership check), `mass_assignment` (unlock a field, then write it), and `account_takeover` (skip MFA or email verification).
- `entitlement_retention` — access after downgrade; chains into data exfiltration and `bfla`.
- `quote_mismatch` — settlement drift; chains into financial impact, and into `information_disclosure` when the settled object is an invoice.
- `idempotency_replay` — duplicate effect; chains into `race_conditions` (same window, no concurrency needed) and refund fraud.
- `pending_state_overflow` — cap bypass; chains into resource exhaustion and licence abuse.

Call `synthesize_attack_chains` only after the terminal sink is proven. Before that you are describing a hypothesis, and hypotheses do not get paid.
