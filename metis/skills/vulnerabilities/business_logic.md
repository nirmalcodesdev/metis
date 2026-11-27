---
name: business-logic
description: Business logic testing for workflow bypass, state machine manipulation, domain invariant violations, and financial logic abuse
class: business_logic
recipe: business_logic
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
# Business Logic Flaws Specialist Playbook

Business logic vulnerabilities exploit intended functionality to violate core domain invariants: moving money without paying, exceeding quotas, retaining revoked privileges, skipping verification gates, or breaking multi-step state machines. Unlike traditional injection flaws, business logic flaws cannot be identified by static syntax scanners; they require formulating a cognitive model of the application's domain, deducing invariants, and executing state-transition attacks.

As an autonomous penetration testing agent, your objective is to discover, prove with durable state-change evidence, and report high-impact business logic flaws that carry critical or high business risk on modern bug bounty platforms (HackerOne, Bugcrowd, YesWeHack).

---

## Core Rules for the Agent

1. **Formulate Invariants Before Fuzzing**:
   Never spray generic payloads at business endpoints. Before sending test requests, identify the **Domain Archetype** (E-Commerce, Fintech, B2B SaaS, Healthcare, Developer Platform) and write down the domain invariants that MUST hold true (e.g. `sum(payments) == order_total`, `balance >= 0`, `user.license_count <= max_seats`).
2. **Prove Durable State Change in Authoritative Sinks**:
   A modified HTTP response status (e.g. `200 OK` on a tampered request) is NOT proof of a business logic vulnerability. You MUST prove that the invalid state was **persisted** in the authoritative database or ledger:
   - Query the user profile, balance, order status, or invoice API.
   - Prove that goods/credits were granted, steps were skipped, or restrictions were bypassed.
3. **Always Run Control Runs (Serial vs Tampered)**:
   For every proposed flaw, demonstrate:
   - **Control Baseline**: The normal, valid sequence executed legitimately.
   - **Tampered Attack**: The sequence with skipped steps, modified amounts, or concurrent bursts producing an unauthorized state.
4. **Zero Destructive Actions**:
   Do not drain production balances, corrupt shared infrastructure, or lock out real users. Always use registered test personas (`user_a`, `user_b`).
5. **Capture Caido HTTP Exchange IDs**:
   Attach the Caido `request_id`s for the baseline and all attack exchanges in `http_exchange_ids` when filing `create_vulnerability_report`.

---

## 1. The Domain Archetype & Invariant Extraction Matrix

Before testing, identify the application archetype and derive the corresponding testable invariants:

| Domain Archetype | High-Value Business Entities | Primary Business Invariants | Typical Flaw Vectors |
| :--- | :--- | :--- | :--- |
| **E-Commerce / Retail** | Cart, Coupon, Order, Shipment, Return, Wallet | `final_price >= 0`; `item_count > 0`; `coupon_uses_per_user <= 1`; `refund <= paid_amount` | Price tampering, negative quantities, discount stacking, step skipping, return without return |
| **Fintech / Banking / Crypto** | Account, Transfer, Ledger, Exchange Rate, Withdrawal | `account_balance >= 0`; `source_debit == dest_credit`; `currency_conversion_rate == live_rate` | Roundoff arbitrage, double spending, fee evasion, overdraft bypass, currency toggling |
| **Multi-Tenant B2B SaaS** | Organization, Workspace, Member, Subscription, Seat | `active_seats <= purchased_seats`; `tenant_A_data ∩ tenant_B_data == ∅`; `tier_features_locked` | Seat over-allocation, downgrade feature retention, role retention after demotion |
| **Developer / Cloud Platform** | API Key, Project, Build Pipeline, Webhook, Storage Quota | `storage_used <= storage_quota`; `api_calls <= plan_rate_limit`; `private_repo_locked` | Quota exhaustion bypass, webhook SSRF loop, unpaid compute provisioning |
| **Identity & Access / Auth** | Registration, MFA Token, Invite Link, Password Reset | `single_use_token_consumed_exactly_once`; `mfa_verified == true_before_session_mint` | Step skipping in onboarding, token replay, OTP rate limit evasion, invite link re-use |

> **This table is the *domain* view. `workflow/invariants` is the *probe* view** — one row per
> invariant, each with the request to send, the state to re-read, and the control that proves the
> endpoint works. Where they disagree, the table wins: it is dated and carries a source per row.
> This matrix is here to help you pick which domain you are looking at, not to define the payload.

### The invariants this matrix is missing (and they are where the money is)

The rows above are all *synchronous*: check a state, break it, read the state back. Four families are
invisible to that shape because the check and the effect are separated in time. They are in
`workflow/invariants` (`renewal_recheck`, `idempotency`, `approval_required`) and in the `where`
rows of this recipe, but worth naming here because agents skip them:

| Invariant | Why the synchronous probe misses it | The probe that catches it |
|---|---|---|
| `settled_amount == quoted_amount` | The quote is validated; the settlement job re-derives from mutable state later | Quote, change plan/quantity/coupon, then read the settlement record after the cycle |
| `discount_valid_at_each_invoice` | A coupon is validated at the first invoice only | Apply the discount, let it renew, inspect the next invoice |
| `proration == contract_delta` | Proration is computed at render time, not at settlement | Change the plan twice inside one billing cycle |
| `replayed_idempotency_key == one_effect` | The key is checked; the body is not bound to it | Same idempotency key, two different bodies |
| `refund_window_enforced_at_refund` | The window is checked when rendering the UI, not when issuing the refund | Refund after the window closes, via the API |
| `actor != approver` | The approval is recorded at creation time | Self-approve, then replay the approval step |

> **Numbers discipline.** Every probe above uses numbers and objects the agent owns, on its own test
> account, once. A violation is proven by re-reading authoritative state — a ledger row, an invoice
> total, a `redeemed_at` — never by a status code. `200` with an unchanged balance is the normal
> case; `200` with a changed one is the finding.

---

## 2. Autonomous Testing Methodology & Workflow Execution

### Step 1: Multi-Step Workflow Mapping & State Registration
Whenever encountering a multi-stage flow (e.g. Checkout: Cart $\rightarrow$ Shipping $\rightarrow$ Payment $\rightarrow$ Confirmation):
1. Navigate the flow in `agent_browser` or trace requests in Caido (`list_requests`, `view_request`).
2. Log each transition state using `record_workflow_state`:
   ```python
   record_workflow_state(
       workflow_name="checkout_flow",
       step_index=1,
       step_name="set_shipping",
       endpoint="/api/v1/checkout/shipping",
       method="POST",
       required_params={"address_id": "addr_123", "shipping_method": "standard"}
   )
   ```
3. Record subsequent states (Payment, Review, Finalize).
4. Review the full state graph with `list_workflow_states(workflow_name="checkout_flow")`.

### Step 2: Step-Skipping & Out-of-Order Execution
Test whether intermediate validation gates are enforced by backend state controllers:
1. **Omit Intermediate Payment/Review**:
   - Replay the final `/api/v1/checkout/finalize` or `/order/confirm` request directly after `/cart/add`, completely omitting `/payment/process`.
   - If the endpoint accepts the call and transitions the order to `Paid` or `Processing`, step skipping is confirmed.
2. **Replay Prior Steps Post-Validation (State Tampering Window)**:
   - Advance workflow through step 2 (discount verification) and step 3 (quote lock).
   - Before step 4 (payment capture), replay step 1 (`/cart/add` or `/cart/modify`) to add high-value items or remove restrictions.
   - Send step 4 to confirm whether the server captured the initial discounted quote while fulfilling the expanded order.

### Step 3: Numerical, Currency & Financial Invariant Probing
On all endpoints handling prices, quantities, balances, discounts, or limits:
1. **Negative Numbers & Zero-Price Tampering**:
   - Test negative quantities: `{"product_id": 101, "quantity": -1}` alongside `{"product_id": 102, "quantity": 2}`. If total price decreases while fulfilling both items, report critical logic flaw.
   - Test zero values: `{"amount": 0.00}`, `{"price": 0}`, `{"tax": 0}`.
2. **Floating-Point Rounding & Division Arbitrage**:
   - Send micro-transactions (e.g. `$0.001` or fractional shares) to test whether round-down truncations yield free credits or zero-fee transfers.
   - Test high-precision floating point edge cases: e.g. amounts exceeding JavaScript `Number.MAX_SAFE_INTEGER` (`9007199254740991`) causing integer truncation or sign reversal.
3. **Cross-Currency Arbitrage & Currency Switching**:
   - Initialize order in low-value currency (e.g. JPY, IDR), capture quote, and switch currency parameter to USD/EUR during payment submission.
   - Test refunding multi-item orders in alternate currencies where exchange rate differences generate positive arbitrage.
4. **Discount & Coupon Stacking / Limit Resets**:
   - Apply multiple distinct coupons sequentially or concurrently (`send_race_burst`).
   - Remove items after discount calculation to keep flat discount amount applied to lower cart subtotal.

### Step 4: Concurrency & TOCTOU Race Condition Bursts
Where state invariants rely on "check-then-act" sequences (e.g. checking coupon validity, checking balance, checking promo quota):
1. Load the state-changing request ID from Caido.
2. Call `send_race_burst`:
   ```python
   send_race_burst(
       request_id="<caido_request_id>",
       concurrency=20,
       protocol="h2",
       expected_max_successes=1
   )
   ```
3. Evaluate responses:
   - If multiple requests return `200 OK` or `201 Created` for an action that should strictly succeed once (e.g. coupon redemption, gift card apply, balance transfer), a concurrency logic flaw exists.
   - Re-query the resource to confirm that credits were duplicated or limits were exceeded.

### Step 5: Mass Assignment & Feature Flag Inversion
Modern web frameworks often bind JSON request bodies directly to internal database models:
1. Inject privileged parameters on profile updates, signup, and checkout endpoints via custom scripts or `repeat_request`.
2. Inject domain-specific business flags:
   - `{"tier": "enterprise", "plan": "unlimited", "is_trial": false}`
   - `{"discount_percent": 100, "status": "approved", "verified": true}`
   - `{"credits": 999999, "max_seats": 500}`
3. Use JSON schema tampering (array-wrap `{"quantity": [1]}`, `null`, or NoSQL operators) via custom scripts or `repeat_request` to bypass validation.

### Step 6: Multi-Tenant Workspace & Role Bleed
Test whether business actions can be executed across organization boundaries:
1. Register `user_a` (Tenant A) and `user_b` (Tenant B) in Metis principal vault.
2. Record tenant entities using `record_principal_entity(principal_name="user_a", entity_type="workspace", entity_id="ws_aaa")`.
3. Use `replay_across_principals(request_id=..., owner_principal="user_a", attacker_principal="user_b", substitute_entities=True)` on business actions (e.g. invite member, change billing settings, export data) to confirm tenant isolation.

---

## 3. Defense Evasion & Gateway Bypasses

When API gateways or WAFs reject tampered business payloads:
1. **Zonal Transmutation**:
   - If `application/json` enforces strict validation, transmute to `application/x-www-form-urlencoded` or `multipart/form-data` via `repeat_request(request_id, modifications={"transmute_zone": "multipart"})`.
2. **HTTP Verb Tunneling**:
   - If `PUT /api/orders/101` is blocked, test `POST /api/orders/101` with header `X-HTTP-Method-Override: PUT` or `?_method=PUT`.
3. **HTTP Parameter Pollution (HPP)**:
   - Test HTTP parameter pollution via custom scripts or `repeat_request` to test whether backend ORM binders take the attacker's value over sanitized gateway values.
4. **Schema Oracle Auto-Repair**:
   - When receiving `400 Bad Request` or `422 Unprocessable Entity` on custom/tampered requests, invoke `adapt_400_request(request_id)` to auto-parse backend validation errors and repair required fields.

---

## 4. Verification Checklist Before Reporting

Before calling `create_vulnerability_report`, ensure your proof meets the highest evidentiary standard for bug bounty platforms:

- [ ] **Authoritative Persistence Proof**: Document the exact database/ledger state query showing the invariant was broken (not just the HTTP 200 response).
- [ ] **Exact Financial / Operational Loss**: Clearly calculate the financial impact (e.g. "Purchased $500 item for $0.00", "Redeemed single-use $20 gift card 8 times for $160 credit").
- [ ] **Control vs Attack Traces**: Provide the full HTTP request/response traces for both legitimate baseline and tampered attack.
- [ ] **HTTP Exchange IDs**: Attach all relevant Caido `http_exchange_ids=[...]`.
- [ ] **Reproducibility**: Ensure the step sequence is completely deterministic and reproducible by a human triage team.
- [ ] **CWE Tagging**:
  - Business Logic Flaws: Set `cwe="CWE-840"`.
  - Workflow Bypass / Improper Enforcement of Behavioral Workflow: Set `cwe="CWE-841"`.
  - Concurrent Execution using Shared Resource (Race Condition): Set `cwe="CWE-362"`.
