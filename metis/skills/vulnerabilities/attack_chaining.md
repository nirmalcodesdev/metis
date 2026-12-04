---
name: attack_chaining
description: Valuing low-severity primitives and proving composed impact end-to-end, with the acquisition and authority hops demonstrated
class: attack_chaining
class_registry: false
tier: methodology
display_name: Attack Chaining (Multi-Primitive Exploit Synthesis)
note: Not a vulnerability class — the engine owns chaining (capability lattice + hop library + plan_attack_objective). This file is reference material.
---
# Multi-Step Attack Chaining

## When this applies

- You hold two or more low or medium primitives that are individually informational: a leaked identifier, an open redirect, a CORS reflection, a file-read path, an SSRF that only reaches an allowlisted host.
- You hold a sink with no acquisition path (an IDOR on a UUID you cannot guess) or an acquisition path with no sink (a public directory that leaks IDs).
- A low-impact action changes how another system trusts you: a subdomain you control, an email you can receive, a webhook you can point, a tenant you can create.
- One component's output is another component's input: an export consumed by an importer, a JWT minted by one service and accepted by another, a file written by an upload and read by a renderer.
- A program has already closed one of your findings as "low" and the impact only appears when it is combined with something else.

## Mature-program reality

Most "chain" reports fail for one of three reasons, and none of them is the engine:

1. **The hops are speculative.** "Open redirect could be used to bypass SSRF allowlist" without an SSRF sink is a hypothesis. Triagers close it in one line. Every hop must be executed, not described.
2. **The acquisition story is missing.** An IDOR on an unguessable UUID is not high until you show how the attacker gets the UUID. The leak is a separate, provable hop; without it the severity is capped at the object-level check.
3. **It is one bug with extra steps.** If fixing the first hop removes the impact, the program will treat it as one finding and pay once. That is fine, but do not present it as a chain and expect chain severity.

What a mature program *does* pay for is a composed impact that crosses a trust boundary the program cares about: tenant → tenant, user → admin, staging → production, external → internal, read → write, or a low-value action repeated into a financial loss. The chain is worth exactly its terminal impact, discounted by how much of it you actually executed.

## Fingerprint first

Do not start from the primitives. Start from the terminal impact and work backwards.

1. **Name the terminal impact and its owner.** "Read another tenant's invoices", "assume the production AWS role", "send mail as the target domain", "execute code on the API host". Each has an owning system whose log will be your evidence. If you cannot name the owner, you do not yet have a target.
2. **Find the bottleneck.** For that impact, which hop is missing: *acquisition* (you need an ID or secret you cannot get), *authority* (you can reach the action but not with the right principal), *execution* (you can invoke it but the parser rejects the payload), or *persistence* (it works once but does not stick)? The bottleneck sets the next probe, and usually it is acquisition.
3. **Value each primitive before composing.** Reach × authority × repeatability × detectability. A primitive that reaches an internal admin panel with the victim's cookie is worth more than one that reaches a public health endpoint with no session, even if both are "SSRF".

## Test ladder

**Rung 1 — prove the terminal sink alone.** Execute the last hop directly, with a legitimate principal and legitimate inputs, and record the effect. Oracle: the target system's record. Proves the sink exists and gives you the evidence format the final report needs. If the sink does not work even with full authority, the chain has no destination; stop.

**Rung 2 — prove the acquisition hop.** Show that an unprivileged attacker can obtain the identifier, secret, or position the sink needs: enumerate the public directory, read the export, receive the email, register the lookalike tenant. Oracle: the value obtained by an account that should not have it. Proves the "unguessable" defence is gone. Without this rung, an IDOR stays medium.

**Rung 3 — prove the authority transfer.** The critical, most-often-skipped hop: does the context from hop 1 survive into hop 2? A cookie set on `a.example.com` does not automatically travel to `api.example.com`; a token minted for service A is not accepted by B unless audience validation is broken; an SSRF's internal response is not visible to you unless it is reflected. Oracle: the second hop executes *with the first hop's authority*, not with yours. Proves the chain is connected rather than adjacent.

**Rung 4 — compose with no manual steps.** Run the sequence end to end with only the primitives, no hand-editing between hops. `execute_attack_chain(chain_id=..., dry_run=True)` first to inspect the resolved templates and variable bindings, then execute. Oracle: the terminal effect appears without you pasting a token or an ID by hand. Proves reproducibility. If a human must intervene, the chain is not yet automated and triage will struggle to reproduce it.

**Rung 5 — negative control.** Remove one hop and re-run. Oracle: the terminal impact disappears. Proves the hop is load-bearing rather than decorative. If the impact survives without a hop, that hop is not part of the chain and should not be in the report.

**Rung 6 — one-bug test.** Ask: if the first hop were fixed, would the impact remain? If no, you have one vulnerability with a narrative. Report it as that vulnerability, at the severity of its terminal impact, and do not inflate the hop count. If yes, you have a genuine composition and each independent fix matters.

**Rung 7 — cross the boundary that pays.** Prefer chains that move between trust domains over chains that stay inside one: staging credentials accepted in production, a tenant-A token accepted by tenant B, a support-role session reaching an admin action, an external webhook reaching an internal service. Oracle: the receiving system's own authorization decision, not the sending system's. Proves the boundary, which is what the program is actually buying.

**Rung 8 — amplify with the target's own features.** Once a primitive gives you a small effect, use the product to multiply it: an export that includes all tenants, an email tool that sends to arbitrary recipients, a webhook that retries, a batch endpoint that accepts an array. Oracle: the multiplied effect in the target's records. Proves impact at scale without you building an external exploit.

## Primitive valuation

| Primitive | What it is worth | What it still needs |
|---|---|---|
| `leaked_uuid` / `leaked_id` | Turns an unguessable IDOR into a real one | An object endpoint that accepts it, and a principal pair |
| `open_redirect` | A hop that defeats allowlists and redirect-URI checks | A sink that follows redirects, or an OAuth client that trusts the domain |
| `ssrf_reach` | Internal network position | A service worth reading, or metadata with header control |
| `ssrf_header_control` | Cloud identity, not just reach | A metadata endpoint that needs a header or method |
| `file_read` | Source, config, secrets | A secret that unlocks a second system |
| `stored_xss` | Same-origin script execution | A victim with a session, or a privileged page it can call |
| `cors_reflection` | Authenticated cross-origin reads | `Allow-Credentials: true` and a victim who visits your page |
| `subdomain_takeover` | A trusted origin | Cookie scope, OAuth redirect, or CSP trust to convert it |
| `cloud_iam_credential` | The cloud account | Permissions worth using, and a non-destructive proof |
| `jwt_signing_secret` | Any identity the issuer can mint | A claim shape the target accepts |
| `webhook_destination` | A stored request into an internal network | An event that fires, and a redirect or parser gap |
| `agent_confused_deputy` | The agent's credential | A tool whose action the user cannot perform directly |

If a primitive is not in this table, value it the same way: what does it reach, with whose authority, how often, and who notices.

## Verification discipline

- Every hop gets its own exchange IDs and its own control. A chain report without per-hop evidence reads as speculation.
- The terminal impact is proven in the owning system, not inferred from the last HTTP response.
- The acquisition hop is proven from an account that should not have the value. "I knew the UUID" is not acquisition.
- The authority hop is proven by showing the second action executed under the first hop's identity, not yours.
- Severity is the terminal impact; credit is only the hops you executed. Do not claim a hop you did not run.
- Use `replay_across_principals` for the principal-boundary hops so cookies, CSRF tokens, and tenant headers are correct.
- Run the whole chain three times. A chain that works once is a timing artefact or a cache.
- If a hop is out of scope (a third-party SaaS, a production customer), stop at the boundary and report the reachable impact, not the imagined one.

## Evidence to file

- A one-line impact statement naming the terminal system and the data or action gained.
- A hop table: primitive, request, exchange ID, oracle, and the control that proves it.
- The acquisition proof: the request that returned the identifier, and the account that made it.
- The authority proof: the second hop's request carrying the first hop's cookie, token, or session.
- The terminal record: the row, the message, the object, the log line, with a timestamp.
- The negative control: the same chain with one hop removed, and the absence of impact.
- The one-bug verdict: whether fixing hop 1 removes the impact, stated explicitly.

## Dead ends

- "Open redirect → SSRF" with no SSRF sink, or "SSRF → RCE" with no internal service: two hypotheses stapled together.
- "IDOR on a UUID" with no leak and no enumeration: medium at best, and triagers know it.
- Chaining two informational findings (version banner + directory listing) into a "critical": no terminal impact.
- Self-XSS plus a "victim visits a page" assumption: the victim step is the finding, and it is usually missing.
- A staging-only chain presented as production impact: different trust domain, usually out of scope.
- Counting hops as severity. Three hops that end at "read your own data" are worth less than one hop that ends at another tenant's.
- Re-describing the engine's canonical recipes instead of executing them. A blueprint is not a PoC.
- A chain that requires the victim to be an administrator, logged in, on a specific page, at a specific time: state the preconditions or the severity collapses in triage.

## Chain opportunities

The primitives worth recording, and what each composes into:

- **Acquisition → object access.** `leaked_uuid` + `idor` → cross-tenant read. Record both; the leak alone is informational.
- **Redirect → trust bypass.** `open_redirect` + `ssrf_reach` or `oauth_redirect_trust` → metadata access or code theft. The redirect must be on the allowlisted domain.
- **Read → impersonation.** `file_read` or `debug_credential` + `jwt_signing_secret` → forged admin session. Prove the forged token is accepted, not just minted.
- **Origin → trust.** `subdomain_takeover` + `cookie_scope_exposure` or `csp_script_trust` → account takeover or script injection on the main origin.
- **Agent → infrastructure.** `agent_confused_deputy` + `tool_argument_injection` → SSRF, file read, or command execution under the agent's credential.
- **Small effect → scale.** Any write primitive + a batch or export endpoint → mass impact. The amplifier is a separate hop and needs its own proof.

Call `synthesize_attack_chains` to generate candidates, but treat its output as a hypothesis list. `plan_attack_objective` sets the terminal goal; `execute_attack_chain` proves it. Only the executed chain goes into `create_vulnerability_report`, and only the hops you ran go into the evidence.
