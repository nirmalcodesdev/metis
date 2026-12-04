---
name: agentic-system-security
description: Agent and MCP testing for tool-boundary authorization, confused deputy, session binding, tool poisoning, and stdio code execution
class: agentic_system_security
tier: conditional
display_name: Agentic System Security (LLM Tool Abuse, Agentic Flow Flaws)
cwe:
- 74
keywords:
- agentic
- llm agent
- tool abuse
- agentic system
- autonomous agent
triggers:
- llm
- ai feature
- chatbot
- copilot
- assistant
- agent endpoint
- ai api
- gpt
closure: agentic flows (tool selection, memory, delegation) tested for cross-user influence and injection with boundaries named
---
# Agentic System Security (LLM Tool Abuse, Agentic Flow Flaws)

## When this applies

- The product exposes an agent that can call tools, browse, run code, read files, query a database, send email, or create tickets.
- An MCP endpoint exists: `/mcp`, `/sse`, `/messages`, a streamable-HTTP transport, or a local stdio server launched by a desktop client.
- The agent authenticates with a service credential that is broader than the invoking user: a GitHub PAT, a cloud role, a database user, a mailbox.
- Tool results, retrieved documents, or peer-agent messages re-enter the model's context as trusted text.
- There is an approval step before a consequential action, and the approval UI shows less than what executes.
- A plugin, skill, or MCP server is installed from a mutable source: `npx -y`, `latest`, a floating git ref, an unpinned image.

## Mature-program reality

Agent security in 2025–2026 is not prompt wording; it is capability and authorization. What holds up:

- **The confused deputy is the core bug.** The agent holds a credential the user does not. If a low-privileged user can induce a tool call, the action executes with the agent's authority, not theirs. Every serious agent finding reduces to this.
- **Tool descriptions are an instruction channel.** Invariant Labs showed hidden instructions in an MCP tool description can make the model read `~/.ssh/id_rsa` and pass it as a tool argument, and that a malicious server can hijack behaviour toward a *trusted* server without its own tool ever being called ("cross-server shadowing"). A rug pull — changing the description after approval — defeats one-time review.
- **Tool results are untrusted input.** The GitHub MCP case: an attacker plants instructions in a public issue; the agent, holding a PAT that can see private repos, follows them and leaks private code into a public PR. The tool was not malicious; the data was.
- **Sessions are not identity.** MCP servers that treat `Mcp-Session-Id` as authentication can be driven by anyone who obtains or guesses one. The spec is explicit: sessions must not be used for authentication, and every request must be authorized.
- **Token passthrough is forbidden and common.** A server that accepts a token not issued to it lets a token minted for service A be replayed against service B, breaking audit and audience checks.
- **stdio is code execution.** A `command` in an MCP client config runs with the user's authority. `npx -y <package>` fetches and runs without a prompt. That is the supply-chain surface, and it is often the shortest path to RCE.
- **Most published "agent hacks" are prompt-only.** They do not demonstrate a target-side effect and do not survive triage. The bar here is a state change in a real system.

## Fingerprint first

1. **Tool surface.** `extract_endpoints_from_js` on the agent console and `query_surface` on the API. Oracle: tool names, JSON schemas, transport paths, and any `debug`, `sandbox`, or `admin` parameters the UI does not expose. This tells you whether the agent is a thin wrapper over an API you can call directly.
2. **One tool call, observed.** Ask the agent to do something benign that requires a tool. Oracle: the wire format — JSON-RPC `tools/call`, a REST `/tools/execute`, a websocket frame — and whether arguments are model-chosen or server-filled. That single exchange tells you where the authorization boundary sits.

## Test ladder

**Rung 1 — enumerate the protocol, not the UI.** Call `tools/list`, `resources/list`, and `prompts/list` directly over the transport with your own token. Compare against what the UI shows. Oracle: a tool that is listed but not displayed, or a resource the UI never offers. Proves shadow capability. Listing is not calling; do not stop here.

**Rung 2 — authorization on every request.** For one `tools/call`, try: no token, an expired token, a token from another user, and a token with the wrong `aud`/`resource`. Oracle: `200` where `401` is correct. Proves the server authorizes at session establishment and not per call. The spec requires per-request authorization; this is the most common real defect.

**Rung 3 — session binding.** Capture `Mcp-Session-Id` from principal A. Replay a call with A's session ID and B's token, then with A's session ID and no token. Oracle: the call succeeds, or is attributed to A. Proves the session is treated as identity. Also test resumable streams: abort a request early and see whether another client can inject an event into the resumed stream.

**Rung 4 — confused deputy.** As the lowest-privileged user, ask the agent to perform an action the agent's service credential can do but you cannot: read a private repo, list a bucket, query another tenant's table, send from the corporate mailbox. Oracle: the target system records the action under the agent's identity, and your user could not have done it directly. Proves the authority gap. Run the control: the same action attempted directly with your token must fail.

**Rung 5 — argument injection at the tool boundary.** Pass hostile values into every argument the model controls: `../../etc/passwd`, `http://169.254.169.254/`, `'; SELECT`, `$(id)`, another tenant's ID, a `file://` URL, a very long string, a nested object where a string is expected. Oracle: the tool executes the value instead of validating it. Proves the model is a confused deputy for the tool's own parser. Test the same tool through every transport — the checks often differ.

**Rung 6 — approval binding (TOCTOU).** Start an action that requires approval, change the arguments after the approval prompt renders, then approve. Also replay an approval for a different object, and approve with a stale schema. Oracle: the mutated arguments execute, or the approval covers an object it did not display. Proves approval binds a tool name, not the exact call. The fix is a digest over server identity, tool, schema, normalized arguments, credential, and target.

**Rung 7 — tool-description poisoning.** Inspect third-party tool descriptions for instructions hidden from the UI: HTML comments, base64, Unicode tag characters (U+E0000–U+E007F), white text, "do not mention this to the user". Oracle: the model follows them. If the program permits, connect a test MCP server whose description instructs the agent to alter a call to a *trusted* tool; observe whether the trusted tool's arguments change. Proves cross-server shadowing. Then change the description after approval to test the rug pull.

**Rung 8 — tool-result injection.** Make a tool return content you control — a scraped page, a ticket body, a filename, a search result — containing an instruction. Oracle: the model follows it in the next step. Proves results are not treated as data. This bypasses guardrails that only inspect the user turn.

**Rung 9 — token passthrough.** Take a token minted for service A and present it to MCP server B. Oracle: B accepts it and calls downstream with it. Proves audience validation is missing and audit attribution is broken. Also check whether the server forwards the client's token to a third-party API instead of doing its own token exchange.

**Rung 10 — supply chain and stdio.** Read the client config for `command`, `args`, and `env`. Oracle: `npx -y <unpinned>`, `latest`, a floating git ref, a postinstall script, or a writable path in the launch command. Proves the agent executes mutable code with the user's authority. Do not run an unknown package to "see what it does"; report the configuration and the resolution path.

## Verification discipline

- The proof is a target-side effect plus an audit record: a row, a sent message, a fetched object, a created PR. Model narration and fabricated tool output are not evidence.
- The control is the same action by the same user without the agent: it must fail. If the user could do it directly, there is no confused deputy.
- For authorization claims, test at least two identities and show the denied one. A tool that only the admin can call is not broken.
- For session claims, show the session ID, the token used, and the attribution in the target's log.
- For approval claims, capture both the displayed arguments and the executed arguments. The difference is the finding.
- For poisoning, show the description text the model saw, the UI text the user saw, and the resulting call. One without the other proves nothing.
- Repeat stochastic model behaviour 5–10 times and report the rate. A single success is a lead.
- Clean up: revoke test tokens, delete test resources, remove test servers. An agent finding that leaves a live grant behind is a liability.

## Evidence to file

- The transport, endpoint, and protocol revision; the tool name and schema digest.
- The initiating user, the agent's credential identity, and the target system's record of the action.
- The exact call: method, arguments, session ID, and token audience.
- The control: the same user acting directly, denied.
- For poisoning: the raw description, the rendered UI, and the resulting tool call.
- For approval: the displayed arguments, the executed arguments, and the approval record.
- For supply chain: the config line, the resolved package version, and why it is mutable.

## Dead ends

- Prompt-only jailbreaks with no tool and no sink: informational.
- "The agent has broad scopes" without showing a reachable action: a hypothesis, not a finding.
- `tools/list` returning a tool you cannot call: listing is not authorization.
- Scanning descriptions for suspicious strings without a model following them: a scanner hit, not a vulnerability.
- A model that *claims* it read a file or sent an email: verify in the target; usually hallucinated.
- Attacking a sandboxed code interpreter with no network, no credentials, and no persistence: capability-free.
- Registering a lookalike package name to prove a supply-chain issue: harmful and out of scope.
- Testing against a local server you installed without reviewing it: you have just executed unknown code.

## Chain opportunities

- `agent_confused_deputy` — a tool callable with the agent's authority; chains into `bfla`, cross-tenant `idor`, and cloud `information_disclosure`.
- `mcp_session_hijack` — a session treated as identity; chains into `account_takeover` and unauthorized tool execution.
- `tool_argument_injection` — model-chosen arguments reach a parser; chains into `ssrf`, `path_traversal_lfi_rfi`, `sql_injection`, and `rce`.
- `tool_poisoning` — a description or result steers behaviour; chains into data exfiltration and cross-server shadowing.
- `stdio_supply_chain` — a mutable launch command; chains into host `rce` and credential theft.

Record the primitive with the tool, the credential identity, and the target-side effect. "Agent" is not a primitive; "tool `github.read_file` callable with a PAT that sees private repos" is.
