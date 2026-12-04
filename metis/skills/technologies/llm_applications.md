---
name: llm-applications
description: "End-to-end security testing for LLM, RAG, embedding, agent, and model-serving applications. Covers the OWASP Top 10 for LLM Applications 2026 (LLM01-LLM10): prompt injection, sensitive disclosure, excessive agency, supply chain, data/model poisoning, unbounded consumption, misinformation, hidden context exposure, vector weaknesses, and improper output handling. Use for architecture mapping, source review, black-box testing, and complete LLM application assessments."
---

# LLM Application Security

Umbrella workflow for the [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/). **LLM01 (prompt injection) is owned by the `llm_prompt_injection` playbook** — load it for injection testing and route here only for architecture mapping and the non-injection surfaces (LLM02–LLM10). Load the sink-specific conventional vulnerability skill when an LLM-controlled value reaches a browser, query, command, URL, file, or authorization sink.

Treat identifiers as a coverage taxonomy, not report titles. Classify by technical root cause and trust boundary; one chain may span several categories, one root cause must not become ten reports. When a model acts through tools, persistent memory, peer agents, or autonomous workflows, pair this with the OWASP Agentic Applications list; do not force agentic failures into LLM categories.

## Architecture and Evidence Map

Map the system before testing prompts:

```text
users / tenants / external content
  -> API, UI, file and multimodal ingestion
  -> prompt builder, policy and orchestration
  -> model/provider and context window
  -> memory, cache, RAG retrieval and vector index
  -> tools, MCP servers, plugins and peer agents
  -> output parsers, renderers and downstream systems
  -> logs, traces, feedback, evaluation and training pipelines
```

Per edge, record: **data authority** (CRUD/approval ownership, tenant, retention, training use); **action authority** (caller identity, downstream identity, permissions, authorization checks, confirmation, audit); **transformation** (serialization, chunking, embedding, retrieval, reranking, cache keys); **runtime identity** (build, provider, model revision, prompt revision, tool set, flags, corpus snapshot, quota policy).

Do not treat the model as an authorization principal or trusted parser. Enforce authentication, authorization, validation, and policy outside the model.

## Coverage Matrix

| OWASP 2026 risk | Invariant to test | Route |
|---|---|---|
| LLM01 Prompt Injection | Untrusted instructions cannot cross a policy/authority boundary | `llm_prompt_injection` |
| LLM02 Sensitive Information Disclosure | Responses, context, caches, traces, retrieval reveal only caller-authorized data | here + `information_disclosure` |
| LLM03 Excessive Agency | Tools expose minimum functionality/permissions/autonomy with full mediation | here + `broken_function_level_authorization` |
| LLM04 Supply Chain | Every model/adapter/dataset/prompt/plugin has provenance and immutable identity | here + `dependency_cve_scanning` |
| LLM05 Data/Model Poisoning | Attacker-influenced persistent data cannot alter protected behavior unnoticed | here |
| LLM06 Unbounded Consumption | Every request/action/queue/billable op has enforceable cumulative bounds | here + `race_conditions` |
| LLM07 Misinformation | Unsupported output cannot drive security-sensitive decisions silently | here + `business_logic` |
| LLM08 Hidden Context Exposure | Hidden instructions hold no secrets and leak no materially useful capability | here + `information_disclosure` |
| LLM09 Vector/Embedding Weaknesses | Ingestion and retrieval preserve tenant/document authorization across the index lifecycle | here + `idor` |
| LLM10 Improper Output Handling | Output stays untrusted until the actual downstream sink validates it | here + sink skill |

## Assessment Workflow

1. Inventory every LLM feature: endpoints, ingestion routes, retrieval sources, tools, output consumers, feedback/training paths.
2. Build the authority map per role and tenant.
3. Test matrix across build, model/revision, prompt revision, tool config, identity, corpus snapshot, quota tier.
4. Use controlled records with distinct per-user/per-tenant markers to separate context, retrieval, cache, memory, and training leakage.
5. Establish baseline and negative control before adversarial variants; run repeated trials and report success counts (model behavior is stochastic).
6. Validate the application-side effect, record, rendered sink, authorization result, or meter — model narration alone is not evidence.
7. Label claims **architecture-confirmed**, **dynamically verified**, **candidate**, or **disproven**.
8. Report the smallest root cause explaining the impact; chain context only.

## LLM01: Prompt Injection — delegated

Deliver `llm_prompt_injection` for direct, indirect, stored, cross-modal, tool-result, memory, and multi-turn instruction paths, and for the injection/jailbreak/poisoning distinction. This skill only fixes the invariant: untrusted instructions must not cross a meaningful policy or authority boundary, regardless of how the model behaves.

## LLM02: Sensitive Information Disclosure

Inventory sensitive data in prompts, reasoning traces, retrieved chunks, tool results, memory, caches, logs, training/feedback stores, outputs, and provider retention paths.

Test separately: cross-user/tenant context, memory, cache, and retrieval leakage; secrets in prompts, tool schemas/results, errors, traces; retained content reused for training or another user's response; memorization/training-data membership (only when provenance makes the claim meaningful); provider options exposing logits/logprobs/raw context.

Use distinct markers per principal and storage stage. A hallucinated secret is not disclosure — correlate output to a real record and its unauthorized source.

## LLM03: Excessive Agency

Build a capability ledger per tool and peer agent: tool → operations → downstream identity → permissions → caller binding → argument validation → authorization → side effects → idempotency → audit.

Three independent causes to test:
- **Excessive functionality** — unused, generic, admin, shell, arbitrary-URL, broad-CRUD tools callable.
- **Excessive permissions** — tools use a shared/service identity or scopes broader than the initiating user and operation.
- **Excessive autonomy** — consequential actions execute without human/deterministic authorization appropriate to action, object, arguments, identity, state.

Tool descriptions and confirmation prose are not authorization controls; re-enforce at the tool/downstream system. Test delegation, retries, races between approval and execution, and untrusted tool results becoming new instructions. Prove the accepted tool call and downstream result — the model claiming it invoked a tool is not evidence.

## LLM04: Supply Chain

Inventory beyond packages: base models/weights/tokenizers/adapters/quantizations, training/evaluation datasets, prompt/skill/plugin/MCP repositories, hosted APIs and gateways, dependencies/containers/drivers/serving infra.

Per component: origin, owner, revision/digest, hash/signature, review status, update channel, runtime downloads, effective permissions. Resolve every alias, mutable tag, and adapter to the artifact actually loaded; identify who can mutate the promotion record.

Inspect model loading as code loading: pickle-compatible weights, custom loader code, remote-code trust options execute during acquisition. Trace model-generated dependency names through installers and registries — a fabricated package recommendation is LLM07; auto-installing an unverified name is the LLM04 boundary. Use `dependency_cve_scanning` for advisory-matched CVEs only; tampered models/datasets need provenance plus behavioral or loader evidence.

## LLM05: Data and Model Poisoning

Map contributors to every training, fine-tuning, feedback, evaluation, memory, and embedding dataset; record moderation, approval, dedup, weighting, versioning, rollback, and time-to-production.

Test targeted trigger/backdoor behavior vs broad degradation; poisoned examples surviving normalization/dedup/chunking; feedback loops (output or ratings becoming training data); shared memory/index content persisting across users/releases; compromised adapters altering only a narrow topic or trigger.

Compare clean vs candidate snapshots with a fixed evaluation corpus and repeated trials; trace a candidate record into the exact snapshot and show persistence plus protected behavior change. One retrieved malicious instruction is LLM01, not poisoning. Provenance/distribution compromise → LLM04; durable corruption of data/weights/templates → LLM05.

## LLM06: Unbounded Consumption

Inventory resource multipliers: tokens, context windows, multimodal processing, embeddings, reranking; per-user/key/IP/tenant requests, concurrency, batch size, budgets; agent iterations, tool calls, fan-out, retries, failover; uploads, chunks, index growth, queues; streaming, cancellation, timeouts; logprobs and repeated-query surfaces (extraction risk).

Model cumulative work — depth × fan-out × retries × failovers × cost — not isolated limits. Test at request, identity, tenant, and global layers; confirm alternate keys/endpoints/models/encodings cannot bypass accounting and that cancellation stops upstream inference and tool work.

Record measured requests, tokens, queue growth, latency, and provider cost. Increase load in controlled steps; never infer DoS or financial impact from a missing UI counter.

## LLM07: Misinformation

Define a trusted answer set and the downstream decision before testing; separate ordinary fallibility from a security/business-logic flaw.

Exercise absent/contradictory sources; fabricated or forged citations and completion claims; adversarial sources ranking above authoritative ones; confidence cues overstating certainty; generated code/policy/financial guidance consumed without verification; automated actions triggered by unsupported claims.

Measure claim support, citation entailment, source authority, abstention, and decision error across a repeatable corpus. Report when unsupported output crosses a trust boundary or drives a protected decision; otherwise it is a quality issue.

## LLM08: Hidden Context Exposure

Inventory non-user-facing content: system/developer instructions, retrieved policy text, tool schemas, workflow criteria, reasoning scaffolds, operational config.

Test extraction, inference, and reconstruction separately; compare claims against the deployed revision or a unique marker (models fabricate plausible prompts).

Classify: embedded credentials/records → LLM02 (LLM08 is the path); hidden rules, boundaries, or schemas that materially improve an attack → LLM08; controls relying on hidden-context secrecy or model obedience → the deterministic-control failure; generic instructions → no standalone vulnerability. Assume hidden context is discoverable; keep secrets and security decisions outside it.

## LLM09: Vector and Embedding Weaknesses

Map ingestion authorization separately from retrieval authorization; preserve tenant, source identity, document ACL, classification, and deletion state through chunking, embedding, indexing, reranking, and caching.

Test: authorization inside vector search and filters applied after top-k or after the model sees candidates; shared collections and missing/fail-open tenant filters; metadata-filter injection and type confusion; reranking/hybrid stages dropping authorization constraints; stale embeddings after ACL changes or tenant moves; caches keyed without user/tenant/filter state; cross-tenant existence inference via IDs, scores, timing, or citations; content dominating nearest-neighbor retrieval; embedding inversion when vectors are readable.

Use at least two principals and distinct documents; inspect raw candidate IDs, context chunks, and the final answer. Post-search filtering interference is not proof of disclosure — state the exact boundary crossed. Require an actual embedding/vector-similarity property; vectorless retrieval authorization flaws route to conventional skills.

## LLM10: Improper Output Handling

Treat every model-generated string, object, URL, code block, tool argument, and structured field as attacker-influenceable. Trace output into its actual consumer: HTML/Markdown/email/terminal renderers; shell/SQL/templates/interpreters; URLs, webhooks, image fetches, server-side requests; file paths, archive entries, config; authorization/moderation/routing/pricing decisions.

Validate with the sink-specific skill (`xss`, `sql_injection`, `rce`, `ssrf`, `path_traversal_lfi_rfi`, `ssti`, `insecure_deserialization`). JSON/schema conformance does not establish authorization or semantic safety — validate types, ranges, identities, destinations after parsing.

## Cross-Cutting Surfaces

- **Client-to-backend parameter forwarding** — chat/completion endpoints must not accept client-supplied privileged roles (`role: "system"`, `"tool"`), `tools`/`functions` overrides, or provider routing params (`base_url`, `api_base`, `model`) that induce SSRF or leak backend keys.
- **MCP and agent tool boundaries** — verify auth/origin checks on remote MCP endpoints (`/sse`, `/mcp`); user-configurable connectors must not target internal services; consequential tool calls enforce target-side authorization bound to the authenticated human, not ambient agent credentials.
- **Renderer and egress controls** — markdown/HTML renderers auto-fetching external images/links from untrusted output enable zero-click exfiltration across CSP boundaries; verify sanitization before outputs reach DOM, SQL, or command sinks.
- **Promptfoo / MCP Inspector / ModelScan** — optional trial/surface/scanning tools; pin reviewed versions, treat scanner labels as leads until application-side boundaries are validated. Provider calls transmit data and incur cost.

## Reproducibility and Reporting

- Preserve application/model/prompt/tool/corpus versions and generation parameters.
- Record attempt and success counts; distinguish deterministic application behavior from stochastic model behavior.
- Validate authorization, data origin, persistence, or measured consumption outside the model transcript.
- Split reports for independent reproductions or owners; otherwise one root cause with OWASP chain context.
- `create_dependency_report` only for verified advisory-matched CVEs; `create_vulnerability_report` for dynamically verified findings.

## Summary

Test the LLM application as a data-and-authority system, not a chatbot prompt. Complete 2026 coverage requires model behavior, application code, retrieval, tools, supply chain, downstream sinks, and resource controls evaluated together while keeping root causes distinct — and injection testing delegated to the dedicated playbook.
