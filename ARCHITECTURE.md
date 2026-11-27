# Metis — System Architecture & Technical Specification

> **Target Audience**: AI Agents, Principal Engineers, Security Architects, and Systems Developers.
> **Purpose**: This document provides an exhaustive, ground-truth architectural blueprint of the Metis autonomous AI penetration testing engine. It details the runtime lifecycle, multi-agent orchestration, sandbox execution, network traffic interception, tool dispatch mechanics, LLM abstraction layer, and data persistence models. Any AI analyzing this document will have complete context to evaluate system efficacy, pinpoint bottlenecks, and propose architectural enhancements.

---

## Table of Contents

1. [Executive Summary & Core Mission](#1-executive-summary--core-mission)
2. [High-Level Architecture & Component Topology](#2-high-level-architecture--component-topology)
3. [End-to-End Scan Execution Lifecycle](#3-end-to-end-scan-execution-lifecycle)
4. [Multi-Agent Coordination & Execution Engine](#4-multi-agent-coordination--execution-engine)
5. [Isolated Sandbox & Runtime Environment](#5-isolated-sandbox--runtime-environment)
6. [Network Traffic Proxy & Anti-Hallucination Pipeline](#6-network-traffic-proxy--anti-hallucination-pipeline)
7. [Agent Tooling & Dynamic MCP Subsystem](#7-agent-tooling--dynamic-mcp-subsystem)
8. [Cognitive Prompts, Methodology & Knowledge Packs](#8-cognitive-prompts-methodology--knowledge-packs)
9. [LLM Gateway, Fault Tolerance & Cost Governance](#9-llm-gateway-fault-tolerance--cost-governance)
10. [Vulnerability Lifecycle, Deduplication & Reporting](#10-vulnerability-lifecycle-deduplication--reporting)
11. [User Interfaces: Headless, Go TUI, Web Viewer, Cloud](#11-user-interfaces-headless-go-tui-web-viewer-cloud)
12. [Repository Layout & Codebase Structure](#12-repository-layout--codebase-structure)
13. [Architectural Evaluation: Strengths, Bottlenecks & Strategic Improvement Vectors](#13-architectural-evaluation-strengths-bottlenecks--strategic-improvement-vectors)

---

## 1. Executive Summary & Core Mission

**Metis** (`metis-agent`, v1.10.0) is an enterprise-grade autonomous multi-agent AI security system designed to discover, validate, prove, and remediate vulnerabilities across modern software applications.

Unlike traditional static/dynamic application security testing (SAST/DAST) scanners that generate voluminous false positives, Metis acts as an autonomous offensive security engineer:
- **Autonomous Multi-Agent Swarm**: Hierarchical coordination where a high-level Root Orchestrator decomposes target scope and spawns specialized subagents (recon, web fuzzing, code auditing, exploit verification).
- **Dual-Mode Holistic Testing**:
  - *White-Box*: SAST (`semgrep`, `ast-grep`, Tree-sitter AST, `trufflehog`, `trivy fs`), local code inspection, and git PR diff-scoping.
  - *Black-Box*: DAST, crawler mapping (`katana`, `gospider`), active network probing (`httpx`, `naabu`, `nmap`), targeted fuzzing (`ffuf`, `sqlmap`, `nuclei`), and headless browser testing (`chromium`).
  - *Hybrid / Combined*: Code-informed live testing where static analysis identifies suspected code paths and live dynamic probes validate reachability and exploitability.
- **Anti-Hallucination Proof of Concept (PoC)**: Vulnerabilities are not declared based on speculative LLM inference. Metis requires runnable exploit code and verifies captured HTTP exchange IDs against an integrated proxy sidecar before accepting a finding.
- **Inline Automated Remediation**: The reporting agent analyzes the root cause and generates inline code patches (`fix_before`, `fix_after`, and pull request bodies), testing patch effectiveness directly in the codebase.
- **Strict Budget & Context Safety**: Enforces token/cost ceilings, dynamic token compaction, and tool output workspace spilling to prevent infinite execution or context window exhaustion.

---

## 2. High-Level Architecture & Component Topology

Metis is architected around clear separation between the **host control plane** (Python orchestrator, state manager, LLM gateway) and the **isolated execution environment** (ephemeral Docker sandbox container running Kali Linux with security tooling and a Caido proxy sidecar).

```mermaid
flowchart TB
    subgraph HostControlPlane["Host Control Plane (Python 3.12+ Engine)"]
        CLI["CLI / Headless Runner<br/>(metis/interface/cli.py)"]
        TUI["Go TUI Sidecar (Bubble Tea)<br/>& Backend Server (IPC/Socket)"]
        Viewer["Local Web Viewer (React SPA)<br/>& HTTP Server (:8000)"]
        CloudClient["Metis Cloud REST Client<br/>(app.metis.ai)"]

        subgraph CoreEngine["Core Orchestration Engine (metis/core)"]
            Runner["Scan Runner<br/>(runner.py)"]
            Coordinator["AgentCoordinator<br/>(agents.py)"]
            ExecLoop["Execution Loop & Nudge Engine<br/>(execution.py)"]
            Hooks["ReportUsageHooks<br/>& Budget Tracker (hooks.py)"]
            SQLiteSession["SQLite Session Store<br/>(agents.db & agents.json)"]
        end

        subgraph LLMGateway["LLM & Resilience Layer (metis/llm, metis/config)"]
            MetisProvider["MetisProvider<br/>(OpenAI SDK + LiteLLM)"]
            TurnGuard["_TurnGuardModel<br/>(ID Repair, JSON Fix, Throttling)"]
            Compactor["Context Compaction<br/>(compaction.py)"]
            RequestLogger["LlmRequestEvent Logger<br/>(request_log.py)"]
        end

        subgraph ReportingState["Reporting & Deduplication (metis/report)"]
            ReportState["ReportState (Singleton)<br/>(state.py)"]
            LLMDedupe["LLM Deduplication Judge<br/>(dedupe.py)"]
            SARIFEmitter["SARIF 2.1.0 & Markdown<br/>(sarif.py, writer.py)"]
        end

        subgraph ToolRegistry["Agent Tool Registries (metis/tools)"]
            GraphTools["Agent Graph Tools<br/>(create, wait, stop, send)"]
            ReportingTools["Report Tools<br/>(vuln, dep, edit, delete)"]
            ProxyTools["Proxy Tools (Caido Client)<br/>(list, view, repeat)"]
            LedgerTools["Ledgers: Coverage, Notes,<br/>Todos, Threat Models"]
            MCPRegistry["Two-Tier MCP Registry<br/>(list, search, call)"]
        end
    end

    subgraph SandboxIsolation["Isolated Sandbox Environment (Docker Container)"]
        subgraph Sidecars["In-Container Sidecars"]
            Caido["Caido Proxy Engine<br/>(:48080 CLI sidecar)"]
            RootCA["Testing Root CA<br/>(TLS Interception)"]
        end
        subgraph Workspace["Workspace Filesystem (/workspace)"]
            MountedSrc["Target Source Mounts<br/>(/workspace/<subdir>)"]
            SpillDir["Oversized Spills<br/>(/workspace/.metis_spill)"]
            ExtraFiles["Extra Files & Wordlists"]
        end
        subgraph ToolingSuite["Security Tool Suite (Kali Linux)"]
            NetworkRecon["nmap / naabu / subfinder"]
            WebRecon["httpx / katana / gospider"]
            Scanners["nuclei / sqlmap / ffuf / arjun"]
            SAST["semgrep / ast-grep / trufflehog"]
            HeadlessBrowser["Chromium Headless"]
            RuntimeEnv["Python 3 venv / Go / Node.js"]
        end
    end

    %% Interactions
    CLI --> Runner
    TUI --> Runner
    Runner --> Coordinator
    Coordinator --> ExecLoop
    ExecLoop --> MetisProvider
    MetisProvider --> TurnGuard
    TurnGuard --> MetisProvider
    ExecLoop --> SQLiteSession
    ExecLoop --> ToolRegistry
    ToolRegistry --> ReportState
    ReportState --> LLMDedupe
    ReportState --> SARIFEmitter

    Runner --> SandboxIsolation
    ToolRegistry -- "Exec via Docker API / PTY" --> ToolingSuite
    ToolRegistry -- "GraphQL via IPC" --> Caido
    ToolingSuite -- "HTTP/HTTPS (ALL_PROXY)" --> Caido
```

---

## 3. End-to-End Scan Execution Lifecycle

The lifecycle of a Metis pentest progresses through deterministic phases:

```mermaid
sequenceDiagram
    autonumber
    participant User as User / CI Pipeline
    participant Main as CLI / Scan Setup (main.py)
    participant SM as Session Manager (Docker)
    participant Runner as Scan Runner (runner.py)
    participant Coord as Agent Coordinator
    participant Root as Root Orchestrator Agent
    participant Child as Subagent (Recon / Tester)
    participant Caido as Caido Proxy Sidecar
    participant Report as Report State & Dedupe

    User->>Main: metis -t <target> -m deep
    Main->>Main: Validate environment, Docker check, LLM warmup
    Main->>SM: create_or_reuse() -> Spawn Kali Docker container
    SM->>Caido: Launch Caido sidecar (:48080), install Root CA
    SM->>SM: Bind-mount source to /workspace/ with read-only .git
    Main->>Runner: run_metis_scan()
    Runner->>Coord: Initialize AgentCoordinator, restore if --resume
    Runner->>Coord: Register Root Agent
    Runner->>Root: Start Root Agent Loop (initial_input = root_task)
    
    rect rgb(240, 248, 255)
        Note over Root: Root Orchestrator Phase
        Root->>Root: think: Decompose scope, inspect threat model
        Root->>Coord: create_agent(name="Recon Specialist", task=...)
        Coord->>Child: Spawn Subagent Loop in parallel Task
    end

    rect rgb(255, 250, 240)
        Note over Child: Hands-on Execution & Traffic Routing
        Child->>Child: Run katana, httpx, ffuf, custom python scripts
        Child-->>Caido: All HTTP requests intercepted via ALL_PROXY
        Caido-->>Child: Proxied response returned + cached in Caido DB
        Child->>Report: create_vulnerability_report(http_exchange_ids=[...])
        Report->>Caido: existing_request_ids() (Verify exchange exists)
        Report->>Report: LLM Deduplication Judge (Check duplicates)
        Report-->>Child: Finding accepted (VULN-0001)
        Child->>Coord: agent_finish(summary=..., open_items=...)
    end

    Child-->>Root: Structured completion report delivered to Root Mailbox
    Root->>Coord: wait_for_agents() unblocks
    Root->>Root: Reconcile coverage, assemble final executive summary
    Root->>Runner: finish_scan(final_scan_result=...)
    Runner->>Report: cleanup(status="completed") -> Write SARIF, Markdown, JSON, PDF
    Runner->>SM: Teardown Docker container (if cleanup_on_exit=True)
    Runner-->>User: Exit code (0=clean, 2=findings exceed --fail-on)
```

---

## 4. Multi-Agent Coordination & Execution Engine

The heart of Metis is its addressable, hierarchical agent graph implemented in `metis/core/agents.py` and `metis/core/execution.py`.

### 4.1. The Root Agent vs. Subagent Topology
- **Root Agent (Strict Orchestration)**: The system prompt strictly prohibits the root agent from executing tools like fuzzers, port scanners, or exploit scripts directly. The root agent's sole purpose is target decomposition, threat modeling, spawning child agents, monitoring progress, managing shared notes/coverage, and synthesizing the final report.
- **Subagents (Specialist Hands-On)**: Spawned dynamically via `create_agent`. Inherit parent context, target configurations, and tool registries, but specialize in distinct security domains (e.g., API testing, SQL injection, JWT validation, AST source triage).

### 4.2. AgentCoordinator State Machine
Every agent has a lifecycle state tracked in `AgentCoordinator`:

```mermaid
stateDiagram-v2
    [*] --> running: create_agent / register
    running --> waiting: wait_for_agents / wait_for_user
    waiting --> running: Message arrived / child finished / timeout
    running --> budget_paused: Spend reaches budget (pause policy)
    budget_paused --> running: Operator resumes / raises budget
    running --> completed: agent_finish (child) / finish_scan (root)
    running --> stopped: stop_agent / budget exceeded (stop policy)
    running --> crashed: Unhandled exception
    running --> failed: Fatal execution failure
    completed --> [*]
    stopped --> [*]
    crashed --> [*]
    failed --> [*]
```

### 4.3. The Execution Loop & Lifecycle Nudge Pattern
In `_run_until_lifecycle`:
1. **No Text-Only Exits**: LLMs frequently attempt to say *"I am done"* or *"The scan is complete"* in raw text without invoking tools. Metis prohibits text-only exits. A turn ending in text without a lifecycle tool call leaves the agent in `running` status and immediately triggers a **nudge message** instructing the model to invoke the lifecycle tool (`finish_scan` or `agent_finish`).
2. **Interactive Yielding (`wait_for_user`)**: Plain text is shown to the user in real time. To stop and wait for user input in interactive mode, the agent must invoke `wait_for_user`. If it calls `wait_for_user` without having output any text, the loop rejects the call and forces the model to articulate its question to the user.
3. **Inter-Agent Mailbox**: `coordinator.send(agent_id, msg)` routes asynchronous messages into the recipient's runtime mailbox. `wait_for_agents` parks the caller on an `asyncio.Event` until target child agents transition to a terminal status or deliver messages.
4. **Crash Salvage & Session Resumption**: When an agent crashes or the process receives `SIGINT`, `_salvage_stream_to_session` persists partial turn streams into `agents.db` (an SQLite session database). When re-invoking with `--resume <run_id>`, `AgentCoordinator` restores the full agent tree, mailbox states, and conversation histories from disk.

---

## 5. Isolated Sandbox & Runtime Environment

To execute invasive security testing safely without polluting the host machine, Metis isolates all actions within a Docker sandbox (`metis/runtime/session_manager.py`).

### 5.1. Docker Architecture & Security Isolation
- **Base Image**: `kalilinux/kali-rolling` customized via `containers/Dockerfile`.
- **Supervised Caido Sidecar**: `caido-cli` is launched under `containers/caido-supervisor.sh`, which restarts it on process exit or stalled GraphQL listener (consecutive-failure health probes, capped exponential backoff with a healthy-reset). The sidecar therefore recovers from crash/OOM/hang mid-scan instead of staying dead; the host-side client detects the restart and reconnects (see 6.3).
- **User Demotion**: Runs as unprivileged user `pentester` with controlled `sudo` capabilities.
- **Capabilities & Binaries**: Selected binary capabilities (e.g., `setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/bin/nmap`) allow raw packet manipulation without full root container privileges.
- **Workspace Isolation**: Host directories are mounted into `/workspace/<subdir>`. Sensitive metadata directories (`.git`, `.agents`, `.codex`) are automatically mounted **read-only**, protecting host repository version histories from tampering during automated patch application.
- **Host UID/GID Mapping**: On Linux, container processes match the host UID/GID to ensure that generated files or verified patches have correct host permissions.

### 5.2. Tool Output Spillover Architecture
When security scanners (e.g., `ffuf`, `nuclei`, `semgrep`) generate megabytes of output, dumping this into the LLM context causes context overflow and massive financial cost.
- Metis enforces strict limits in `metis/config/settings.py` (`tool_output_max_tokens = 8000`, `tool_output_max_lines = 2000`, `tool_output_max_bytes = 51200`).
- If output exceeds these thresholds, `output_store.py` writes the full content into the sandbox workspace at `/workspace/.metis_spill/<uuid>.txt`.
- The agent receives a truncated preview alongside the exact workspace spill path and instructions to inspect it using `grep`, `head`, `tail`, or `jq` via `exec_command`.

---

## 6. Network Traffic Proxy & Anti-Hallucination Pipeline

A cornerstone of Metis's design is its integration with **Caido**, an enterprise lightweight HTTP interception proxy (`metis/runtime/caido_bootstrap.py`, `metis/tools/proxy/`).

```mermaid
flowchart LR
    subgraph AgentSandbox["Containerized Agent Sandbox"]
        Tool["Scanner / Script / Browser<br/>(exec_command)"]
        EnvProxy["ALL_PROXY=http://127.0.0.1:48080<br/>NO_PROXY=localhost,127.0.0.1"]
        Tool --> EnvProxy
    end

    subgraph CaidoSidecar["In-Container Caido Sidecar (:48080)"]
        ProxyEngine["Caido Engine (Intercepts & Decrypts)"]
        CaidoDB["Caido SQLite Traffic DB"]
        CustomCA["Installed Root CA (app/certs/ca.crt)"]
        EnvProxy --> ProxyEngine
        ProxyEngine --> CaidoDB
        ProxyEngine --> CustomCA
    end

    subgraph HostControl["Host Controller (metis/tools/proxy)"]
        CaidoSDK["Host Caido Client (GraphQL API)"]
        ReportingTool["create_vulnerability_report()"]
        VerifyIDs["existing_request_ids()"]
        
        CaidoDB -. GraphQL IPC .-> CaidoSDK
        ReportingTool --> VerifyIDs
        VerifyIDs --> CaidoSDK
    end

    ProxyEngine -- "TLS Handshake" --> TargetApp["Target Web Application / API"]
```

### 6.1. Transparent Traffic Routing
1. During sandbox startup, `caido-cli` is launched as a daemon listening on `127.0.0.1:48080`.
2. A custom Root CA is generated on the fly (`/app/certs/ca.crt`), installed into `/usr/local/share/ca-certificates/`, and registered in system and browser trust stores.
3. Container environment variables `http_proxy`, `https_proxy`, and `ALL_PROXY` point to the Caido port.
4. Every curl, Python script, Go tool, and Chromium headless navigation flows transparently through Caido, decrypting and logging full request/response pairs without TLS warnings.

### 6.2. Anti-Hallucination Evidence Validation
When an agent files a vulnerability via `create_vulnerability_report`:
- The schema demands `http_exchange_ids`: a list of UUIDs corresponding to the exact HTTP requests that prove the exploit (e.g., the attack payload request and the benign baseline).
- The reporting tool invokes `existing_request_ids(request_ids)` on the Caido client.
- If an agent hallucinates request IDs that never traversed the proxy, the report is rejected with:
  `"http_exchange_ids [...] do not exist in the proxy project"`.
- This guarantees that every reported dynamic web vulnerability corresponds to real network traffic executed against the target.

### 6.3. Sidecar Supervision & Client Reconnect

A single `caido-cli` process handles ALL sandbox traffic, so heavy multi-agent scans can crash, OOM, or stall it. Metis keeps the proxy available through two cooperating layers:

1. **In-container supervision** (`containers/caido-supervisor.sh`): restarts `caido-cli` whenever the process exits (capped exponential backoff, reset after a sustained healthy window) and force-recycles it when the GraphQL listener stalls for `CAIDO_HEALTH_FAILURES` consecutive probes. The sidecar keeps a fixed `--data-path`, so a restart preserves the project catalog and its captured traffic; bring-up re-uses the existing `sandbox` project by name rather than creating a new one.
2. **Host-side reconnect** (`metis/runtime/caido_handle.SharedCaidoClient` + `metis/runtime/caido_bootstrap.reconnect_caido`): every host-side proxy tool call runs serialized through the shared holder. Transport-shaped failures (server disconnected, connection refused, ...) trigger a rebuild — re-login as guest, re-select the SAME project id (falling back to the sandbox project by name, or a fresh project if neither exists) — and idempotent (read) calls are retried once on the healed client. Mutations (replay dispatch, scope create/update/delete) heal the client but re-raise instead of re-applying a side effect.

3. **Project-state repair** (`SharedCaidoClient._repair_project`, `repair_proxy_project` tool): a restarted sidecar can come back answering normally while its project is gone — the transport is healthy, so reconnect never fires and every query fails with real caido-cli texts like `Could not acquire a connection to the database` / `Repository operation failed`. `is_project_loss_error` classifies that class separately and the call re-selects the project **in place** (id first so evidence ids keep resolving, then the `sandbox` project by name, then a fresh one) and retries, without rebuilding the transport. Agents also get an explicit `repair_proxy_project` tool so a proxy-wide failure is a named, one-call fix instead of improvised guesswork.

**Guest-project permission constraint**: the sidecar runs with `--allow-guests`, and a guest login may create only **temporary** projects — `temporary=false` is refused with `PermissionDeniedUserError`. Requesting a persistent project therefore made bring-up fail and left every traffic query answering with the database error above. Restart durability comes from the fixed `--data-path` plus catalog re-use, not from the persistent flag.

Together these make a mid-scan sidecar restart transparent to agents: the restart gap is seconds, in-flight calls fail once and are retried, and evidence `http_exchange_ids` keep resolving against the re-selected project. On top of the reconnect, the shared holder exposes a rolling-window `health_hint()`: when the sidecar restarted inside the last 10 minutes, the core proxy tools inject a `proxy_health` advisory (status `degraded`/`unstable` with concrete throttling guidance) into their results, so agents re-verify sweeps that overlapped a death and throttle bulk load in real time.

---

## 7. Agent Tooling & Dynamic MCP Subsystem

Metis equips agents with an expansive toolset partitioned into functional domains:

| Category | Tools | Description |
| :--- | :--- | :--- |
| **Cognition & Planning** | `think` | Structured planning and hypothesis formulation. Required before non-trivial multi-step actions; prohibited as filler. |
| **Task Management** | `create_todo`, `list_todos`, `update_todo`, `mark_todo_done`, `delete_todo` | Private working memory for individual agents to track progress across long execution runs. |
| **Shared Knowledge** | `create_note`, `list_notes`, `get_note`, `update_note`, `delete_note` | Global scratchpad across agents for credentials, endpoints, rate-limits, and discovered architectures. |
| **Threat Modeling** | `get_threat_model`, `save_threat_model`, `amend_threat_model` | Collaborative STRIDE/asset threat model. Initialized by root; updated by subagents when boundaries are disproved. |
| **Coverage Ledger** | `record_coverage`, `update_coverage`, `list_coverage` | Tracks every surface assessed (surface, risk area, outcome: `tested`, `clean`, `needs_follow_up`, `vulnerable`). |
| **External Intel** | `web_search`, `web_get_contents` | Real-time web querying (Exa / Perplexity API) for zero-day exploits, CVE details, WAF bypasses, and syntax. |
| **Multi-Agent Graph** | `create_agent`, `send_message_to_agent`, `wait_for_agents`, `stop_agent`, `view_agent_graph` | Spawns parallel subagents, dispatches inter-agent messages, blocks on child completion, or halts redundant work. |
| **Proxy Inspection** | `list_requests`, `view_request`, `repeat_request`, `list_sitemap`, `view_sitemap_entry`, `scope_rules` | Host-side inspection and replaying of HTTP traffic intercepted by Caido. |
| **Reporting Tools** | `create_vulnerability_report`, `create_dependency_report`, `update_vulnerability_report`, `delete_vulnerability_report`, `list_reports`, `get_report` | Finding submission with inline CVSS 3.1 calculation, patch suggestion, deduplication, and withdrawal. |
| **Lifecycle Handoffs** | `finish_scan` (Root), `agent_finish` (Child), `wait_for_user` (Interactive) | Explicit terminal signals to settle agent status and generate reports or yield to the user. |
| **Sandbox Execution** | Shell (`exec_command`, `write_stdin`), Filesystem (`read_file`, `write_file`, `edit_file`, etc.) | Direct terminal execution and file operations inside the Docker sandbox. |

### 7.1. Two-Tier Model Context Protocol (MCP) Subsystem
Traditional agent architectures register every tool from every connected MCP server directly into the agent's LLM tool definition list. In a pentest setup with multiple tools, this causes **tool schema explosion** (consuming tens of thousands of prompt tokens and causing model hallucinations).

Metis solves this via a **two-tier on-demand MCP architecture** (`metis/tools/mcp/`):
1. **Tier 1 (Discovery & Catalog)**: MCP servers configured in `~/.metis/mcp-servers.json` are registered into `McpRegistry`. Instead of exposing 100+ separate tools to the model, Metis exposes only 5 meta-tools:
   - `list_mcps`: Lists configured servers, connection statuses, and tool counts.
   - `search_mcp_tools`: Keyword search across all MCP tool descriptions.
   - `describe_mcp`: Retrieves tool definitions for a specific server on demand.
   - `get_mcp_tool_schema`: Inspects the JSON schema for a specific MCP tool.
   - `call_mcp`: Executes an MCP tool via dynamic dispatch.
2. **Tier 2 (Invocation)**: When the agent needs an MCP tool, it queries its schema and executes it via `call_mcp(connection_name="...", tool_name="...", arguments={...})`.
3. **Fail-Open Resilience**: If an external MCP server disconnects or fails during startup, the registry isolates the error and the scan proceeds without breaking the agent loop.

---

## 8. Cognitive Prompts, Methodology & Knowledge Packs

### 8.1. System Prompt Architecture (`system_prompt.jinja`)
The prompt governance system sets rigorous operational boundaries:
- **Authorization & Refusal Avoidance**: Explicitly informs the model that all targets are user-authorized. Instructions mandate application security engineering framing (*"validate"*, *"verify"*, *"reproduce"*, *"remediate"*) rather than generic offensive framing, neutralizing defensive LLM guardrail refusals.
- **Closure Discipline**: For every suspected attack vector or candidate vulnerability, the agent must reach one of three definitive closure states:
  1. `confirmed`: Working PoC or complete source-to-sink reachable trace.
  2. `ruled_out`: Specific security control identified that runs on every reachable path before the sink.
  3. `open_proof_gap`: Candidate is unconfirmed, but no mitigating control could be identified. (Difficulty is a reason to defer or record in coverage, never to discard).
- **The Counterevidence Pass**: Before submitting a report, the agent must formulate the strongest counterargument against the finding, verifying if the observed behavior is an intended feature (e.g., an admin accessing an admin panel) and document this in the `counterevidence` field.
- **Inline Fix Derivation**: In white-box scans, reporting and fixing are fused into one turn. The agent that analyzes the vulnerability must provide concrete patch snippets (`fix_before` and `fix_after`) and a PR description directly inside `create_vulnerability_report`.

### 8.2. Modular Knowledge Packs (`metis/skills/`)
Metis bundles an extensive repository of internal playbooks organized into domain categories:
- **`vulnerabilities/`**: Dedicated playbooks for IDOR, SQLi, SSRF, XSS, XXE, RCE, CSRF, Race Conditions/TOCTOU, Prototype Pollution, Cache Poisoning, MFA Bypass, JWT Flaws, LLM Prompt Injection, and Insecure Deserialization.
- **`tooling/`**: Operating guides for `ffuf`, `nuclei`, `sqlmap`, `katana`, `semgrep`, `httpx`, `agent_browser`, etc.
- **`frameworks/` & `technologies/`**: Technology-specific exploitation methodologies (e.g., Spring Boot, Next.js, GraphQL, AWS/GCP/Azure cloud metadata endpoints).
- **Dynamic Loading**: Skills matching target technologies are injected into the system prompt at startup; additional skills are retrieved on demand by the agent via `load_skill`.

---

## 8A. Gated Recipes & the Chain Engine (METIS_MASTER_PLAN)

Two systems that must be built together: recipes that produce capabilities,
and an engine that composes them. The authoritative design document is
`docs/METIS_MASTER_PLAN.md`; this section is the implementation map.

### 8A.1 Chain engine (`metis/tools/primitives/`)

| Module | Role |
| :--- | :--- |
| `lattice.py` | Open-world capability lattice: implication closure, backward objective planning, bound-vs-claim semantics. |
| `data/capability_lattice.yaml` | What a capability *gives you* (implications), plus legacy `cap:*` aliases. |
| `data/primitive_kinds.yaml` | Kind -> consumes/produces/cost_profile. A lookup, **not** a gate: unknown kinds are recorded open-world. |
| `data/hop_library.yaml` | One entry per thing an operator does with a foothold (Redis raw-socket read, Vault KV read, Jenkins console, metadata IMDS, etcd, pod exec, DB RCE...) with the request and the oracle. |
| `data/objectives.yaml` | Default impact goals (admin access, cross-tenant read, code execution, secret-store read, cloud credential theft...). |
| `tools.py` | Tool surface: `record_primitive` (bindings + declared capabilities), `synthesize_attack_chains`, `plan_attack_objective`, `execute_attack_chain`, workflow states. |

Key semantics enforced in code:

- **Open world.** `add_primitive` accepts any kind slug. Known kinds take
  capabilities from the catalog; custom kinds declare `produces`/`consumes`.
- **Bindings over fiction.** A primitive stores the exchange that produced it
  (method, URL, headers, oracle). Secret-bearing headers are redacted at rest
  and re-derived from the registered principal on replay. An executable
  primitive with no binding is a `note` and never counts as held capability.
- **Backward planning.** `plan_attack_objective` searches from the goal over
  hop-library and blackboard edges and ends one of three ways: `reachable`
  (dispatch the plan), `surface_gap` (a producer the run never found - recipe
  feedback), or `hop_library_gap` (vocabulary gap - the engine's fault).
- **Provenance replay.** Unbound primitives whose capabilities a plan consumes
  are re-executed first, so variables and evidence are re-established.
- **Replanning.** A hop failure is classified (`auth_rejected`, `not_found`,
  `blocked_filter`, `unreachable`, `oracle_failed`, `auth_principal_missing`)
  with the corresponding graph-search response, never a blind retry.
- **Write hops are proposed, not executed** unless `approve_write=True` is
  passed for mutations confined to the agent's own test objects.
- **State-checked finish gate.** `finish_scan` synthesizes on every attempt and
  blocks on unexecuted chains or an open objective with a reachable hop; when
  no path exists the objective is reported as open instead of silently
  dropped. At 70% of a hunt budget, closing beats opening.

### 8A.2 Recipe runtime (`metis/skills/recipes/`)

| Module | Role |
| :--- | :--- |
| `schema.py` | Recipe dataclasses, loader, and lint: the eight laws, gate evaluability, branch resolution, capture contract. |
| `gates.py` | Expression parser/evaluator for gates and branch conditions. No `eval`; identifiers resolve against runtime state. |
| `runtime.py` | Per-run stage state (`recipes.json`), hypothesis seeding from `where` rows, gate evaluation, branch dispatch, `on_fail` actions, capture emission, and the shadow-mode probe gate. |

A recipe is one YAML file beside its skill
(`metis/skills/vulnerabilities/recipes/<class>.yaml`) with:

- `where` rows: situation -> mistake -> the one discriminating probe -> the
  kill signal. Each row is seeded as a hypothesis on the surface it matches.
- `stages`: `surface` first, `capture` last, every stage carrying a
  machine-checkable `gate` and an explicit `on_fail`.
- `capture.emits_primitive`: the kind, the capabilities the recipe declares
  (the agent does not type them), next-hop hints, and a required binding.

Five archetypes (`ladder`, `workflow`, `differential`, `channel`, `meta`) keep
the documents genuinely different instead of one shallow template: 13 ladder,
10 workflow, 6 differential, 6 channel recipes are bundled.

New tools: `get_recipe_playbook(class)` serves the current stage plus only the
reference sections that stage points to; `record_recipe_observation(...)`
evaluates the gate, advances/branches, or returns the `on_fail` action, and
emits the primitive at capture.

**Enforcement.** A class with a skill but no recipe is `recipe-incomplete` and
cannot be claimed as covered at finish. Every stage gate is lint-checked to be
runtime-evaluable. Test probes without a ledger hypothesis are counted in
shadow mode (`METIS_PROBE_GATE_ENFORCE=1` switches to refusal).

### 8A.2a Kill signals are falsifiable controls

A `where` row closes a line, so a weak kill is the most expensive error in the
corpus: it produces a confident *false negative*. A kill is therefore a
structured claim, not prose (`metis/skills/recipes/kill_control.py`):

| Field | Meaning | Rejected when |
| :--- | :--- | :--- |
| `mechanism` | the specific named defense and what it does | contains an absolute quantifier ("every", "never", "regardless of") - a mechanism names a thing, never its breadth |
| `observation` | what the probe response must literally show | names no checkable outcome (status, header, marker, diff, timing) |
| `control` | the positive control proving the probe detects weakness | absent, vague, or merely repeats the observation |
| `basis` | a primary source (RFC section, man page, vendor doc, CWE, or a `path/file.py:LINE` in this repo), or `target:` when the claim is this target's own observed behavior | missing, or `skill:` alone while the mechanism asserts general protocol/platform behavior |

Lint enforces all four. A plain-string kill parses as *unstructured* and fails
lint, so prose cannot creep back in.

A basis is graded by `metis/skills/recipes/basis.py`, because a citation that
cannot be checked is worse than none:

| Kind | Meaning | Accepted for |
| :--- | :--- | :--- |
| `primary` | external standard, man page, vendor doc, or repo source line | anything |
| `target` | this target's observed behavior (`target:` prefix) | implementation-specific claims, where no standard exists |
| `skill` | class prose only | a class convention; never a general protocol/platform claim |

A kill whose mechanism asserts general behavior (HTTP framing, a framework's
parser, a sanitizer's semantics) must cite `primary`. This is not bookkeeping:
three real errors in this corpus were exactly this shape - a claim that
`X-Content-Type-Options: nosniff` stops SVG XSS (it does not), that a 404
proves a shadow route is gone (it does not), and that the transmute helper
supports `text/plain` (it does not). Each was found by requiring the claim to
name its source. 19 probes were also corrected during this
pass because the original probe could not observe its own mistake.

Closure is coupled to the kill: a recipe-seeded hypothesis (one carrying
`seed_row`) cannot be marked `ruled_out` unless its evidence names an
observable **and** references the row's mechanism, with `kill_basis` recorded
(`metis/skills/recipes/closure.py`, enforced in `update_hypothesis`).

### 8A.3 Shared data tables (`metis/skills/data/`)

Authored once, referenced by recipes via `table_ref`: situations index,
payload ladders (XSS, SQLi dialects, SSTI engines, traversal encodings),
fingerprints (sanitizers, WAFs, servers), parser differentials, object id
shapes, business invariants, cloud metadata, auth flows, crypto oracles, CI
paths, Kubernetes escalation, severity rubrics.

### 8A.4 Run metrics

`run.json` gains `chaining_metrics` (primitives visible %, bound %, chains and
hops planned/executed, objectives met) and `recipe_metrics` (classes with
capture reached, probe-gate counts, probes per hypothesis). The finish
coverage summary carries per-class `recipe_accounting` (capture /
decisive_gate_failure / in_progress / not_attempted).

## 9. LLM Gateway, Fault Tolerance & Cost Governance

The LLM abstraction layer (`metis/llm/` and `metis/config/models.py`) unifies OpenAI-compatible APIs and LiteLLM backends, providing industrial-strength resilience against provider quirks.

### 9.1. Turn Guard & Model Sanitization (`_TurnGuardModel`)
Different LLM providers exhibit severe protocol anomalies that would crash standard agent frameworks:
1. **Duplicate Tool Call IDs**: Models like Google Gemini via LiteLLM reset tool call IDs to `exec_command:0` every turn. When historical turns contain duplicate IDs, strict providers (like Anthropic or OpenAI) reject subsequent requests. `TurnCallIdRewriter` rewrites duplicate call IDs dynamically in memory.
2. **Malformed JSON Arguments**: Models frequently output broken JSON in tool arguments. `describe_malformed_arguments` attempts heuristic repair and, if unfixable, replaces the argument with a structured error payload so the model can self-correct instead of throwing a fatal 400 error.
3. **Tool Call Throttling**: Runaway degenerate model loops emitting dozens of tool calls in a single turn are capped to `max_tool_calls_per_turn = 32`.
4. **Stream Stall Protection**: Standard request timeouts only protect against initial connection delay. If a model generates 3 tokens and stalls indefinitely, `stream_idle_timeout` and `stream_total_timeout` abort the hanging stream and trigger an automatic retry.

### 9.2. Automated Context Compaction (`metis/llm/compaction.py`)
As multi-turn pentest sessions progress, session histories grow to hundreds of thousands of tokens:
- When input token count approaches the model's context window limit (buffered by `compact_buffer_tokens = 20000`), the engine initiates compaction.
- Older turns are summarized into a structured `<conversation-checkpoint>` retaining:
  - Discovered architecture, open ports, and live routes.
  - Tested attack surfaces and confirmed defenses.
  - Active credentials, session cookies, and tokens.
  - Confirmed findings and open candidate leads.
- The latest turns (bounded by `keep_tokens = 8000`) are preserved verbatim, maintaining tool-call and tool-result pairing integrity.

### 9.3. Budget Policies: `stop` vs. `pause`
- **Cost Tracking**: `ReportUsageHooks` tracks exact token usage and financial cost ($ USD) per model call using LiteLLM pricing tables.
- **Policy `stop`**: As spend approaches `max_budget_usd`, warnings are dispatched to agents. At the ceiling, the scan terminates gracefully, allowing the root agent a final report generation turn.
- **Policy `pause`**: Instead of killing agents, reaching the budget parks all running agents (`budget_paused` status) before their next LLM request. In the interactive TUI or Cloud interface, the operator can inspect progress, top up credits or raise the budget (`coordinator.resume_budget()`), and unpark the agents without data loss.

---

## 10. Vulnerability Lifecycle, Deduplication & Reporting

**Validation gate (finder → root → validator)**: finder agents do not file
reports directly — `submit_vulnerability_candidate` stages a structured
candidate (pre-screening standalone technique primitives: rate-limit /
brute-force / CAPTCHA / enumeration observations are chain/coverage
material, never findings) and routes it to the root agent, which spawns one
independent validation agent (`role="validation"`) per candidate, regardless
of severity. A validator reproduces the candidate cleanly and
answers the hardcoded HumanReview gate — an 8-question required block on
`create_vulnerability_report` (independent reproduction, fresh exchange ids
disjoint from the finder's, demonstrated impact, counterevidence pass,
finding-class validity, scope, severity honesty, duplicate check) — before
the finding enters the bucket; a failed clean reproduction settles the
candidate as rejected via `reject_finding_candidate`. Only the scan-level finish gate reads the
candidate registry: `finish_scan` refuses while any candidate is unsettled
(`force=True` escape for budget-stopped runs), while finder agents may call
`agent_finish` with unsettled candidates — settlement is owned by the root
agent's validators. Should a second validator ever
file on an already-settled candidate (a root mistake), the extra run records a
corroboration instead of creating a duplicate report.

**Report mutation authority** follows the same split: validators and the root
agent may `update_vulnerability_report` / `delete_vulnerability_report` any
filed finding (severity corrected to demonstrated reality, late
counterevidence folded in, disproved findings withdrawn). Finder agents cannot
mutate a validated report — they route new evidence to the root agent, and a
validator applies it. A finder retains edit rights only over a report it
authored itself (its own dependency-CVE filing).

```mermaid
flowchart TD
    FindingDraft["Agent invokes create_vulnerability_report()"] --> SchemaVal["Validate Fields (CVE, CWE, CVSS Breakdown, Code Locations)"]
    SchemaVal --> HttpVal{"Carries http_exchange_ids?"}
    HttpVal -- Yes --> CheckCaido["Verify IDs in Caido Proxy SDK"]
    CheckCaido -- Missing IDs --> RejectDraft["Reject: Fake/Unverified Exchange IDs"]
    CheckCaido -- Valid IDs --> DedupeJudge["LLM Deduplication Judge (metis/report/dedupe.py)"]
    HttpVal -- No (Static/CVE) --> DedupeJudge
    
    DedupeJudge --> CompExist{"Matches existing finding root cause & endpoint?"}
    CompExist -- Yes (is_duplicate: true) --> RejectDedupe["Reject: Duplicate of VULN-XXXX (Suggest update_vulnerability_report)"]
    CompExist -- No (is_duplicate: false) --> AcceptFinding["Accept Finding & Assign ID (e.g., VULN-0001)"]
    
    AcceptFinding --> StoreState["Update ReportState Singleton & Notify Callbacks"]
    StoreState --> SaveArtifacts["Atomic Flush to Disk"]
    SaveArtifacts --> MarkdownReports["vulnerabilities/vuln-0001.md & penetration_test_report.md"]
    SaveArtifacts --> JSONReports["vulnerabilities.json & run.json"]
    SaveArtifacts --> SARIFExport["findings.sarif (SARIF 2.1.0)"]
    SaveArtifacts --> PDFExport["penetration_test_report.pdf (ReportLab)"]
```

### 10.1. LLM Deduplication Judge
When multiple subagents fuzz similar endpoints, duplicate findings are common.
- Metis executes a dedicated LLM prompt (`DEDUPE_SYSTEM_PROMPT`) comparing the candidate report against existing reports.
- **Duplicate Criteria**: Same technical root cause (e.g., unvalidated parameter), same endpoint/file, and same remediation patch.
- **Distinct Criteria**: Same vulnerability type on different endpoints (e.g., SQLi in `/login` vs `/search`), different parameters, or authenticated vs. unauthenticated vectors.
- If deemed a duplicate, the submission is rejected, and the agent is instructed to use `update_vulnerability_report` if it has discovered higher-impact evidence.

### 10.2. Finding Updates and Withdrawals
- **Revisions (`update_vulnerability_report`)**: Agents that discover new exploit chains, working PoCs, or refined patches update existing reports directly without duplicate penalties.
- **Withdrawals (`delete_vulnerability_report`)**: If further verification proves an earlier finding was a test artifact or intentional behavior, the finding is withdrawn with an explicit reason. Withdrawn reports are rendered in the TUI/viewer as withdrawn and excluded from final SARIF and failure gates.

### 10.3. SARIF 2.1.0 Compliance
In `metis/report/sarif.py`, Metis outputs fully compliant SARIF 2.1.0 (`findings.sarif`) for automated ingestion into GitHub Code Scanning, GitLab Security Dashboard, and ASPM platforms:
- Maps CVSS scores to GitHub `security-severity` scores (0.0–10.0).
- Encodes inline code patches into SARIF `fixes` containing verbatim `artifactChanges` and `replacements`.
- Maps findings lacking source lines (DAST findings) to logical locations or synthetic anchors (`SECURITY.md`) to guarantee GitHub SARIF parser compatibility.

---

## 11. User Interfaces: Headless, Go TUI, Web Viewer, Cloud

Metis provides four execution interfaces built on top of the same core runner:

1. **Headless CLI (`metis/interface/cli.py`)**:
   - Flag: `-n` / `--non-interactive`.
   - Designed for CI/CD pipelines (GitHub Actions, GitLab CI).
   - Rich terminal live status spinner and streaming finding panels.
   - Threshold exit gating (`--fail-on critical|high|medium|low|info`): returns exit code `2` if findings meet or exceed severity, `0` if clean, `1` on fatal error.
2. **Interactive Go TUI (`metis/interface/tui/`)**:
   - Compiled Go sidecar binary (`metis-tui`) built with the Bubble Tea framework.
   - Connected to Python via an asynchronous IPC socket server (`TuiBackendServer`).
   - Features: Real-time agent tree visualizer, live log stream, chat conversation view with root/subagents, finding inspector, budget controls, and pause/resume buttons.
3. **Local Web Viewer (`metis/interface/viewer/`)**:
   - Command: `metis view [<run_name>]`.
   - Python stdlib `ThreadingHTTPServer` serving a pre-built React/Vite SPA on `http://127.0.0.1:8000`.
   - Polls `/api/run` and disk artifacts every ~1s; allows interactive exploration of past and live scans, finding details, markdown previews, and PDF report downloads.
4. **Managed Cloud REST CLI (`metis/interface/cloud/`)**:
   - Command: `metis cloud ...`.
   - Interacts with the multi-tenant managed platform (`app.metis.ai`).
   - Features two-step pre-upload verification (`--dry-run --show-files --json` -> captures archive SHA-256 -> `--approve-sha256 <hash>`), domain ownership verification, credit top-ups, and organization management.

---

## 12. Repository Layout & Codebase Structure

```
Metis/
├── containers/                     # Container isolation definition
│   ├── Dockerfile                  # Kali Linux + security tools + Caido build
│   └── docker-entrypoint.sh        # Container init, caido startup, permissions
├── metis/
│   ├── agents/                     # Agent construction & prompts
│   │   ├── factory.py              # build_metis_agent(), make_child_factory()
│   │   ├── prompt.py               # Jinja2 prompt rendering & context builders
│   │   └── prompts/                # System & scope Jinja templates
│   ├── config/                     # Configuration & Model settings
│   │   ├── models.py               # MetisProvider, _TurnGuardModel, Codex
│   │   ├── settings.py             # Pydantic Settings models (LLM, Runtime, etc.)
│   │   └── loader.py               # Configuration loading & environment parser
│   ├── core/                       # Core execution & orchestration
│   │   ├── runner.py               # Top-level run_metis_scan() entrypoint
│   │   ├── agents.py               # AgentCoordinator, graph state, messaging
│   │   ├── execution.py            # run_agent_loop(), _run_until_lifecycle()
│   │   ├── hooks.py                # ReportUsageHooks, budget & turn tracking
│   │   ├── inputs.py               # Target resolution, diff scope, task builder
│   │   └── sessions.py             # SQLite session management & compaction
│   ├── interface/                  # User interaction surfaces
│   │   ├── main.py                 # CLI main entrypoint & subcommand router
│   │   ├── cli.py                  # Headless CI/CD terminal runner
│   │   ├── tui/                    # Go Bubble Tea TUI & Python backend IPC
│   │   ├── viewer/                 # Local React SPA web viewer & HTTP server
│   │   └── cloud/                  # REST client for app.metis.ai cloud API
│   ├── llm/                        # LLM gateway & resilience
│   │   ├── compaction.py           # Context window auto-compaction
│   │   ├── context_budget.py       # Token counting & model window mappings
│   │   └── request_log.py          # LlmRequestEvent tracing & metric sinks
│   ├── report/                     # Reporting & artifact generation
│   │   ├── state.py                # ReportState singleton & event callbacks
│   │   ├── dedupe.py               # LLM-assisted finding deduplication
│   │   ├── sarif.py                # SARIF 2.1.0 serializer
│   │   └── writer.py               # Markdown, JSON, and CSV writers
│   ├── runtime/                    # Sandbox & Proxy management
│   │   ├── session_manager.py      # Docker container lifecycle & workspace setup
│   │   ├── caido_bootstrap.py      # In-container Caido sidecar initialization
│   │   └── docker_client.py        # Docker API bindings & bind mounts
│   ├── skills/                     # Internal pentest knowledge packs
│   │   ├── vulnerabilities/        # Vulnerability-specific guides (IDOR, SQLi, etc.)
│   │   ├── tooling/                # Tool execution guides (nuclei, ffuf, etc.)
│   │   └── frameworks/             # Technology guides (Spring, Next.js, AWS, etc.)
│   └── tools/                      # Agent tool implementations
│       ├── agents_graph/           # create_agent, send_message, wait_for_agents
│       ├── proxy/                  # Caido GraphQL host tools (list/view requests)
│       ├── reporting/              # create/update/delete vulnerability reports
│       ├── coverage/               # record/update/list coverage ledgers
│       ├── threat_model/           # save/get/amend threat models
│       ├── notes/ & todo/          # Shared notes and private todo lists
│       ├── mcp/                    # Two-tier dynamic Model Context Protocol client
│       └── web_search/             # Exa / Perplexity live search integration
└── tests/                          # Comprehensive pytest test suite (100+ files)
```

---

## 13. Architectural Evaluation: Strengths, Bottlenecks & Strategic Improvement Vectors

This section provides an objective architectural assessment of Metis, highlighting core strengths, existing design bottlenecks, and high-impact improvement vectors for any AI evaluating this project.

### 13.1. Architectural Strengths
1. **True Autonomous Verification (No Hallucinated Flaws)**: By mandating that web findings match recorded request/response IDs in the Caido proxy sidecar, Metis virtually eliminates the LLM "hallucinated vulnerability" problem that plagues naive LLM pentesting wrappers.
2. **Crash Resilience & State Replay**: The decoupling of in-memory coordination from the `agents.db` SQLite store enables zero-loss scan resume (`--resume`), critical for long-running pentests that encounter network drops or API rate-limits.
3. **Decoupled Two-Tier MCP Architecture**: Rather than loading all external tool schemas into the LLM system prompt, the on-demand search and dispatch mechanism prevents prompt bloat and maintains high reasoning performance.
4. **Context Window Preservation**: Bounded tool outputs with automatic workspace filesystem spilling (`.metis_spill/`) ensure that noisy fuzzer output never blows out the LLM context.

### 13.2. Current Architectural Bottlenecks & Limitations
1. **Serialized Caido GraphQL Client**: In `metis/tools/proxy/tools.py`, all host-side proxy queries share a single `SharedCaidoClient` and its lock. When multiple parallel subagents simultaneously query the proxy (listing sitemaps, verifying request IDs), the lock serializes them — an intentional ceiling, because the underlying gql transport is not safe for concurrent use. Transport death no longer poisons the run (the holder reconnects and re-selects the same project), and the in-container supervisor restarts a crashed sidecar, but the single-flight lock remains the throughput bottleneck under many-agent load; a small client pool is the future fix vector.
2. **LLM Deduplication Overhead**: Every candidate finding incurs an independent LLM invocation (`DEDUPE_SYSTEM_PROMPT`). In scans where fuzzers trigger numerous similar anomalies, deduplication latency and LLM costs scale linearly with finding count.
3. **Strictly Hierarchical Tree Coordination**: Agent communication follows a strict parent-child tree. Subagents cannot dynamically subscribe to events (e.g., *"Agent A discovered valid admin credentials"*) via a pub/sub event bus; they must rely on the Root agent reading notes or relaying messages.
4. **Container Host Dependency**: Self-hosted execution requires a local Docker daemon socket with elevated volume permissions. This creates deployment friction in unprivileged Kubernetes pods, serverless runners, or locked-down CI environments without Docker-in-Docker (DinD).
5. **Static-to-Dynamic Synthesis Gap**: While white-box scans run SAST (`semgrep`) and dynamic scans run DAST (`nuclei`), the automated extraction of routes/controllers from source code into dynamic seed wordlists is currently left to unstructured agent reasoning rather than a deterministic pipeline.

### 13.3. High-Impact Strategic Improvement Vectors (For Evaluating AIs)

When analyzing Metis to suggest performance, effectiveness, and architectural improvements, prioritize the following vectors:

#### A. Deterministic Route & AST Synthesis Pipeline
- **Problem**: Agents spend valuable LLM tokens reading code to identify API routes and parameters manually.
- **Improvement**: Introduce an automated pre-flight static analysis worker that parses ASTs (via Tree-sitter / Language Server Protocol) to generate a normalized `routes.json` (methods, paths, parameters, auth middleware). Mount this directly into the workspace before the agent loop begins, giving dynamic fuzzing agents immediate, high-fidelity targets.

#### B. Hierarchical / Embedding-Based Finding Deduplication
- **Problem**: Invoking an LLM judge for every single candidate finding is slow and costly.
- **Improvement**: Implement a two-phase deduplication filter:
  - *Phase 1 (Deterministic/Embedding)*: Compute a locality-sensitive hash or vector similarity based on normalized endpoint URI, HTTP method, parameter name, and CWE. If similarity is < 0.3, it is definitively unique; if > 0.95 with identical location, it is definitively duplicate.
  - *Phase 2 (LLM Judge)*: Only ambiguous candidates (similarity 0.3–0.95) are routed to the LLM deduplication judge.

#### C. Event-Driven Agent Pub/Sub Mesh
- **Problem**: Subagents operate in semi-isolated silos; discovering credentials or auth bypasses in one agent requires waiting for root reconciliation.
- **Improvement**: Upgrade `AgentCoordinator` with an in-memory event bus (`publish(topic, payload)`, `subscribe(topic)`). Topics such as `credentials_found`, `waf_detected`, or `new_endpoint_discovered` would immediately broadcast high-priority system events to all active subagents, preventing redundant recon.

#### D. Connection-Pooled Concurrent Proxy Transport
- **Problem**: `_CAIDO_CALL_LOCK` serializes all proxy GraphQL calls on the host.
- **Improvement**: Refactor the Caido proxy integration to maintain an asynchronous HTTP client connection pool or query Caido's underlying SQLite database directly via read-only connections for non-mutating queries (`existing_request_ids`, `list_requests`).

#### E. Rootless / Ephemeral Sandbox Backends
- **Problem**: Heavy reliance on local Docker restricts cloud-native deployments.
- **Improvement**: Abstract the runtime layer (`metis/runtime/backends.py`) to support:
  - Rootless Podman or gVisor (`runsc`) for untrusted execution.
  - Ephemeral remote microVM sandboxes (e.g., Firecracker, Fly.io Machines, AWS ECS) via gRPC/HTTP transports, enabling zero-Docker CLI operation.

#### F. Automated Differential Patch Verification Loop
- **Problem**: Agents generate patches in `code_locations`, but automated verification depends on the agent remembering to re-test the exploit manually.
- **Improvement**: Implement an automated post-report hook that automatically applies the generated git patch in a branched sandbox workspace, re-runs the proving PoC script, and asserts that the exploit fails (confirming patch efficacy) without regression.

---
*Document generated for architectural analysis, autonomous evaluation, and system enhancement.*
