# Metis Console — Product & Architecture Plan

> Status: design proposal. Nothing here is implemented yet.
> Revised around the product vision: multiple engagements, a chat-first page per engagement, one dashboard for every finding, everything configurable from the UI, an account gate, and the interactive browser handoff working on a VPS.

## 0. What changed in this revision

| Area | Before | Now |
|---|---|---|
| Unit of work | "session" (a run) | **Engagement** (client/project) owning many runs; the chat page belongs to a run inside an engagement |
| Scope | one operator, one host | **Accounts, roles, engagement membership**, invite-only, audit trail |
| Settings | environment variables | **Schema-driven Settings UI**, BYO credential profiles, encrypted at rest, nothing hardcoded |
| Browser tool | returned `http://127.0.0.1:<port>/vnc.html`, unreachable from a VPS, unauthenticated | **Authenticated per-run subdomain route** through the gateway; URL rewritten at the source |
| Findings | per run, browsable | **Cross-engagement findings board** with triage state, ownership, export |
| UI bar | "extend the viewer" | Explicit design system, accessibility, state coverage, visual-regression gates |
| Effort | 2–3 weeks | **~7–8 weeks** for one experienced developer — the product scope grew, and pretending otherwise would be dishonest |

---

## 1. Product definition

**Metis Console** is the self-hosted control plane for Metis. It runs on one VPS, drives many concurrent engagements, and is reached from any browser.

- **Metis is the harness.** The operator brings the model, the proxy, the mailboxes, the callback service. The console must never ship a hardcoded key, endpoint, or mailbox.
- **Engagements are the organising object.** A client, a scope, a set of runs, a set of findings, a history.
- **The chat page is the product.** The TUI's single conversation view, but per engagement, with several of them live at once.
- **One dashboard for everything found**, across all engagements, with ownership and triage state.
- **The data belongs to the operator.** Local storage, local identity, full export, hard delete. Nothing about a finding leaves the host.
- **The login is the gate.** Accounts are created by the owner. No self-signup.

Non-goals for v1: public SaaS multi-tenancy, billing, SSO/OIDC, mobile apps, replacing the TUI (it keeps working off the same control plane).

---

## 2. Core objects

```
User ──member of──> Engagement ──has──> Run (scan) ──produces──> Finding
  │                     │                  │                      │
  │                     ├── scope          ├── transcript         ├── triage state (console-only)
  │                     ├── credential     ├── agent tree         └── evidence (proxy IDs, PoC)
  │                     │   profiles       ├── live events
  │                     ├── browser        └── artifacts (report, SARIF)
  │                     │   sessions
  │                     └── reports
  └── owns credentials, sessions, audit entries
```

| Object | Identity | Lives in |
|---|---|---|
| **User** | id, email, display name, role, status | SQLite |
| **Engagement** | id, slug, name, client, owner, members, status, scope | SQLite |
| **Run** | id, engagement_id, `run_name`, mode, budget, status, cost, model snapshot | SQLite (metadata) + `metis_runs/<run>/` (truth) |
| **Finding** | engine `id` per run + console triage record | `vulnerabilities.json` (truth) + SQLite (index, triage) |
| **Browser session** | run_id, host port, state, opened_at, opened_by | SQLite |
| **Credential profile** | id, scope (instance/user), kind, encrypted values | SQLite (ciphertext only) |
| **Audit entry** | actor, action, object, ip, outcome, timestamp | SQLite, append-only |

**One truth rule:** the engine's run directory is authoritative for scan content. SQLite indexes it, never rewrites it. Deleting a run deletes its directory and its index rows in that order.

**Naming, fixed once:** *engagement* (client/project) → *run* (one scan) → *finding*. Never "session" in the UI — that word already means an LLM session inside the engine.

---

## 3. Information architecture

```
/login                          entry gate

/                               Dashboard
/e/:slug                        Engagement overview  (scope · runs · findings · reports · members)
/e/:slug/runs/:runId            Run console         (the chat page)
/findings                       All findings, all engagements
/reports                        Reports and exports
/settings                       Instance settings
/settings/providers             LLM · proxy · mailboxes · callbacks · web search
/settings/users                 Accounts, invites, roles
/settings/audit                 Audit log
/settings/data                  Retention, export, delete, telemetry
```

**Persistent left rail**, present on every page: engagement list with a live dot for running scans, cost-so-far, open-finding counts. This is the "multiple engagements running" surface — it never disappears, so switching between live engagements is one click.

### 3.1 Dashboard

- Four KPIs: live runs, open findings by severity, spend today vs ceiling, runs completed this week.
- Engagement cards: client, status, last activity, live run, severity bar, owner avatars.
- Activity feed: findings validated, runs finished, budget pauses, browser desktops opened.
- One primary action: **New engagement**. Secondary: resume a paused run.

### 3.2 Engagement page

Header: name, client, status, scope chip, members.
Tabs: **Overview** (scope, targets, latest findings, cost trend) · **Runs** (history table, new scan) · **Findings** · **Reports** · **Settings** (overrides) · **Members**.

Scope is editable here — it feeds the scan form's defaults and the engagement report.

### 3.3 Run console — the chat page

```
┌ breadcrumb · status pill · budget gauge · pause/resume · stop · open browser ┐
├──────────────┬───────────────────────────────────────┬───────────────────────┤
│ agent tree   │ transcript                            │ Findings │ Browser    │
│ root         │  system · assistant · tool · user     │ Logs     │ Coverage   │
│ ├ recon-1 ●  │  (virtualized, jump-to-agent)         │           │            │
│ └ web-2 ⏸    │                                       │           │            │
│              ├───────────────────────────────────────┤           │            │
│              │ composer  → to: root ▾   [send]        │           │            │
└──────────────┴───────────────────────────────────────┴───────────────────────┘
```

Behaviour that must match or beat the TUI:

- **Per-agent threads.** Every event already carries `agent_id`; clicking an agent filters the transcript to its thread. The composer targets the selected agent (root by default).
- **Streaming without jumping.** Scroll anchoring; when the user scrolls up, a "N new events" pill instead of a yank.
- **Tool calls as cards**, reusing the 20 renderers in `components/live/tool-renderers/`. Long output collapses with "show all" backed by a byte range, not a truncated string.
- **Findings appear live** in the right pane, with a jump link to the agent that reported them.
- **Budget state is explicit**: the top bar shows spent / ceiling and a paused banner with **Resume and raise to $X**, which is one engine call.
- **Setup becomes a form**: targets, instruction, mode, budget, scope, diff base, workspace mount confirmation — the TUI's start screen, rearranged as a wizard that can be saved as a preset.

---

## 4. Architecture

```mermaid
flowchart TB
    B["Browser<br/>console · run pages · browser desktops"]

    subgraph VPS["VPS (single host)"]
        CADDY["Caddy<br/>TLS · console.example.com<br/>*.b.example.com"]

        subgraph GW["metis web — gateway"]
            HTTP["HTTP API + SSE"]
            AUTH["Auth · roles · audit"]
            DB[("SQLite<br/>WAL · single writer")]
            SEC["Secret store<br/>Fernet · master key 0600"]
            PROXY["noVNC tunnel<br/>HTTP + WebSocket"]
            SUP["Supervisor<br/>spawn · adopt · reap"]
        end

        subgraph W1["worker · run A"]
            C1["TuiController + protocol v3"]
        end
        subgraph W2["worker · run B"]
            C2["TuiController + protocol v3"]
        end

        D1["sandbox + Caido + noVNC"]
        D2["sandbox + Caido + noVNC"]
        DISK[("data/<br/>engagements/<slug>/metis_runs/<run>/")]
    end

    B --> CADDY
    CADDY --> HTTP
    CADDY --> PROXY
    HTTP --> SUP
    SUP --> W1
    SUP --> W2
    W1 --> D1
    W2 --> D2
    W1 --> DISK
    W2 --> DISK
    PROXY --> D1
    PROXY --> D2
    HTTP --> DB
    HTTP --> SEC
```

**Layers**

1. **Worker** — one process per run. Reuses `TuiController`, `TuiLiveView`, `TuiBackendServer`, protocol v3. Exposes the framed protocol on loopback with a per-worker token; the gateway dials it as the Go TUI would. Reattach = accept a new connection and instantiate a fresh `TuiBackendServer` (the latch in `activated` forbids reuse).
2. **Gateway** — one process. Owns SQLite, secrets, auth, supervision, SSE fan-out, the noVNC tunnel, and static assets. Threads, not asyncio: `TuiBackendServer` runs its own loop inside each worker, so the gateway only needs blocking reads plus per-client queues.
3. **SPA** — extends `metis/interface/viewer/frontend`.

**Zero new runtime dependencies.** `sqlite3`, `hashlib.scrypt`, `hmac`, `http.server` are stdlib; `cryptography` (Fernet) and `reportlab` are already in `pyproject.toml`. No ASGI stack means no PyInstaller hidden-import work and no change to `metis.spec`.

**Worker working directory** decides where `metis_runs` lands (`metis/core/paths.py` bases runs on `Path.cwd()`). Spawn every worker with `cwd = <data>/engagements/<slug>`, and per-engagement run storage and isolation come free.

**SQLite discipline:** only the gateway writes the database. Workers write their run directory and nothing else. That removes every multi-process lock question before it starts.

---

## 5. Control plane

### 5.1 Protocol reuse

Worker ↔ gateway stays byte-identical to TUI traffic: `hello` → `ready`, then `state`, `collection_bootstrap`, `collection_delta`, `command_result`. The gateway caches the latest state and collections per run and fans them out to every attached browser; a new browser gets a snapshot immediately, then deltas.

### 5.2 Command surface

Existing (`TuiController.handle`): `setup.add_target`, `setup.set_instruction`, `setup.start`, `setup.confirm_mount`, `agent.send_message`, `agent.stop`, `viewer.open`, `app.quit`.

| New command | Engine hook | Product need |
|---|---|---|
| `scan.pause` | `coordinator.pause_budget()` | Pause from the console; agents park before their next paid call |
| `scan.resume` | `coordinator.resume_budget(max_budget_usd=…)` | Resume and raise the ceiling in one action |
| `scan.set_budget` | `hooks.set_max_budget_usd` (already wired) | Live budget edits |
| `scan.stop` | new: cancel the scan task, keep the process | "Stop run" without killing the worker that serves its transcript |
| `scan.set_duration` | `coordinator.set_hunt_duration(…)` | Change the hunt window from a control, not by parsing chat |
| `models.list` | settings + provider catalogue | Model switch in the run wizard |
| `files.list` / `files.read` | run dir, path-constrained | Inspect PoCs and logs without shell access |

Two engine details that decide whether pause looks honest:

- `pause_budget()` is scan-level: it sets a flag and each agent parks at its **next** LLM call. Agent statuses lag by one call, and `snapshot()` carries no paused flag today — add `operator_paused` / `budget_paused` fields or the UI cannot tell "paused" from "thinking".
- `resume_budget(max_budget_usd=…)` bumps `resume_epoch`, waking every parked agent and optionally replacing the ceiling. One button, two effects; label it "Resume and raise to $X".

Add these to `TuiController`, not a web-only layer. The Go TUI then inherits the same buttons, and there is one contract to test.

### 5.3 Browser transport

SSE for server→browser (`state`, `collection`), POST for commands, `Last-Event-ID` mapped to protocol revisions. Reasons: no upgrade plumbing, automatic reconnect, one reducer shape shared with the TUI's, and ~40 lines of stdlib server. Heartbeat comment every 15 s, `X-Accel-Buffering: no`, compression off on the stream.

---

## 6. The interactive browser handoff

This is the part most likely to be hand-waved. It cannot be, because the desktop holds **logged-in sessions to the target** — it is the most sensitive surface in the product.

### 6.1 What exists

- `launch_interactive_browser_gateway` (`metis/tools/principals/tools.py`) starts Xvfb + fluxbox + x11vnc + websockify + three Chromium profiles inside the sandbox, then returns `vnc_url` to the agent, which prints it into chat.
- The container exposes noVNC on 6080; Docker publishes it to **`127.0.0.1:<host_port>`** (`metis/runtime/docker_client.py`), preferring `METIS_NOVNC_HOST_PORT` (default 6080) and falling back to a random port when 6080 is taken.
- `resolve_novnc_url` (`metis/runtime/session_manager.py`) builds `http://<host>:<port>/vnc.html?autoconnect=true&resize=scale`.

### 6.2 Why that breaks on a VPS with several engagements

| Problem | Consequence |
|---|---|
| URL points at `127.0.0.1` | Unreachable from the operator's browser |
| Fixed preferred port 6080 | Runs collide; ports become random and undocumented |
| No authentication on noVNC | Anyone who reaches the port owns a logged-in target session |
| URL is printed into chat by the agent | The only URL the operator ever sees is the internal one |
| Port lives and dies with the container | Stale links, no way to tell "expired" from "starting" |

### 6.3 Design

**Allocation.** Every console-managed run gets `METIS_NOVNC_HOST_PORT=0` (ephemeral). The host port is read from `resolve_exposed_port(6080)` when the tool fires, and recorded in `browser_sessions`. Nothing listens on a public interface: Docker keeps the binding on `127.0.0.1`.

**URL rewriting at the source.** `resolve_novnc_url` gains one optional template (env `METIS_NOVNC_PUBLIC_TEMPLATE`, e.g. `https://{run_slug}.b.{domain}/vnc.html?autoconnect=true&resize=scale`). Set by the gateway when it spawns the worker; unset leaves CLI/TUI behaviour untouched. Rewriting in the SPA instead would be cosmetic — the agent's own message would keep printing an unreachable URL.

**Routing.** One wildcard on the domain **you own**. Say you own `acme.com`; then `*.b.acme.com` points at the gateway, and each run gets its own host:

```
console.acme.com        the console itself
acme-01.b.acme.com      browser desktop for run acme-01
retest-7.b.acme.com     browser desktop for run retest-7
```

The `.b.` is only a label for "browser" — `desk.acme.com` or `vnc.acme.com` work identically, and the value is a setting, not a constant. It is **not** a Metis-owned domain; nothing in the console talks to `metis.ai`. The gateway resolves the subdomain to a run, authorises the request, and tunnels to `127.0.0.1:<port>` — plain HTTP plus a raw socket splice for the `Upgrade: websocket` request noVNC opens at `/websockify`.

Subdomain routing, not a path prefix: noVNC loads its assets from `/app/…` and computes its websocket path from the host root. A `/b/<run>/` prefix needs HTML/JS rewriting that breaks on the next noVNC release. Rejected.

```mermaid
sequenceDiagram
    participant A as Agent (worker)
    participant G as Gateway
    participant B as Browser

    A->>G: tool result {vnc_url, host_port}
    G->>G: upsert browser_sessions(state=ready)
    B->>G: GET /api/runs/{id}/browser/handoff (session cookie)
    G->>G: authorise membership + run alive
    G-->>B: 302 https://<slug>.b.<domain>/vnc.html?ticket=<60s, single-use>
    B->>G: GET /vnc.html?ticket=…
    G->>G: consume ticket, set host-scoped cookie
    G-->>B: 302 /vnc.html?autoconnect=true&resize=scale
    B->>G: GET /app/*  → tunnel → 127.0.0.1:port
    B->>G: WS /websockify → tunnel
    G->>G: check session + membership on every request
```

**Authorisation on every request, not just the ticket.** The gateway is in the data path, so it re-checks the session cookie and engagement membership for assets and for the WebSocket upgrade. A ticket that leaks after use is already dead; a cookie from a removed member stops working within one request.

**Lifecycle.** Desktop dies with the container. The UI reflects three states — `starting` (port assigned, `/vnc.html` not answering yet), `ready`, `expired` (run finished) — instead of showing a dead link. Opening and closing a desktop is audited.

**UI.** The tool result renders as a first-class card, not a URL in prose: *"Interactive browser ready — 3 profiles (A/B/C)"*, a primary **Open desktop** button, a copy-link action, and a note that it closes with the run. The raw URL is never displayed.

**Caps and hardening.** Max 2 concurrent desktops per engagement, 6 per instance (each is a full Chromium desktop). No iframe embedding — `X-Frame-Options: DENY` everywhere, desktops open in their own tab. Session cookie is `HttpOnly; Secure; SameSite=Lax`.

**Deployment prerequisite — confirmed.** A wildcard DNS record and certificate for `*.b.acme.com` (your domain, DNS-01). One record covers every run you will ever create; there is no per-scan DNS work. That removes the fallback path from v1; a dedicated public port range (6200–6299) stays documented as the escape hatch for an IP-only install, but is not built.

---

## 7. Settings and credentials

The rule: **if it changes behaviour, it is in Settings.** No model id, mailbox, proxy host, port, path, or limit is hardcoded in the server or the SPA.

### 7.1 What the engine already models

`metis/config/settings.py` is a clean schema to generate forms from:

| Group | Key settings | Secret |
|---|---|---|
| `llm` | model, api_type, api_base, extra headers/body, reasoning effort, timeouts, caching | api_key |
| `dedupe` | dedupe model, api_base | api_key |
| `runtime` | sandbox image, backend | — |
| `context` | auto-compact, token budgets | — |
| `integrations` | web search provider, Perplexity/Exa/Postman keys | keys |
| `callback` | interactsh server, domain, token | token |
| `mailbox` | IMAP host/port, profiles A/B/C (email + password + host/port) | passwords |
| `proxy` | enabled, provider, server, username | password |
| `telemetry` | enabled, timings | — |

Console-only groups: routing (domains, TLS), limits (concurrency, budget ceiling, retention), notifications, auth policy.

### 7.2 Credential profiles, not global keys

- A **profile** is a named bundle: `llm/openrouter-glm`, `mailbox/client-acme`, `proxy/webshare-eu`.
- Scope: **user** by default. The operator brings their own LLM, proxy and mailbox credentials — that is the product's model, and it keeps spend and blast radius on the person who started the run. **Instance** profiles remain available for services an owner chooses to share, but they are the exception, not the default.
- An engagement selects profiles; a run snapshots which profile id and which resolved model it used (never the key).
- Resolution order: run override → engagement → user default → instance default → process environment. The UI shows the effective value and its source on every field.

### 7.3 How settings reach the engine

The engine is environment-first (`load_settings`: env > `~/.metis/cli-config.json` > defaults). So the gateway **materialises a per-run environment** from the resolved profiles and passes it only to that child process. It never edits the global config file, never mutates `os.environ` in the gateway.

- Keys the profile does not define are omitted, so a value set in the systemd unit still applies — and the Settings UI marks that field **"set by environment (locked)"** rather than pretending the edit took effect.
- Per-run env is visible in `/proc/<pid>/environ` to the same OS user. Acceptable for a single-operator host. For multi-user hosts, run workers under per-user OS accounts — or state the limitation.
- ChatGPT subscription auth (`~/.metis/subscription-auth.json`) is per-instance, not per-console-user. Multi-user installs should use API keys.

### 7.4 Secret storage

- Fernet (already a dependency), one master key at `<data>/master.key` (0600) or `METIS_WEB_MASTER_KEY` from a secret manager. Per-value encryption, `key_version` column for rotation.
- Write-only in the API: reads return `{set: true, last4: "9f2a"}`. Plaintext never crosses the wire after save, never enters logs, never lands in the audit table.
- Redaction test: a saved secret must not appear in any API response, log line, or error message — automated, not manual.

### 7.5 The Settings UI itself

- **Test connection** per profile, calling the real path: `preflight_model_connection()` for LLM (it is a paid call — show the cost), IMAP login for mailboxes, an HTTP CONNECT probe for proxies, a ping for interactsh.
- Validation on blur, not on save; save is disabled with a reason, never silently failing.
- Diff view before saving an instance-wide change ("3 engagements use this profile").
- No raw JSON editors in the primary path; advanced fields behind "Advanced".

---

## 8. Identity, roles, audit

**Entry gate, owner-created accounts only.**

- Bootstrap: `metis web init` creates the owner and prints a one-time setup token. No email dependency for first login.
- Invites: owner/admin creates a user (temporary password shown once) or a single-use invite link valid 24 h; optional delivery through instance SMTP.
- Login: email + password, `hashlib.scrypt` (per-user salt, constant-time compare), per-IP and per-account backoff, 15 s minimum response under failure, optional TOTP (RFC 6238 implemented with `hmac` — no new dependency) with recovery codes.
- Sessions: server-side rows, `__Host-mc_session` cookie, idle 12 h / absolute 7 d, "sign out everywhere", session list with device + IP.
- CSRF: double-submit token + `Origin` check on every mutating request. CSP `default-src 'self'`; no inline scripts.
- Password reset: admin-issued one-time link (self-service reset only when SMTP is configured).

| Role | Scope | Can |
|---|---|---|
| Owner | instance | everything, including deleting the instance data |
| Admin | instance | users, settings, all engagements |
| Operator | assigned engagements | create runs, steer, stop, triage findings, open desktops |
| Viewer | assigned engagements | read findings, transcripts, reports; no control |

Engagement membership is separate from the instance role: an admin can see every engagement, an operator only the ones they belong to. Enforced server-side on every route, including the noVNC tunnel and SSE stream — not only in the SPA.

**Audit** (append-only): login success/failure, invite, role change, settings change (field names, not values), run start/stop/pause, agent message, desktop open/close, export, delete. Fields: actor, action, object ids, IP, user agent, outcome, timestamp. Filterable in `/settings/audit`; exportable.

---

## 9. Data ownership and isolation

**Storage layout**

```
<data>/
  console.db                 # SQLite, WAL
  master.key                 # 0600
  engagements/<slug>/
    engagement.json          # scope, targets, presets
    metis_runs/<run>/        # engine artifacts, untouched
    exports/                 # generated zips
  attachments/               # uploaded scope files, wordlists
```

**Ownership promises, and how each is kept**

| Promise | Mechanism |
|---|---|
| Findings never leave my server | No relay, no cloud calls for reports; the only outbound traffic is to the target, the model provider, and services the engagement configured |
| I can take everything with me | Per-engagement and whole-instance export: report (PDF/DOCX), SARIF, findings JSON, transcripts, raw artifacts |
| Deleting means deleting | Hard delete removes run dirs, exports, browser sessions, findings rows; audit keeps actor/action only, no content |
| Retention is mine | Per-engagement retention (days or "keep forever"), enforced by a nightly sweep with a dry-run preview |
| Telemetry is visible and opt-in | Console-managed runs get `METIS_TELEMETRY=0` by default; admin can enable, and the settings page lists exactly what would be sent |

Two things in the repo contradict the promise today and must be addressed in the console:

1. The viewer states *"Your findings stay on your machine… never uploaded or stored by Metis"* (`App.tsx`), while email verification and report sending proxy through `METIS_APP_URL` (`metis/interface/viewer/auth.py`). The console must not reuse that relay: identity and report delivery are local. The copy then becomes true for a self-hosted server.
2. `METIS_TELEMETRY` defaults to on in `TelemetrySettings`. A console-managed run should start with it off.

**Isolation, stated honestly.** Accounts, roles, routes and per-engagement directories isolate users logically. They do **not** isolate OS resources: all workers run as one Unix user against one Docker daemon, and Docker access is root-equivalent. That is fine for a team of trusted operators; it is not a safe boundary for paying customers sharing an instance. If the product ever sells access, one gateway per tenant (or rootless Docker per tenant) is the prerequisite — not a settings toggle. The confirmed deployment is **one trusted internal team on one instance**, so logical isolation is the contract, and `/settings/users` states that boundary instead of implying tenant-grade isolation.

---

## 10. The UI quality bar

"No AI slop" is enforceable only if it is written down and gated. This is the standard.

**Design language.** Dense, quiet, operational. Reference points: Linear, Stripe admin, Vercel dashboards — not marketing pages. One accent colour, semantic severity colours already used by the engine (`critical/high/medium/low`), neutral greys, no gradients as decoration, no glassmorphism, no oversized hero headings, no emoji as icons.

**Tokens.** 4 px base unit, 8 px rhythm; type scale 12/13/14/16/20/24 with Inter (UI) and JetBrains Mono (IDs, code, logs); radii 4/6/8; two elevation levels; light and dark from the same tokens; contrast checked, not eyeballed.

**Components.** Radix primitives (dialog, menu, tooltip, tabs, popover, toast) + Tailwind. No bespoke modal, no bespoke dropdown, no one-off date picker. A small internal `components/ui/` layer, or the fourth page will invent a fifth button style.

**Every async surface has four states** — skeleton, empty (with the next action), error (cause + retry + trace id), and partial (streaming). A spinner covering the whole page is a defect.

**Streaming rules.** Scroll anchoring in the transcript; "N new events" pill when the user is scrolled up; no layout shift when a tool card expands; timestamps stable; ids monospaced and copyable.

**Accessibility.** WCAG 2.2 AA, visible focus rings, full keyboard navigation, shortcuts (`g d`, `g f`, `/`, `j/k`), `aria-live="polite"` for new findings but never for token streams, `prefers-reduced-motion` respected.

**Responsive.** 360 → 1920. Desktop is the product; tablet can steer; phone is read + one action (pause/stop), never a squeezed admin form.

**Performance budgets.** Initial route JS < 250 KB gzipped, route-level code splitting, virtualized transcript, no re-render of the agent tree on every token, SSE backpressure with a bounded queue and coalescing.

**Copy.** Sentence case, no exclamation marks, no "Oops". Errors say what happened and what to do. Destructive actions name the object.

**Gates, in CI.** Playwright end-to-end for login → create engagement → start run → steer → pause/resume → open desktop handoff → export. `axe` accessibility checks. Visual snapshots at 390 / 768 / 1440 for every core screen. A PR that changes a screen without updated snapshots fails.

**Anti-slop checklist** (reject in review): purple/blue gradient hero, emoji icons, inconsistent radii, three shades of the same grey, fake charts with lorem data, "Coming soon" buttons, dead links, unlabelled icon buttons, hover-only actions on touch, table without empty state, modal on modal.

---

## 11. Deployment

### Hosting target: one instance, not a cluster

The console is a single-host supervisor: it owns a Docker daemon, spawns workers that bind-mount local directories, keeps metadata behind one SQLite writer, and publishes each desktop to `127.0.0.1` on the host. Clusters and Kubernetes fight all four.

| Shape | Verdict |
|---|---|
| **Single VPS instance** | Yes. The workload is bursty I/O and local containers, not horizontal compute |
| **Cluster of VPS** (balancer + shared storage) | Not now. Requires a shared filesystem, an external database, and session affinity to split a single-writer app |
| **Kubernetes** | No. The sandbox needs Docker-in-Docker with `NET_ADMIN`/`NET_RAW`, privileged pods and host networking, plus a control-plane rewrite to discover pods instead of local ports |

| Load | Spec |
|---|---|
| 2 concurrent runs | 8 vCPU / 16 GB / 160 GB NVMe |
| 3 concurrent runs + desktops (default) | 12 vCPU / 32 GB / 320 GB NVMe |
| 5–6 runs | 16 vCPU / 64 GB — or a second box, which is usually the better buy |

Requirements: x86_64 KVM, Ubuntu 24.04 LTS, dedicated (not shared or burstable) vCPU, a dedicated IPv4, daily snapshots, ≥20 TB egress. Revisit orchestration only when one team becomes many tenants — and even then, one VM per tenant beats one cluster for everyone.

**Reference host (provisioned):** Vultr High Frequency — 12 vCPU / 48 GB / 768 GB NVMe / 8 TB, Miami US, Ubuntu 24.04 LTS x64, automatic backups, `140.82.24.88`, label `Metis`. Start at `--max-concurrent 4` and a desktop cap of 4; the 5–6 run row above is this host's ceiling, not its default. The region is chosen for US targets: console latency is fine from anywhere, the interactive desktop is not.

```ini
# /etc/systemd/system/metis-web.service
[Service]
User=metis
WorkingDirectory=/srv/metis
Environment=METIS_WEB_DATA=/srv/metis/data
Environment=METIS_WEB_DOMAIN=console.example.com
Environment=METIS_WEB_BROWSER_DOMAIN=b.example.com
Environment=METIS_NOVNC_PUBLIC_TEMPLATE=https://{run_slug}.b.example.com/vnc.html?autoconnect=true&resize=scale
EnvironmentFile=/etc/metis/web.env        # master key, SMTP
ExecStart=/usr/local/bin/metis web --host 127.0.0.1 --port 8787 --max-concurrent 3
Restart=on-failure
```

```
console.example.com {
  reverse_proxy 127.0.0.1:8787 { flush_interval -1 }
}
*.b.example.com {
  reverse_proxy 127.0.0.1:8787 { flush_interval -1 }
  tls { dns cloudflare }   # wildcard via DNS-01
}
```

- One host, one Docker daemon, one gateway. Scans keep running across gateway restarts (workers adopt on boot).
- Sizing: worker ~400 MB + sandbox 2–4 GB per concurrent run. 16 GB comfortable at 3, 8 GB at 2.
- Backup: `console.db` (SQLite `.backup`, not a file copy) + engagement dirs; test restore, not just backup.
- Upgrade: stop gateway, leave workers, replace binary, start, reattach. DB migrations run before the HTTP listener opens.
- Nightly: prune exited containers, sweep retention, vacuum DB, rotate audit export.

---

## 12. Roadmap

| Milestone | Scope | Exit criteria | Size |
|---|---|---|---|
| **M0 Foundations** | CLI `metis web`, gateway shell, SQLite schema + migrations, design tokens + `components/ui/`, worker spawn, SSE attach to one run | One CLI-started run is watchable and steerable in a browser, behind a login | 1 wk |
| **M1 Engagements** | Engagement CRUD, run wizard, dashboard, left rail, run console (agent tree, thread filters, tool cards, composer), run history | Three engagements with live runs, switched in one click | 1.5 wk |
| **M2 Settings** | Profile model, encrypted store, per-run env materialisation, schema-driven forms, test-connection, environment-lock display | A new model/mailbox/proxy is usable in 60 seconds with no file edit | 1.5 wk |
| **M3 Browser handoff** | Ephemeral ports, public template, wildcard route + ticket + tunnel, browser card, caps, audit | Two runs' desktops open simultaneously, from a laptop, authenticated, and expire cleanly | 1 wk |
| **M4 Accounts & data** | Invites, roles, membership enforcement, audit log, export/delete, retention, telemetry off | A viewer account sees only its engagement; export restores elsewhere | 1 wk |
| **M5 Findings & polish** | Findings board, triage state, global search, engagement report rollup, notifications, mobile, a11y + visual gates | CI green on Playwright/axe/snapshots; a full engagement run end-to-end without the TUI | 1.5 wk |

**~7.5 developer-weeks** sequentially; ~4–5 calendar weeks with two people if M2 and M5 are split. Earlier estimate of 2–3 weeks was for a single-user viewer-with-controls — that is M0–M1 only.

---

## 13. Risks and traps

1. **noVNC is unauthenticated by design.** Every path to it must pass the gateway. Never publish the host port, never let Caddy proxy straight to it, never put the port in a URL a user sees.
2. **Desktop sessions hold logged-in target accounts.** Treat the tunnel like a credential: short tickets, membership check per request, audit open/close, kill on run stop.
3. **Docker socket is root.** The gateway must not expose an endpoint that can start an arbitrary container or mount an arbitrary host path. Workspace mounts come from an allowlist, never from a browser field.
4. **Secret leakage through environment.** `/proc/<pid>/environ`, crash dumps, and child process trees. Redact on the way out; consider per-user OS accounts before multi-user.
5. **Port collisions.** `METIS_NOVNC_HOST_PORT` defaults to 6080 and silently falls back — always 0 for console runs, and record what Docker actually assigned.
6. **Relative asset base.** `vite.config.ts` uses `base: "./"` for ephemeral-port serving. Deep links like `/e/acme/runs/12` need `base: "/"` (or hash routing). Decide in M0; it silently breaks refresh otherwise.
7. **Two delta implementations drift.** Extract the change tracking from `TuiBackendServer` into a shared `ProjectionFeed` used by TUI and web, or accept duplicated findings in the transcript.
8. **`TuiBackendServer` is single-activation.** A fresh instance per connection, or reattach after a gateway restart silently dies.
9. **`app.quit` cancels the scan.** It must not be reachable from the web; `scan.stop` is a different path that keeps the worker alive to serve the transcript.
10. **SQLite write contention.** Single writer thread in the gateway; WAL; workers never touch the DB.
11. **Report generation is slow.** `reportlab` in a request handler will block SSE. Generate in a worker thread with a job row.
12. **Terminology drift.** "Engagement", "run", "session" will blur in code review. Fix the names in the schema first.
13. **Preflight costs money.** A "test connection" LLM call is a real paid request; show it in the UI.
14. **Retention versus evidence.** Findings need their evidence; sweeping run dirs too aggressively leaves findings without PoCs. Retention must consider the finding index.

---

## 14. Decisions taken

1. **Engagements are first-class**, persisted in SQLite; runs belong to exactly one engagement; engine run dirs remain the authoritative artifact store.
2. **Process per run**, gateway as supervisor; no multi-run Python process.
3. **Protocol v3 unchanged**; new commands added to `TuiController` and shared with the Go TUI.
4. **SSE + POST over stdlib HTTP**; no ASGI dependency in the shipped binary.
5. **Zero new runtime deps** — SQLite, scrypt, Fernet (already present), reportlab (already present).
6. **Owner-created accounts only**; local identity; the viewer's cloud relay is not reused.
7. **BYO credential profiles** at instance or user scope; per-run environment materialisation; environment overrides surface as locked fields, never silently ignored.
8. **Interactive desktops on their own authenticated subdomain** behind the gateway; noVNC ports stay bound to loopback.
9. **Console-managed runs default to telemetry off.**
10. **Radix + Tailwind, dense data UI**, light and dark, with visual-regression gates in CI.
11. **Wildcard DNS confirmed**: browser desktops live on `*.b.<domain>` with a DNS-01 certificate. The port-range fallback is not built.
12. **One trusted internal team per instance**: logical isolation only, and the users page says so. Tenant isolation is a separate product, not a milestone.
13. **BYO credentials by default**; instance profiles are opt-in for services the owner wants to share.
14. **No public or client-facing links in v1** — every route is behind the login; export is how work leaves the instance.
15. **TOTP available, optional**, recommended for owner and admin accounts.

## 15. Resolved questions

| Question | Answer | Effect on the build |
|---|---|---|
| Public hostname vs private network | Wildcard domain they control | M3 uses subdomain routing; no port-range work; Caddy DNS-01 is a deploy prerequisite |
| Who logs in | Trusted internal team | Logical isolation is the contract; tenant hardening out of scope |
| Who supplies credentials | Each operator brings their own | User-scoped profiles are the default path in M2; instance profiles become an admin extra |
| Client-facing sharing | None in v1 | No tokenized public routes; reports stay behind the login, export covers delivery |

**Still open, smaller:** default retention window (proposal: 180 days, per-engagement override), whether an engagement may run two scans concurrently (proposal: yes, cap 2), and which notification channels ship first (proposal: webhook + email, Slack/Telegram later).

---

## 16. Delivery phases (tracked here, not in chat)

A phase is complete only when its tests pass and every control on its screens does something real.

| Phase | Scope | Exit test | State |
|---|---|---|---|
| **A — Engine bridge** | Worker process, protocol-v3 client, supervisor, run API, SSE stream, CSRF | A real worker is spawned, attached, commanded, and streamed; 37 tests | **Done** |
| **B — Console UI** | React/Vite/Tailwind app: login, dashboard, new-run form, run console (agent tree, markdown transcript, SSE, composer) | Claude drives a run through the browser; lint + build + Playwright smoke | Done — 16/16 Playwright (desktop 1440 + Pixel 7), 38 backend tests, bundle committed |
| **C — Engagements** | Migration, CRUD, left rail, runs belong to engagements, findings board | Two engagements, findings aggregated across both | Done — schema v2, CRUD, rail (inline + drawer), run scoping, findings board; 47 backend + 22 Playwright |
| **D — Settings** | Credential profiles, encrypted store, per-run env, test-connection, env-lock display | New model/mailbox/proxy usable in 60 s, no file edits | Done — Fernet store, masked API, env injection, real probes (HTTP/TCP/IMAP), env-lock panel; 64 backend + 30 Playwright |
| **E — Accounts & data** | Invites, roles, membership on every route, audit, export/delete, retention | A viewer sees only their engagement; export restores elsewhere | Done — roles, accounts, audit, export, verified delete, per-engagement membership, retention policy + purge; 79 backend + 40 Playwright |
| **F — Browser handoff** | Ephemeral noVNC port, public URL rewrite, `*.b` route, ticket cookie, tunnel, browser card | Two desktops open at once from a laptop, expire with the run | Done — two live sandbox desktops proxied simultaneously (docker test asserts 200 + websocket 101), subdomain route, engine template, in-page panel |
| **G — Hardening** | Playwright/axe/visual gates, rate limits, deploy script, backup/restore drill | CI green; a restore actually restores | Done in code — axe gate, visual baselines, per-account mutation limits (429 + Retry-After), backup/restore round-trip, build identity, deploy/systemd/Caddy written; only the on-host deploy + restore drill remains |
| **H — Run console** | Dashboard and scan as separate pages; transcript rebuilt as an event-compiled log (blocks, one-line tool rows, folded thinking, pinned-at-bottom scroll, per-agent filter); back-pagination for deep runs; live-region scope | A finished 640-event scan reads from its first event through "Load earlier"; axe clean; 102 backend + 56 Playwright | Done — `/scan` page, `GET /api/runs/<id>/events?before=` plus a contiguous-tail seed, findings/error strip, real tool verbs |
| **I — Run history** | Schema v6 `runs` table and write-behind store; supervisor rehydrates on start; a row still marked active becomes "interrupted"; run directories predating the table are adopted from the engine's own `run.json` | Restarting the gateway still lists every previous run with its target, status, cost and findings; deleting a run forgets it | Done — 107 backend tests; six pre-existing run directories came back on the live instance after restart. Transcripts stay memory-only, and the run page now says so instead of claiming "no activity" |

Phase B file layout: `metis/interface/web/frontend/` (own Vite app, built into `metis/interface/web/static`), served by the gateway at `/` with `/api/*` unchanged. Design tokens live in `src/index.css`; components are local, no UI framework beyond Radix primitives when a dialog/menu is actually needed.
