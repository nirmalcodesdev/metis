# Metis TUI chat — complete surface inventory (brief for a web rebuild)

Scope: the Go TUI's chat pane, its renderers, and the protocol data that feeds them.
Read-only inspection of `E:\Metis` at the working-tree state of 2026-11-29; no Python/Go was modified.
Protocol version 3 (`metis/interface/tui/internal/protocol/protocol.go:6`).

Evidence tiers used below:

- **Code** — the implementation as it stands today (highest).
- **Test** — assertions in `*_test.go` that pin a behaviour.
- **Doc/comment** — comments and docstrings describing intent; treated as intent, not proof.
- **Inferred** — my reading of a code path that I did not execute.

Every "what feeds it" claim is traced to the producer in `metis/interface/tui/live_view.py` or to
`metis/interface/tui/backend/live_view.py`, and every "what it draws" claim to a renderer line.

---

## 1. How the chat pane is composed (the spine)

The pane is **one flat transcript for one selected agent**, not a stack of feature panels. Everything
the agent does — prose, reasoning, every tool call — becomes an event in one stream, and each event is
turned into one opaque text block by a single dispatch. The six stages:

1. **Events in.** `snapshot.Events` is the whole run's event list, sorted by `(timestamp, id)`
   (`metis/interface/tui/internal/app/view.go:103-108`).
2. **Per-agent filter.** Only events whose `AgentID` equals the selected agent's ID are rendered
   (`view.go:127-130`). Selecting another node in the tree is a pure client-side switch.
3. **One renderer call per event.** `renderEvent` switches on exactly three event types — `chat`,
   `tool`, `thinking` (`view.go:48-62`) — and returns a text block plus an `expandable` flag.
4. **Memoisation.** The block is cached by `(event.Version, width, expanded, live)` in
   `blockCache` (`view.go:43-46`, `66-76`). A version bump from the backend is what re-renders a
   running tool or a streaming message.
5. **Assembly.** Blocks are wrapped to `viewport.Width-2` (`view.go:112`, `wrapBlock` at `191`),
   joined with one blank line, and every line is indented one cell to match the CSS
   `padding: 0 1` (`view.go:135-148`). Expandable blocks register a line span for click hit-testing
   (`view.go:138-140`, `eventSpan` at `17-22`).
6. **Frame.** `renderChatPane` paints a rounded border (green when the pane has focus, else
   `#0a0a0a`), a vertical scrollbar, replaces the spinner sentinel with the current frame, and
   memoises the whole pane by `chatPaneKey` (`view.go:489-512`).

```
protocol event ──► sort(timestamp,id) ──► filter(agent_id) ──► renderEvent
                                                                 │
                        chat ──────────────► Chat / RenderThinkingBlockWithWidth
                        tool ─ name ───────► render.Tool  (registry.Tool switch)
                        thinking ──────────► RenderThinkingBlockWithWidth
                                                                 │
                                       CollapseTool (10-line preview for 7 tools)
                                                                 │
                          wrapBlock(width-2) ─► join("\n\n") ─► indent(" ")
                                                                 │
                        viewport ─► border + scrollbar + spinner ─► screen
```

Two consequences a web rebuild must plan for:

- **The transcript is the only place these surfaces exist.** There is no todo panel, no coverage
  panel, no notes panel in the TUI. Each is a *tool row* rendered at the moment the tool was called.
  The panel-shaped surfaces are only the sidebar (agents, stats, findings, MCP roster, targets).
- **Almost every surface is a pure function of one event's `args` + `result`.** Only `thinking` and
  the assistant message are stateful/streamed, and even they are mutated in place with a version bump
  rather than appended twice.

---

## 2. Event model (what the backend actually sends)

Events are created in `metis/interface/tui/live_view.py:623-639`:

```python
event = {"id": f"{event_type}_{n}", "type": event_type, "agent_id": agent_id,
         "timestamp": ..., "version": 0, "data": data}
```

and bumped in place with `version += 1` (`metis/interface/tui/backend/live_view.py:103-108`).
The Go side mirrors this in `protocol.Event` (`protocol.go:63-71`).

| Event `type` | `data` keys (producer) | Meaning / lifecycle |
|---|---|---|
| `chat`, `role="user"` | `role`, `content`, `metadata.source` (`live_view.py:174-197` for the opening instruction; `:440-457` for SDK replay) | One-shot. Rendered once, never mutated. |
| `chat`, `role="assistant"` | `role`, `content`, `metadata.streaming` (`live_view.py:529-556`) | Created on first delta, content appended + version bumped per chunk, finalised with `streaming:false`. |
| `chat`, `role="thinking"` | `role`, `content` (legacy/alternate path; `render/chat.go:27-29`) | Same block as `type="thinking"` but without status/duration. |
| `thinking` | `content`, `duration_ms`, `status` ∈ `streaming`\|`completed` (`live_view.py:483-527`) | One row per reasoning burst; accumulates, then flips to completed with a final duration. |
| `tool` | `tool_name`, `args` (object), `status` ∈ `running`\|`completed`\|`failed`, `agent_id`, `call_id`, `mcp_connection`/`mcp_tool` when the call went to a user MCP server (`live_view.py:560-587`, `157-172`); then `result` (any JSON) and status recomputed on output (`:589-621`, `_tool_status_from_result` at `:784-787`) | Created `running` at call time, upserted with `result` at output time. This is the unit every tool renderer consumes. |

Status values drive the only shared glyph set (`render/registry.go:11-27`):
`running` → `● In progress...` amber, `completed` → `✓ Done` green, `failed`/`error` → `✗ Failed`/`✗ Error` red, else `○ Unknown` dim.

Not carried on `conn.Connection`: "in use" is derived client-side from running `mcp_connection` events (`view.go:884-899`) — a pattern worth copying in the web.

---

## 3. Surface inventory

Index first, then one detail block per surface answering the four questions.

| # | Surface | Renderer | Triggered by | Leading glyph | Collapses |
|---|---|---|---|---|---|
| S1 | User message | `render/chat.go:14` | `chat` / `role=user` | `▍` | no |
| S2 | Assistant markdown | `render/chat.go:25` → `agent_message.go:30` | `chat` / any non-user, non-thinking role | none | no |
| S3 | Thinking block | `render/thinking.go:59` | `thinking`, or `chat`/`role=thinking` | `╭─ 💭` | yes (>3 lines) |
| S4 | Wait-for-user marker | `render/wait_user.go:12` | `tool: wait_for_user` | `○` | no |
| S5 | Todo list | `render/todo.go:29` | 6 `*_todo` tools | `📋` | no |
| S6 | Coverage ledger | `render/coverage.go:49` | `record/update/list_coverage` | `▣` | `list_coverage` at 10 lines |
| S7 | Threat model | `render/threat_model.go:22` | `get/save/amend_threat_model` | `⌖` | `get_threat_model` at 10 lines |
| S8 | Notes | `render/notes.go:11` | 5 `*_note` tools | `◇` | no |
| S9 | Proxy / Caido | `render/proxy.go:42` | 6 proxy tools | `<~>` | 3 of them at 10 lines |
| S10 | Shell / terminal | `render/terminal.go:163` | `exec_command`, `write_stdin` | `>_` / `>>>` | yes (10) |
| S11 | File patch | `render/file_edit.go:119` | `apply_patch` | `◇` | yes (10) |
| S12 | Image view | `render/image.go:7` | `view_image` | `◇` | no |
| S13 | Vulnerability report card | `render/report.go:54` | `create/update/delete_vulnerability_report` | `🐞` | no |
| S14 | Report browser | `render/report_list.go:62`, `:105` | `list_reports`, `get_report` | `◆` | no |
| S15 | Dependency (SCA) card | `render/dependency.go:9` | `create_dependency_report` | `📦` | no |
| S16 | Scan completion | `render/scan.go:11` | `tool: finish_scan` | `◆` | no |
| S17 | Agent-graph actions | `render/agents_graph.go:13` | 6 agent tools | `◇ ◈ → ◆ ◼ ⠋` | no |
| S18 | MCP call / inspect / list | `render/mcp.go:25`, `:41`, `:54` | any `mcp_connection`-tagged tool, `describe_mcp`, `list_mcps` | `🔌` | no |
| S19 | Recipe playbook | `render/recipe.go:109` | `get_recipe_playbook` | `⚙` | no |
| S20 | Recipe observation | `render/recipe.go:267` | `record_recipe_observation` | `⚑` | no |
| S21 | Simple tools (think / web search / skill) | `render/simple.go:11`, `:23`, `:33` | `think`, `web_search`, `load_skill` | `🧠 🌐 ◇` | no |
| S22 | Generic tool fallback | `render/registry.go:31` | any tool not matched above | `→` | no |

Chrome around the transcript (not tool rows): chat frame `renderChatPane`, status line, targets box,
stats panel, MCP roster, agent tree, findings panel, vulnerability modal. Covered in §3.23–§3.25.

---

### S1 — User message — `metis/interface/tui/internal/render/chat.go:14-23`

| | |
|---|---|
| **Feed** | `chat`, `data.role="user"`, `data.content`. Produced once by `set_user_instruction` (`live_view.py:174-197`) or replayed from SDK session history (`live_view.py:440-457`). |
| **Draws** | A blue `▍` bar on every line. First line `▍ **You:**`; each content line `▍ <text>`. No markdown, no wrapping at render time (wrapping happens in `wrapBlock`). |
| **Appears** | When the opening instruction is flushed (first root agent appears) or on replay. Stays for the run. |
| **Interactive** | No. Selection/copy only via mouse-drag (`Ctrl`-free drag selects text — `vulnerabilities.go:195`). |

### S2 — Assistant markdown — `render/chat.go:25-36` → `render/agent_message.go:30-135`

| | |
|---|---|
| **Feed** | `chat` with `role="assistant"` (`live_view.py:529-556`), `data.content`. `metadata.streaming` exists but the TUI ignores it — streaming is expressed by repeated version bumps. |
| **Draws** | Trimmed, blank-line-collapsed (outside fences, `agent_message.go:41-62`) markdown. Headings `#`…`######` are *stripped* and recoloured by level (`mdHeaders`, `:20-27`); no size change in terminal. `> ` → green `┃ `; `- `/`* ` → green `• `; `1. ` → green `1. `; `---`/`***`/`___` → 40× `─`. Tables are parsed (`:163-233`) and drawn column-aligned: bold header, a `─┼─` rule, dim `│` separators, display-width padding. Inline: `**`/`__` bold green `Field`, `~~` strike grey, `` ` `` green-on-`#0a0a0a`, `*`/`_` italic mint. Fenced code goes through chroma `native`/`terminal256` (`code.go:16-44`). |
| **Appears** | On the first assistant delta; text grows in place until final. |
| **Interactive** | No. |

Note: ordered-list styling only matches a single leading digit (`line[0]` digit and `line[1:3]` is `. ` or `) `, `agent_message.go:123-124`), so `10.` renders literal. The web's GFM renderer is strictly better here; keep it.

### S3 — Thinking block — `render/thinking.go:59-185`

| | |
|---|---|
| **Feed** | `type="thinking"` with `content`, `duration_ms`, `status` (`live_view.py:483-527`); or legacy `chat`/`role="thinking"` (`chat.go:27-29`). |
| **Draws** | A left rail `│` plus a top/bottom connector. Streaming: purple (`#a855f7`) rail, header `╭─ 💭 Thinking... (1.2s) ⠋`. Completed: grey `#4b5563` rail, header `╭─ 💭 Thought for 3.2s` + `▼`/`▲` when foldable, then `╰─`. Body is italics in `#9ca3af`, wrapped to `width-4` (`:126`). Completed blocks show the first **3** lines (`thinkingPreviewLines`, `:17`) plus `… +N lines — click to expand`; expanded shows everything plus `▲ click to collapse` (`:150-167`). Duration formatting: `%.1fs` under a minute, `Nm S.Ss` above (`:29-40`). |
| **Appears** | First reasoning chunk creates the row; it mutates through the burst; final chunk sets `status=completed` and the row becomes foldable if >3 lines. Gone only when the run's event list is trimmed. |
| **Interactive** | Click anywhere in the block toggles (§4). **No command is sent** — `expandedEvents[event.ID]` is local (`selection.go:196-205`). |

### S4 — Wait-for-user — `render/wait_user.go:12-16`

| | |
|---|---|
| **Feed** | `tool: wait_for_user` (no args of interest). |
| **Draws** | One dim line: `○ waiting for your reply` (grey dot). Legacy `respond_to_user` renders its `message` as markdown followed by the same line (`:18-26`). |
| **Appears** | At the point in the transcript where the agent parks; remains as the last block until the next event. |
| **Interactive** | Indirectly: the composer's `agent.send_message` resumes it (`update.go:100-117` → `setup.go:15-26`). The status line also says "Send message to resume" when the agent is `waiting` (`view.go:968-972`). |

### S5 — Todos — `render/todo.go:29-75`

| | |
|---|---|
| **Feed** | `create_todo`, `list_todos`, `update_todo`, `mark_todo_done`, `mark_todo_pending`, `delete_todo`. Reads `result.success`, `result.todos[]` (`status`, `title`), `result.error`. |
| **Draws** | Title is per-verb, lavender (amber for "Todo Reopened", slate for "Todo Removed"): `📋 **Todo**` / `Todos` / `Todo Updated` / `Todo Completed` / `Todo Reopened` / `Todo Removed` (`:15-27`). Body: two-space indent, marker `[ ]` pending, `[~]` in progress, `[•]` done (`:13`); done is dim+strikethrough, in progress italic, pending plain. Empty → `No todos`; failure → red error; string result → dim raw text. |
| **Appears** | Per tool call, in call order. A run that updates todos repeatedly shows repeated lists — the surface is a log, not a live panel. |
| **Interactive** | No. |

### S6 — Coverage ledger — `render/coverage.go:49-97`, list at `:131-197`

| | |
|---|---|
| **Feed** | `record_coverage`, `update_coverage`, `list_coverage`. Args: `surface`, `risk_area`, `evidence`, `outcome`. Result: `success`, `outcome`, `previous_outcome`, `entry_id`, and for lists `entries[]` (`surface`, `risk_area`, `outcome`, `previous_outcomes[]`, `by_you`, `agent_name`, `evidence`), `total_count`, `outcome_counts`. Key names verified against `metis/tools/coverage/tools.py:357-374`. |
| **Draws** | Header `▣ **Coverage Recorded/Updated**` or `▣ **Coverage**`, cyan. Outcome vocabulary (`:17-27`): `!` reported (orange), `✓` no issue found (green), `✓` ruled out (mint), `–` not applicable (slate), `?` needs follow-up (amber), `·` unknown (grey). Record/update: marker + surface `· risk`, then an indented outcome label; update shows `previous → new`. List: a counts line (`reported: 3  ruled out: 5`, colours per label), then per entry `marker surface · risk`, an indented label line, `(was a → b)` from history, `· you` or `· <agent>`, and evidence truncated to 160 chars with newlines flattened (`psanitize`, `proxy.go:37-40`). Empty states distinguish "No surfaces recorded yet" from "No surfaces match this filter" (`:134-141`). |
| **Appears** | Per tool call. `list_coverage` is one of the 10-line-collapsed tools (`registry.go:141-144`). |
| **Interactive** | Click to expand a collapsed list. No other interaction. |

### S7 — Threat model — `render/threat_model.go:22-92`

| | |
|---|---|
| **Feed** | `get_threat_model`, `save_threat_model`, `amend_threat_model`. Args `target`, `content`, `addendum`. Result `found`, `content`, `amendments[]` (`agent_name`, `content`), `amendment_count`, `amendments_cleared`, `success`, `error`. |
| **Draws** | `⌖ **Threat Model**` in `#60a5fa`, with the target appended dim when present. `get`: if not found, one dim line "No model derived for this target yet"; else a gold `+ N amendment(s) — later statements win` with one `- <agent>: <120 chars>` per amendment, then a *preview* of the document: the first non-heading line (160 chars) and up to 8 headings joined by ` · `. `save`: `✓ saved`, and if `amendments_cleared > 0` an amber `⚠ cleared N amendment(s)`, then the same preview. `amend`: `✓ amendment recorded (N total)` plus the addendum preview. |
| **Appears** | Per call. The document body is deliberately *not* shown in full — this is a preview surface, not a reader. |
| **Interactive** | Click to expand `get_threat_model` (10-line preview). |

### S8 — Notes — `render/notes.go:11-60`

| | |
|---|---|
| **Feed** | `create_note`, `update_note`, `delete_note`, `list_notes`, `get_note`. Args `title`, `content`, `category`. Result `success`, `notes[]`, `note`, `total_count`. |
| **Draws** | Gold `◇ ` then a dim verb (`note`, `note removed`, `note updated`, `notes`, `note read`). Create/update: optional title line, optional dim content, else `Capturing...`/`Updating...`. List: `- title (category)` + indented dim content/preview; empty → `No notes`. Get: single note title + content. Category defaults to `general`. |
| **Appears** | Per call. |
| **Interactive** | No. |

### S9 — Proxy / Caido — `render/proxy.go:42-58` and the six renderers

| | |
|---|---|
| **Feed** | `list_requests`, `view_request`, `repeat_request`, `list_sitemap`, `view_sitemap_entry`, `scope_rules`, each with its own args and result shape (see below). |
| **Draws** | Prefix `<~>` dim + a cyan action phrase. See the sub-table. Status codes are coloured by class: 2xx green, 3xx `#eab308`, 4xx `#f97316`, 5xx red (`:16-28`). |
| **Appears** | Per call; the three detail views collapse at 10 lines. |
| **Interactive** | Click to expand `view_request`, `repeat_request`, `view_sitemap_entry`. |

| Tool | What is drawn (`proxy.go`) |
|---|---|
| `list_requests` `:65-139` | `listing requests`, optional `where <httpql>` (150), meta `(by:, sort, scope:8)`; `[N found]` with a `+` when `page_info.has_next_page`; up to 20 rows `METHOD(%-6s, lavender) host+path(180) STATUS`; `... +N more`. |
| `view_request` `:141-240` | `viewing|searching <part> #id /pattern/`; either `[N matches]` + ≤5 hits (`...before` **match** `after...`, 100 chars each side, `+N more matches`) or `[page N, M lines]` + ≤15 lines (200 chars) + `... more content available`. |
| `repeat_request` `:242-323` | `repeating request #id`; `modifications:` with `>> url:`, ≤5 headers, ≤5 cookies, ≤5 params, ≤4 body lines; then `<< STATUS (Nms)` + ≤5 body lines + `...`. |
| `list_sitemap` `:325-413` | `listing sitemap [under #id] (scope:8, depth)`; `[N entries]`; ≤20 rows `KIN(3, coloured) label(150) METHOD STATUS +` when descendants; `+N more`. Kinds: DOMAIN amber, DIRECTORY blue, REQUEST green. |
| `view_sitemap_entry` `:415-479` | `viewing sitemap #id`; `KIND: label(120)`, `[N requests]`, ≤10 `METHOD path(180) STATUS`. |
| `scope_rules` `:485-566` | `<action>ing proxy scope '<name>' #id`; `allow:`/`deny:` lists (≤4, `+N`); result `[N scopes]` + ≤5 name/allowlist rows, or a single scope's allow/deny, or a green message. |

### S10 — Shell / terminal — `render/terminal.go:146-185`

| | |
|---|---|
| **Feed** | `exec_command` (`args.cmd`, `args.workdir`, `args.tty`), `write_stdin` (`args.chars`, `args.session_id`); result is `{content, exit_code}` or a raw string. |
| **Draws** | `>_ ` dim, then `$ ` green + the command **syntax-highlighted as bash**, then dim meta `cwd:/path, tty`. `write_stdin` uses `>>>` in blue and `session #N`. Output: strip ANSI/control bytes (`:62-83`), strip Codex noise lines (`Chunk ID:`, `Wall time:`, `Process exited with code`, `Process running with session ID`, `Original token count` — regex at `:22-24`), trim head/tail blanks. If ≤50 lines, each line is `  ` + dim, clipped to 200 chars with `...`. If >50: first 25, then `... N lines truncated ...`, then last 24 (`:93-124`). Non-zero exit appends red-faint `  exit N`; while `running`, partial output is shown without the exit line. |
| **Appears** | At call time (`● In progress...` if the renderer is used generically — here output appears as it streams), then finalised on output. |
| **Interactive** | Click to expand past 10 lines. |

### S11 — File patch — `render/file_edit.go:119-149`

| | |
|---|---|
| **Feed** | `apply_patch`, patch text taken from `args.patch` (string or `{patch: ...}`) or `args.input` (`:26-38`). |
| **Draws** | Parses `*** Begin Patch` / `*** Add File:` / `*** Update File:` / `*** Delete File:` into ops (`:41-82`). Per op: `◇ ` emerald + `create|edit|delete` + path (last 60 chars). Update: removed lines as red `- `, added as green `+ `, each side chroma-highlighted by the file's language (`languageForPath`, `code.go:46-56`). Add: whole file highlighted. Unparseable patch → `◇ patch` + raw text; failure appends red text. |
| **Appears** | At call time; `Processing...` when no result yet. |
| **Interactive** | Click to expand (10-line preview). |

### S12 — Image — `render/image.go:7-39`

| | |
|---|---|
| **Feed** | `view_image`, `args.path`; result either `{type:"image", image_url:"data:image/..."}` (normalised in `live_view.py:760-764`) or a string error. |
| **Draws** | `◇ view image` + path (last 60) + green `✓`. If the terminal supports Kitty graphics, emits a placeholder grid and an out-of-band transmission (`render/image_kitty.go:79-99`, drained in `view.go:283-286`). Without Kitty support: just the `✓`, no preview (`image_kitty_test.go:62-75`). Known error prefixes render red (`image.go:31-38`). |
| **Appears** | Per call. |
| **Interactive** | No (image itself is not clickable). |

### S13 — Vulnerability report card — `render/report.go:54-128`

| | |
|---|---|
| **Feed** | `create_vulnerability_report` / `update_vulnerability_report`; args `report_id`, `title`, `target`, `endpoint`, `method`, `cve`, `cwe`, `cvss_breakdown`, `confidence`, `confidence_rationale`, `update_reason`, `description`, `impact`, `technical_analysis`, `counterevidence`, `severity_change_conditions`, `code_locations[]`, `poc_description`, `poc_script_code`, `remediation_steps`, `fix_verification`. Result supplies `severity`, `cvss_score`. Field names verified in `metis/tools/reporting/tool.py:894-909`. |
| **Draws** | `🐞 **Vulnerability Report**` (orange `#ea580c`). Every field is its own paragraph (`\n\n`), label bold green + value. Severity is uppercased and coloured by `SeverityColor` (critical red … info blue); CVSS score coloured by band (`CVSSColor`, `styles.go:70-81`); CVSS vector rebuilt from the breakdown as `AV:N/AC:L/...` (`:148-156`). Confidence is uppercased and graded (high green, medium amber, low orange). Long sections (Reason, Description, Impact, Technical Analysis, Counterevidence, Severity Would Change If, PoC Description, Remediation, Fix Verification) are rendered **as markdown**. Code locations are numbered, `file:start-end` in file-blue/line-yellow, optional label italic, snippet, and a `Fix:` block with red `-` and green `+`. PoC code is plain light text (no highlight). Delete variant: same shell with Report/Title/Severity/Reason. |
| **Appears** | At call time with only the args it has (a revision renders only changed fields); `Creating report...` / `Updating report...` when both ids are empty. |
| **Interactive** | No. Not collapsible — a report card is always full length. |

### S14 — Report browser — `render/report_list.go:62-130`

| | |
|---|---|
| **Feed** | `list_reports` (`total_count`, `severity_counts`, `reports[]` with `id`, `title`, `severity`, `by_you`, `agent_name`), `get_report` (`report` object, `target`). |
| **Draws** | `◆ reports (N)` red diamond + dim label, then severity counts (`critical 2  high 3`, sorted keys), then `- SEVERITY id title (author)` per report. `get_report`: `◆ report read` + the same summary line + target. `Loading...` until success. Unknown severity falls back to *medium*, not grey (`:16-33`). |
| **Appears** | Per call. |
| **Interactive** | No. |

### S15 — Dependency (SCA) card — `render/dependency.go:9-72`, failures at `:74-105`

| | |
|---|---|
| **Feed** | `create_dependency_report`; args `title`, `cve`, `cwe`, `advisory_cvss`, `package_name`, `package_ecosystem`, `installed_version`, `fixed_version`, `fix_effort`, `target`, `description`, `impact`, `technical_analysis`, `reachability`, `reachability_evidence`, `assumptions`, `remediation_steps`; result `severity`, `success`, `warning`, `errors[]`. |
| **Draws** | `📦 **Dependency (SCA) Report**`; same field rhythm as S13. `Installed:` red, then `  →  Fixed:` green on one line. Reachability is suppressed when `unknown`. Two failure variants: `✗ Not created:` (bold red) with the joined errors, or `⚠ Not persisted:` (amber) with the warning. |
| **Appears** | Per call. |
| **Interactive** | No. |

### S16 — Scan completion — `render/scan.go:11-28`

| | |
|---|---|
| **Feed** | `tool: finish_scan`; args `executive_summary`, `methodology`, `technical_analysis`, `recommendations`. |
| **Draws** | `◆ **Penetration test completed**` green, then each non-empty section as a heading + markdown block, with two blank lines before and after the whole card. Fallback `Generating final report...`. |
| **Appears** | At the end of the run (the agent's last tool call). |
| **Interactive** | No. This is the terminal summary surface; nothing replaces it after the run ends. |

### S17 — Agent-graph actions — `render/agents_graph.go:13-97`

| | |
|---|---|
| **Feed** | `view_agent_graph`; `create_agent` (`name`, `task`); `send_message_to_agent` (`target_agent_id`, `message`); `agent_finish` (`success`, `result_summary`, `findings[]`); `wait_for_agents` (`reason`); `stop_agent` (`target_agent_id`, `cascade`, `reason`; result `success`, `error`). |
| **Draws** | `◇ viewing agents graph`; `◈ spawning <name>` + task; `→ to <id>` + message; `◆ Agent completed` / `◆ Agent failed` + bold summary + `• finding` bullets; `⠋ waiting` (animated) + reason; `◼ stopping <id> + descendants` + reason (+ red error). |
| **Appears** | Per call. `wait_for_agents` is the row that sits at the bottom while children run. |
| **Interactive** | No; the agent tree is the navigation surface. |

### S18 — MCP — `render/mcp.go:25-78`

| | |
|---|---|
| **Feed** | Any tool event carrying `mcp_connection` (and usually `mcp_tool`); `describe_mcp` (inspect, no tool); `list_mcps` (result `connections[]` with `name`, `dead`). |
| **Draws** | `🔌 ` + **tool name first** in mint bold, then dim `via MCP server` + slate connection; args sorted; status glyph. Inspect: `🔌 Inspecting MCP server <conn>`. List: `🔌 Listing MCP servers` + one `name · offline` per connection. Results are deliberately omitted (unbounded third-party JSON). |
| **Appears** | Per call; `list_mcps` at discovery time. |
| **Interactive** | No. |

### S19 / S20 — Recipe playbook and observation — `render/recipe.go:109-264`, `:267-380`

| | |
|---|---|
| **Feed** | `get_recipe_playbook` (`class_name`); result `success`, `archetype`, `display_name`, `stage_order[]`, `current_stage{id,gate,on_fail,scope,branches[],table{...},reference_sections{}}`, `stages_completed[]`, `where[]`, `available_classes[]`. `record_recipe_observation` (`class_name`, `stage`); result `success`, `gate_passed`, `next_stage`, `branch_taken`, `on_fail`, `guidance`, `gate`, `scope`, `primitive_emitted{success,primitive_id,capabilities[],chain_guidance}`, `hypotheses_seeded[]`, `error`. |
| **Draws** | Playbook: `⚙ recipe <class>` + archetype + display name; a **stage strip** — current stage in bold dark-on-stage-colour with padding, completed stages as green `✓name`, others dim, separated by ` › ` (`:71-98`); `▸ stage  one-word job`; `gate`, `on fail`, `scope` lines; `branches` as `if <when> → <goto>`; `table  <ref>  N of M rows` (+`+N more`, row ids on a second line, or `MISSING` in red); `prose  name (N chars); ...`; `priors N where-row(s)`. Observation: `⚑ recipe <class> / <stage>`; `✓ gate passed branch →`/`next →`, or `• gate not met on_fail →` + guidance; `gate`, `scope`; `◆ primitive captured  id ...` + `capabilities: ...`, or `◇ capture did not emit`; hypotheses count. Colours by stage family: recon cyan, verify green, impact amber, capture emerald (`:28-41`). |
| **Appears** | Per call. This is the only surface that shows *procedure* rather than traffic. |
| **Interactive** | No. |

### S21 — Simple tools — `render/simple.go:11-48`

| | |
|---|---|
| **Feed** | `think` (`thought`), `web_search` (`query`), `load_skill` (`skills` string or array). |
| **Draws** | `🧠 **Thinking**` + dim italic thought; `🌐 **Searching the web...**` + dim query; `◇ loading skill <names>` emerald (no result is read). |
| **Appears** | Per call. |
| **Interactive** | No. |

### S22 — Generic fallback — `render/registry.go:31-43`

| | |
|---|---|
| **Feed** | Any `tool` whose name is not in the dispatch switch (`registry.go:72-126`). |
| **Draws** | `→ Using tool **<name>**` (blue bold), then every arg as `  key: value` (sorted, JSON-marshalled non-strings), then the status glyph. **The result is intentionally not rendered** — the comment at `:31-38` explains it: multi-kilobyte JSON is noise, and the agent narrates the outcome next. |
| **Appears** | Per call. This is the default UX the web currently gives *every* tool. |
| **Interactive** | No. |

### S23 — Chat frame — `metis/interface/tui/internal/app/view.go:489-512`

| | |
|---|---|
| **Feed** | `m.viewportContent` (assembled transcript), viewport offset, selection, focus, spinner tick. |
| **Draws** | Rounded border, green when `focus == focusChat` else `#0a0a0a`; content sliced to the visible window; vertical scrollbar in the reserved last column; spinner sentinel replaced by `⠋⠙⠹…` at `sweepFrame/2` (`spinner.go:16-19`); selection highlight. |
| **Appears** | Always (live view). Border colour is the only focus cue. |
| **Interactive** | Wheel/drag scroll, click-drag text selection, click on an expandable block. |

### S24 — Status line — `view.go:944-1002`

| | |
|---|---|
| **Feed** | selected agent's `status` + `error_message`, `hunt_status`, `agentHasEvents`, `errorText`. |
| **Draws** | One row under the pane. running → a six-square green sweep (`sweepView`, `:1037-1080`) + optional `12m left (W2)` + `esc stop`; waiting → `Send message to resume` (or the error in red + that hint); budget_paused → amber `Budget limit reached · Send a message to continue`; completed/stopped → grey; failed/crashed → error + `· Send message to resume`. Right side: `ctrl-q quit`. |
| **Appears** | When `statusVisible()`; hidden in setup mode. |
| **Interactive** | It documents keys; the keys are handled in `update.go` (`esc` at `:43-48`). |

### S25 — Sidebar: agents, stats, findings, MCP, targets — `view.go:556-621`

| Panel | Feed | Draws |
|---|---|---|
| Agent tree (`agents.go:152-186`) | `agents` collection | Depth-first tree with `│  `, `├─ `, `└─ ` guides; `▼`/`▶` only on parents; status icon `⚪` running, `⏸` waiting/budget_paused, `🟢` completed, `🔴` failed/crashed, `■` stopped; ` (N)` findings count; selected row is a filled cursor. |
| Stats (`view.go:753-812`) | `state.model`, `subscription`, `usage.total_tokens`, `usage.cost`, `caido_url`, `hunt_status` | Model, subscription label, `12.3K tokens · $1.23`, Caido URL, `Remaining: 12m (40%)` + wave, `v<version>`. |
| Findings (`vulnerabilities.go:37-59`) | `vulnerabilities` collection | Wrapped title rows; first row prefixed with a severity `●`; selection bold; scrolls by row. |
| MCP roster (`view.go:823-865`) | `state.connections` | `●` green idle, cycling `◐◓◑◒` while a call on that connection runs, `●` red + `offline` when dead; `N tools` right-aligned. |
| Targets (`setup.go:498-517`) | `state.targets`, `target_count` | `Targets N` header + `▸ target` rows (max 6) + `+N more`. |
| Vulnerability modal | `vulnerabilities` | Detail view opened with Enter from the findings panel (`update.go:80-88`), dimmed backdrop. |

---

## 4. Interaction model (TUI)

| Input | Where | Effect | Command sent |
|---|---|---|---|
| Click on an expandable block | chat pane | Toggles `expandedEvents[id]`, re-renders, keeps scroll | none (`selection.go:196-205`) |
| Click on status/agent row | sidebar | Focus/selection, collapse/expand tree node or panel | none (`agents.go:152`, `update.go:80-100`) |
| `Tab` / `Shift+Tab` | global | Cycle focus chat ↔ composer ↔ agents ↔ findings ↔ MCP | none (`update.go:37-42`) |
| `↑`/`↓` | agents / findings / MCP focused | Move selection, autoscroll | none |
| `Enter` | composer | Send the message | `agent.send_message {agent_id, message}` (`setup.go:15-27`) |
| `Enter` | agents focused | Toggle collapse of a parent node | none |
| `Enter` | findings focused | Open vulnerability modal | none |
| `Esc` | live view | Confirm stop of the selected agent | `agent.stop {agent_id}` (after modal; `update.go:43-48`, `:671`) |
| `Ctrl+O` | global | Open the live viewer | `viewer.open` (`update.go:25-26`) |
| `Ctrl+Q`/`Ctrl+C` | global | Quit (confirm when a run is live) | `app.quit` |
| `Ctrl+V` | composer | Paste | none |
| Drag | chat pane | Text selection / copy | none |

The complete command vocabulary the TUI can send is 8 commands (`backend/controller.py:336-348`):
`setup.add_target`, `setup.set_instruction`, `setup.start`, `setup.confirm_mount`, `agent.send_message`,
`agent.stop`, `viewer.open`, `app.quit`. **Every transcript surface above is read-only.** Any richer
web interaction (jump to a finding, filter the proxy table, re-run a request) is net-new product, not
a port.

---

## 5. Gap list — TUI surfaces the web run page does not render

What the web run page renders today (`metis/interface/web/frontend/src/run.tsx:222-231`):
header (target, live/idle, status, cost, stop, browser, export, delete), agent-tree sidebar,
`Transcript`, `Composer`, optional `BrowserPanel`. `Transcript` maps each event through `toEntry` into
exactly three renderers (`components/chat/Transcript.tsx:27-34`): `Message` (user / assistant / thinking),
`ToolCall` (one collapsible row showing raw text in a `<pre>`), `SystemNotice` (centred text).
There is no findings panel on the run page; `FindingsBoard` is only on the runs index (`App.tsx:475`).

Sizing: **S** = presentational component + mapping; **M** = needs a reducer/state or non-trivial
interaction; **L** = protocol/plumbing or many components.

### 5.1 Blocking plumbing defects (fix before any surface work)

| # | Defect | Evidence | Consequence | Fix | Effort |
|---|---|---|---|---|---|
| G0 | Tool events are not identified by `tool_name` | `events.ts:31-45` looks for `data.name`; the producer sets `data.tool_name` (`live_view.py:572`) | Every tool falls into one generic branch; `entry.tool` is literally `"tool"`, `entry.text` is raw `result`/`args` JSON | key on `data.tool_name`, keep `args`/`result`/`status` on the entry | S |
| G1 | Mutable events never reach the browser after their first send | gateway assigns an event sequence once (`web/protocol.py:262-267`) and the SSE pump reads `event_page(cursor)` (`web/server.py:1411`, `protocol.py:326-338`); backend *does* emit upserts for changes (`backend/server.py:431-469`) | tool rows stay `running` with no result; assistant text and thinking never finish streaming; the UI cannot show `✓ Done` or output | add a last-modified cursor (mirror `event_changes_since`, `backend/live_view.py:134-148`) or key the client store by `id` and apply version upserts | M |
| G2 | Transcript is not per-agent | `useRunStream.ts:40` maps *all* events; `run.tsx` never filters by `selected` | selecting an agent does not change the transcript — the opposite of the TUI (`view.go:127-130`) | filter `events` by `agent_id === selected` (and keep the root/merged view as an explicit mode if wanted) | S |
| G3 | 400-event client cap, no dedupe | `useRunStream.ts:5,26` | long runs lose the beginning *and* duplicates if G1 is fixed naively | store by id with insert order, virtualise | M |
| G4 | No expandable-span model | `ToolCall.tsx:10` has one `<pre>`; TUI has per-event spans and 10-line previews (`view.go:138-140`, `registry.go:152-171`) | cannot reproduce "… +N lines — click to expand" or per-family preview rules | one `<Block>` wrapper owning collapsed/expanded + preview line count | S |

### 5.2 Surface gaps

| # | Missing surface (TUI ref) | Web today | What the web needs | Effort |
|---|---|---|---|---|
| G5 | **Vulnerability report card** (S13, `report.go:54`) | nothing; findings exist only as counts in the tree and the index-page board | a `ReportCard` fed by `tool_name in {create,update,delete}_vulnerability_report`; sections in fixed order, severity/CVSS/confidence chips, monolithic `code_locations` list with `fix_before/after` diff, PoC block with copy button. Event shape already sufficient. | M |
| G6 | **Findings panel + vuln detail** (S25) | tree shows `(N)`; no list, no detail, no severity grouping | right rail or drawer over `vulnerabilities` collection: severity dot + title, click → detail (description, impact, PoC, remediation, code locations); link from report card by `report_id`/finding id | M |
| G7 | **Shell / terminal output** (S10, `terminal.go:146`) | raw JSON in a `<pre>` | `TerminalBlock`: prompt line (`$ <cmd>`, cwd/tty chips), ANSI-stripped monospace output, head 25 / tail 24 with "N lines hidden", per-line 200-char clip, non-zero `exit N` badge, sticky "running" state until `status=completed` | M |
| G8 | **Thinking block with fold + timer** (S3, `thinking.go:59`) | italic paragraph, never folds, no duration, no streaming indicator | `ThinkingBlock`: collapsed to 3 lines with "… +N lines", duration from `data.duration_ms`, streaming pulse while `status=streaming`, expand persists per event id | M |
| G9 | **Coverage ledger** (S6, `coverage.go:49`) | nothing | `CoverageCard` for record/update (marker + surface + outcome transition) and a `CoverageTable` for `list_coverage` (counts strip, per-row marker/label/was/owner/evidence). Best value: also fold into a live panel by reducing all `*_coverage` results | M |
| G10 | **Threat model** (S7, `threat_model.go:22`) | nothing | card with amendment list and a document preview (first line + up to 8 headings), plus "open full document" (data is in `content`) | S |
| G11 | **Todo list** (S5, `todo.go:29`) | nothing | `TodoCard` replicating `[ ] [~] [•]` + strike-through; optionally a sticky "plan" panel reduced from the latest todo result | S |
| G12 | **Notes** (S8, `notes.go:11`) | nothing | `NoteCard` (verb, title, category chip, content); list variant with `- title (category)` rows | S |
| G13 | **Proxy / Caido tables** (S9, `proxy.go:65-566`) | nothing | `RequestTable` (method chip, host+path, status chip), `HitList` with highlighted match, `RepeatDiff` (modifications → response), `SitemapTree` (kind colour, 3-letter badge). All data present. | M |
| G14 | **File patch / diff** (S11, `file_edit.go:119`) | raw text | `PatchBlock` parsing `*** Add/Update/Delete File:` into per-file headers and a `-`/`+` diff with syntax colour | S |
| G15 | **Dependency report** (S15, `dependency.go:9`) | nothing | reuse `ReportCard` layout with package/installed→fixed line and the two failure variants | S |
| G16 | **Report browser** (S14, `report_list.go:62`) | nothing | `ReportList` (severity counts + rows) and `ReportRead`; rows clickable to G6 | S |
| G17 | **Scan completion** (S16, `scan.go:11`) | run header flips to `completed` | end-of-run summary card (4 sections, markdown) + link to `penetration_test_report.md`; replaces the transcript's dead end | S |
| G18 | **Wait-for-user marker** (S4, `wait_user.go:12`) | nothing (composer just says "not accepting messages" when idle) | inline `○ waiting for your reply` at the agent's last block, plus enable the composer + focus it when `agent.status=="waiting"` | S |
| G19 | **Per-tool dispatch** (S10–S22) | one generic row | a `registry` keyed by `tool_name` → component, array-order-sensitive (see `registry.go:72-126`), with `GenericTool` as the fallback that shows **args + status, never the raw result** | L |
| G20 | **MCP call rows** (S18, `mcp.go:25`) | generic | `McpTool` row: tool name first, "via MCP server <conn>", args, status; separate offline badge for `list_mcps` | S |
| G21 | **Agent-graph action rows** (S17, `agents_graph.go:13`) | generic | `AgentAction` row with per-verb glyph/label (spawn, message, wait, finish, stop) — the tree alone hides these | S |
| G22 | **Recipe playbook / observation** (S19/S20, `recipe.go`) | generic | `RecipePlaybook` (stage strip as horizontal stepper, gate/branch block, table ref + row count) and `RecipeVerdict` (gate passed/not met, branch, primitive captured). Highest information density per line in the whole TUI. | M |
| G23 | **Simple tools** (S21, `simple.go`) | generic | `ThinkRow`, `SearchRow` (query + favicon-ish glyph), `SkillRow` (names) | S |
| G24 | **Image view** (S12, `image.go:7`) | nothing | render `data:image/...` inline (projection caps at 2 MiB, `projection.py:13`), path caption, error text | M |
| G25 | **Status line** (S24, `view.go:944`) | header has status text only | composer-adjacent row: running sweep/pulse, `esc stop` hint, waiting/resume hint, budget-paused amber, failure message with "send a message to resume" | S |
| G26 | **Stats / targets / MCP roster** (S25) | absent from `Run` type (`api.ts:66-80`) | extend the serialized run state with `model`, `usage.total_tokens`, `hunt_status`, `targets`, `connections`; three small panels | M |
| G27 | **Event-type badge / system notice fidelity** | `SystemNotice` truncates at 240 chars (`Message.tsx:49-56`) | show the event type + full text in a tooltip, or drop unknown events rather than truncating silently | S |

### 5.3 What is *not* a gap

- Markdown rendering: `Markdown.tsx` already does GFM tables, fenced code, blockquotes, links — better than the TUI's hand-rolled subset.
- Agent tree: status dots, depth guides, collapse, finding counts all exist (`AgentTree.tsx`). Only the TUI's `⏸`/`■` glyph semantics and the `· you` attribution are missing (cosmetic).
- Composer: send-on-Enter, disabled-while-inactive, "message resumes a paused scan" all present (`Composer.tsx`).
- Streaming agent selection: the tree and selection logic exist; only the transcript filter is missing (G2).

---

## 6. The structural lesson (and the rebuild shape)

**The TUI does not have a "chat feature" — it has an event-to-block compiler.** One stream, one filter,
one dispatch on `(type, tool_name)`, one cache key, one assembly step. Every rich surface (coverage
ledger, threat model, proxy table, recipe stepper) is just a *renderer for one tool's `args`+`result`*,
which is why every tool family fit in a pane that never needed a new layout, a new panel, or a new route.

A web rebuild should copy that shape rather than the current React tree:

1. `EventStore` keyed by `event.id`, applying version upserts (fixes G1/G3), grouped by `agent_id`.
2. `selectBlocks(agentId)` → `Event[]` sorted by `(timestamp, id)`.
3. `renderBlock(event)` → `{ node, expandable, previewLines }` via a `toolRegistry: Record<string, Component>` plus `GenericTool`.
4. `<Block>` owns collapsed/expanded state per event id, the "… +N lines" affordance, and the 10-line preview rule (`registry.go:139-147`).
5. The transcript is `<Block>` list with one gap; no per-surface layout inside it.
6. Panels (findings, coverage, plan) are **reducers over the same events**, not separate data paths — the TUI shows the raw log; the web can do better by folding the latest `list_coverage` / `todo` / `report` result into a sticky panel, while still rendering the historical rows.

Two product decisions the TUI forces you to make explicitly:

- **Transcript scope**: per-agent (TUI) or merged (today's web)? Per-agent is the correct default; a merged "all activity" view should be a deliberate second mode.
- **Log vs state**: for todos/coverage/threat model, the TUI is a log. A web operator will expect a current-state panel. Do both: cards in the transcript, reducers in the rail.

---

## 7. Not verified / open

| Item | Why it matters | How to check |
|---|---|---|
| G1 end-to-end | I read the code path but did not run a scan against the web console; the claim is deterministic from `event_page` + `_assign_event_sequences`, but a live run should confirm the tool rows never leave `running`. | Start a run, open `/runs/<id>`, compare a tool event's `version` in SSE payloads with its `result` presence; or unit-test `ProtocolClient.event_page` after an upsert. |
| Whether `metadata.streaming` is ever used by any client | The TUI ignores it; a web could use it instead of status polling. | grep consumers. |
| Image budget on the web path | `terminal_projection` allows 2 MiB data URIs but `collection_item_projection` re-budgets per item (`projection.py:13,91-116`) — large screenshots may be dropped or downgraded to `projection_truncated`. | Inspect a run with a big `view_image`; check for `[image omitted…]`. |
| Exact glyph coverage in browsers | `⚪ ⏸ 🟢 🔴 ■ ◐ ◓ ◑ ◒ ⚑ ⚙ ▣ ⌖` are emoji/ambiguous-width; a web rebuild should use SVG icons, not these code points. | Visual pass. |
| Whether the sidebar's targets box is wanted in web | The web has no setup screen parity; targets may belong to the run header instead. | Product call. |

---

### Appendix A — Renderer → tool-name map (copy this into the registry)

| Tool name(s) | Renderer |
|---|---|
| `exec_command`, `write_stdin` | `render/terminal.go:163`, `:176` |
| `apply_patch` | `render/file_edit.go:119` |
| `view_image` | `render/image.go:7` |
| `create_vulnerability_report`, `update_vulnerability_report`, `delete_vulnerability_report` | `render/report.go:14`, `:20`, `:26` |
| `create_dependency_report` | `render/dependency.go:9` |
| `list_reports`, `get_report` | `render/report_list.go:62`, `:105` |
| `wait_for_user`, `respond_to_user` | `render/wait_user.go:12`, `:18` |
| `finish_scan` | `render/scan.go:11` |
| `think`, `web_search`, `load_skill` | `render/simple.go:11`, `:23`, `:33` |
| `get_recipe_playbook`, `record_recipe_observation` | `render/recipe.go:109`, `:267` |
| `create_note`, `update_note`, `delete_note`, `list_notes`, `get_note` | `render/notes.go:11` |
| `create_todo`, `list_todos`, `update_todo`, `mark_todo_done`, `mark_todo_pending`, `delete_todo` | `render/todo.go:29` |
| `record_coverage`, `update_coverage`, `list_coverage` | `render/coverage.go:49` |
| `get_threat_model`, `save_threat_model`, `amend_threat_model` | `render/threat_model.go:22` |
| `view_agent_graph`, `create_agent`, `send_message_to_agent`, `agent_finish`, `wait_for_agents`, `stop_agent` | `render/agents_graph.go:13` |
| `list_requests`, `view_request`, `repeat_request`, `list_sitemap`, `view_sitemap_entry`, `scope_rules` | `render/proxy.go:42` |
| `list_mcps`, `describe_mcp`, any `mcp_connection`-tagged call | `render/mcp.go:54`, `:41`, `:25` |
| everything else | `render/registry.go:31` |

### Appendix B — Colour roles (from `render/styles.go:11-45`)

| Role | Hex | Used for |
|---|---|---|
| green | `#22c55e` | success, bullets, prompt `$`, focus borders, "no issue found" |
| blue | `#3b82f6` | user bar, tool names, stage names |
| red | `#ef4444` | failures, exit codes, deleted/report icon |
| text | `#d4d4d4` | body |
| field | `#4ade80` | field labels, bold headings |
| report | `#ea580c` | report titles, high severity |
| critical / high / medium / low / info | `#dc2626` `#ea580c` `#d97706` `#65a30d` `#0284c7` | severity + CVSS |
| grey | `#6b7280` | unknown/neutral |
| purple / lavender | `#a855f7` `#a78bfa` | live thinking / completed thinking, todos, agent graph |
| emerald | `#10b981` | skills, patch ops, capture |
| gold / amber | `#fbbf24` `#f59e0b` | notes / running, reopened, warnings |
| cyan | `#06b6d4` | proxy, coverage |
| mint | `#86efac` | italics, MCP tool names |
| slate | `#94a3b8` | secondary labels, MCP connection |

### Appendix C — Files read

`render/`: `chat.go`, `agent_message.go`, `thinking.go`, `wait_user.go`, `todo.go`, `coverage.go`,
`threat_model.go`, `notes.go`, `proxy.go`, `terminal.go`, `report.go`, `report_list.go`, `scan.go`,
`file_edit.go`, `code.go`, `dependency.go`, `agents_graph.go`, `mcp.go`, `recipe.go`, `spinner.go`,
`simple.go`, `registry.go`, `styles.go`, `helpers.go`, `image.go` (+ kitty/detect), and the tests
`coverage_test.go`, `thinking_test.go`, `recipe_test.go`, `render_test.go`, `markdown_test.go`,
`image_kitty_test.go`.
`app/`: `view.go`, `agents.go`, `panels.go`, `update.go`, `selection.go`, `setup.go`, `vulnerabilities.go`, `model.go`.
Protocol/backend: `protocol/protocol.go`, `backend/server.py`, `backend/controller.py`,
`backend/projection.py`, `backend/live_view.py`, `metis/interface/tui/live_view.py`,
`metis/interface/web/protocol.py`, `metis/interface/web/server.py`.
Web: `run.tsx`, `lib/events.ts`, `hooks/useRunStream.ts`, `components/chat/{Transcript,Message,ToolCall,Markdown,Composer,AgentTree,BrowserPanel}.tsx`, `api.ts`, `App.tsx`.
Engine keys spot-checked: `metis/tools/coverage/tools.py`, `metis/tools/reporting/tool.py`, `metis/tools/todo/tools.py`, `metis/tools/notes/tools.py`.
