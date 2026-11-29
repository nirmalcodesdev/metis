# Web run chat page: design critique

Reviewed 2026-11-29, worktree snapshot 11:50 local. Read-only review; no source files changed.

**Snapshot.** `run.tsx` 85D372CC6997 (11:50), `protocol.py` 1B360B24781F (11:42), `Transcript.tsx` 26DC6C73A04B (11:48), `useRunStream.ts` 836D093AC327 (11:45). HEAD for `protocol.py` is a77f982; the working tree is a live rewrite of this page (new `Block.tsx`, `ToolRow.tsx`, `lib/blocks.ts`, and a `_event_changed` cursor in the gateway). The tree changed under me between 11:35 and 11:50, so this report describes the worktree at the pin above, not HEAD. What the rewrite already fixes is listed in section 5.

**Files read.** `src/run.tsx`; `src/components/chat/{Transcript,Block,ToolRow,Message,Composer,AgentTree,BrowserPanel,Markdown}.tsx`; `src/lib/{events,blocks}.ts`; `src/hooks/useRunStream.ts`; `src/index.css`; `src/api.ts`; `src/App.tsx`. Contract side: `metis/interface/web/{protocol.py,runs.py,server.py}`, `metis/interface/tui/live_view.py`, `metis/interface/tui/backend/{controller.py,live_view.py,projection.py}`, and the TUI renderers (`render/registry.go`, `report.go`, `wait_user.go`).

**Standard.** The task states no formal acceptance criteria, so I set the bar as: an operator can (1) tell what the agent did, (2) find what matters, (3) read while the run streams, (4) tell a stall from a finish from a failure, and (5) do all of it with a screen reader. Content fidelity is judged against the product's own TUI renderer.

## 1. Verdict

Repair, not another redesign. The structural rewrite in the worktree is the right one: typed blocks, a verb-first tool row, agent filtering, pinned-to-bottom scrolling, and a live region. Six blocking defects remain, and four of them are plumbing between the new client model and the gateway it now reads from - the page can display the right thing, but the cursor and data it gets are wrong.

One of these is proved below by executing the shipped code, not by reading it. The count: must fix 6 | worth considering 8 | notes 6.

Category map (the brief's (a)-(e)): (a) structural 3, 4, W1 | (b) density W2, W3, W8 | (c) state 1, 2, W7 | (d) interaction 6, W4, W5 | (e) accessibility 5, N2-N4 | (perf) W6.

If only one thing is fixed: finding 1. The page currently opens on a stale slice of the run and can miss every recent event.

## 2. Must fix

### 1. A fresh load pages from the wrong cursor, so it shows stale history and can miss the newest events [c]

**Location:** `metis/interface/web/protocol.py:326-339` (`snapshot()` returns `event_cursor`), `:345-365` (`event_page` interprets its argument as a *change* cursor), `metis/interface/web/server.py:1402` (`cursor = max(0, snapshot["cursor"] - 200)`).

**Problem.** The rewrite added a second counter, `_change_cursor` / `_event_changed`, and `event_page` now filters on it: `if (changed := self._event_changed.get(item_id, 0)) > cursor`. But `snapshot()` still publishes the *insertion* counter (`self._event_cursor`), and `server.py` seeds the page with `insertion_total - 200`. The two counters diverge as soon as anything streams: an insertion bumps both, every update bumps only `_change_cursor`. So the seed lands far behind the head, `pairs.sort` takes the oldest 200 changes after it, and the page fills with old events while the newest ones are never reached.

**Evidence.** Executed the shipped `ProtocolClient` (import stubbed, no repo changes): 300 events inserted, then 1,000 updates to `e0`. `snapshot().event_cursor` = 300; the server seeds `event_page` with 100; the returned page is `e50..e249` (200 items) and **does not contain `e0`**, the event that just changed; the latest change cursor is 1600. For a terminal run the server sends that page, then `end`, and closes (`server.py:1414-1416`), so the page ends hundreds of changes before the run does.

**What the operator experiences.** Reloading a finished scan, or opening it later, shows a slice from the middle of the run - and because the stream then ends, the last part of the scan never appears. On a live run the first paint can be minutes behind the head. The transcript looks populated, so nothing signals that it is the wrong window.

**Fix.** Give the snapshot and the SSE seed the change cursor (`_change_cursor`), or name the two fields distinctly (`insert_seq` / `change_cursor`) and pass the change one to `event_page`. Add a regression test that streams updates and asserts the newest changed event is in the first page.

### 2. The page still cannot hold more than the last 200 changes [c]

**Location:** `metis/interface/web/server.py:1402`, `:1411-1416`; `metis/interface/web/frontend/src/run.tsx:275` ("N blocks"); `metis/interface/web/frontend/src/hooks/useRunStream.ts:5` (`MAX_BLOCKS = 1500`).

**Problem.** Every new SSE connection starts 200 changes back from the current total; there is no backwards pagination and no total in the payload (`runs.py:118-133` exposes only the cursor). The client's 1500-block cap is moot on a fresh load, because the server never sends more than one 200-item page before `end`. The footer prints the retained count as "N blocks".

**What the operator experiences.** A deep scan opens showing its last 200 changes - often fewer distinct events, since streaming updates consume the budget - labelled as if that were the run. Earlier tool calls, the initial instruction and the first findings are unreachable. Widening `MAX_BLOCKS` in the client does not help.

**Fix.** Return a total and support `?before=<cursor>` (or `GET /events?before=`), with "Showing 200 of 3,412 - load earlier" above the transcript. Keep the rendered count separate from the retained window.

### 3. The tool verb map does not match the engine's tool names [a]

**Location:** `src/components/chat/ToolRow.tsx:5-32` (`VERBS`), consumed at `:112-131`; real names in `metis/interface/tui/internal/render/registry.go:66-127`.

**Problem.** `VERBS` was written against guessed names. It contains `shell`, `terminal`, `run_command`, `exec`, `read_file`, `write_file`, `edit_file`, `http_request`, `send_message`, `wait_for_agent`, `finish_agent` - none of which the engine emits. The real names are `exec_command`, `write_stdin`, `view_image`, `wait_for_user`, `respond_to_user`, `finish_scan`, `list_reports`, `list_requests`, `view_request`, `repeat_request`, `record_coverage`, `get_threat_model`, `send_message_to_agent`, `wait_for_agents`, `agent_finish`. `summarise` falls back to `VERBS[tool.name] ?? tool.name`, so the most common call in a pentest renders verbatim as "exec_command"; delegation reads "send_message_to_agent".

**What the operator experiences.** The new row is a real improvement for ~8 tools and raw snake_case for the rest - including shell execution, the one row an operator scans hundreds of times. The verb-first design silently degrades exactly where volume is highest.

**Fix.** Build the map from the registry's switch (or a shared table generated from it): `exec_command -> Ran`, `write_stdin -> Sent input`, `view_image -> Opened`, `list_* -> Listed`, `view_* / get_* -> Read`, `create_* -> Created`, `send_message_to_agent -> Messaged`, `wait_for_agents -> Waited`, `agent_finish -> Finished`, `wait_for_user -> Waiting`. Keep the raw name in the expanded header, where it already is.

### 4. The run page still has no results surface [a]

**Location:** `src/run.tsx:56-62` (`vulnerabilities` reduced to per-agent counts), `:111-130` (header: target, status, elapsed, cost, agents), no rendering of `run.error` anywhere in `run.tsx`.

**Problem.** The header now carries elapsed time and a status pill, which is progress - but not a single finding, severity, count or link. `run.vulnerabilities` only puts a number beside an agent in the tree. A failed run shows no reason on the page you open to investigate it; `run.error` appears in the runs list (`App.tsx:244-247`) and nowhere here. There is no end-of-run summary when the stream closes.

**What the operator experiences.** After two hours the page still cannot answer "did we find anything, how bad, and why did it stop". The operator leaves to answer it - back to the runs list for the error, to the findings board for results - which is the navigation this page exists to remove. A finished scan ends on whatever the last tool row happened to be.

**Fix.** Severity counts in the header, fed by `run.vulnerabilities` (already on the wire). A findings rail or bottom summary card (severity, title, endpoint, link) that fills in live. A terminal banner for `run.error` and for stopped/failed/completed, and a summary block inserted when the stream ends.

### 5. `aria-live` on the whole log plus `aria-busy` for the whole run is the classic anti-pattern [e]

**Location:** `src/components/chat/Transcript.tsx:80-87`.

**Problem.** The container now carries `role="log" aria-live="polite" aria-relevant="additions text" aria-busy={live}`. `live` stays true for the entire scan, so `aria-busy` tells assistive tech to withhold updates until the run ends. If it does announce, `aria-relevant="additions text"` on a log whose streaming text nodes are *mutated* (not appended as new nodes) means the growing paragraph can be re-read on each token batch.

**What the operator experiences.** With a screen reader, either silence for the whole scan or a paragraph re-announced every few hundred milliseconds - both worse than the old static page, because now the user expects it to work.

**Fix.** Keep `role="log"` on the transcript, remove `aria-live`/`aria-busy` from it, and add a visually hidden polite region that announces one summary per new block ("Recon: ran nmap") and per state change (waiting, ended, failed). Mark only the streaming block `aria-busy`, for the duration of that block.

### 6. Pinned scrolling follows new blocks but not growing ones [d]

**Location:** `src/components/chat/Transcript.tsx:36-52`.

**Problem.** The autoscroll effect depends on `[blocks.length, pinned]` and computes `grown = blocks.length - lastCount.current`. A streaming assistant message keeps the same block count while its content grows. If the reader is pinned, no scroll happens, so the tail slides below the fold; `pinned` stays true, so the "Jump to latest" pill never appears either.

**What the operator experiences.** The transcript silently stops following the stream mid-message. The reader believes they are at the bottom (no pill, `pinned` true) while new text accumulates out of view - the exact failure the pinned model was meant to prevent, just quieter than the old yank.

**Fix.** Scroll on content growth, not block count: a `useLayoutEffect` keyed on `[blocks, pinned]`, or a `ResizeObserver` on the inner content that scrolls when `pinned` is true.

## 3. Worth considering

**W1. Still no turn or burst grouping [a].** `src/components/chat/Transcript.tsx:90-97` maps blocks one-to-one and `Block.tsx:55-58` returns a `ToolRow` per tool block. The new rows are compact and scannable, but a burst of 40 calls is still 40 bordered rows (about 42px each with the 12px gap): roughly 1,700px with no summary line, no collapse, and no "turn" container connecting an assistant message to the calls it prompted. Suggested fix: keep the block model, add a grouping pass over consecutive `tool` blocks for the same agent within a turn, and render a summary header ("18 calls, 2 failed, 40s") that expands to the rows.

**W2. Tabular output is still reflowed [b].** `ToolRow.tsx:150` puts `whitespace-pre-wrap` on the `<pre>`. Aligned output - `ls -la`, nmap, HTTP headers, diffs - wraps and misaligns. Use `whitespace-pre` with `overflow-x-auto`, as `Markdown.tsx:36-39` already does. While there, move `… N more lines` (`ToolRow.tsx:153`) out of the `<pre>`; it is currently selectable text inside the copyable region.

**W3. No time anchors [b].** `RawEvent.timestamp` exists (`lib/blocks.ts:5`) and `Block` drops it. A long scan cannot be correlated with the proxy log, and staleness is invisible. Put a time on the expanded tool header and a relative time on the group/summary line; keep per-block timestamps out of the scan path.

**W4. Failure auto-expand only works at mount [d].** `ToolRow.tsx:95` initialises `open` from `tool.status === "failed"`, but a row almost always mounts as "running" and becomes "failed" via a merge, so the intended auto-open never fires. Add an effect that opens on the running -> failed transition, and does not re-open if the reader closed it.

**W5. Nested scroll and copy affordances [d].** `ToolRow.tsx:150` (`max-h-72 overflow-auto`) sits inside the transcript scroller, so a wheel gesture over a long result scrolls the result, not the scan. Prefer no inner scroller when expanded (the 12-line preview already handles the collapsed case), or accept the inner scroll only for results over ~40 lines. The new copy button is a real improvement; extend it to `Markdown` code blocks, which still have none.

**W6. Re-render cost on every delta [performance].** `lib/blocks.ts:121-127` (`mergeBlocks`) rebuilds a Map and sorts up to 1500 blocks on every SSE batch, and `Transcript` re-renders every `Block` with no `memo` (`Block.tsx:55`). Streaming updates now arrive per batch (the gateway republishes changed events), so this runs continuously during a scan. Memoise `Block`/`ToolRow`, merge incrementally, and virtualize past ~200 visible blocks.

**W7. Empty and error states still collapse [c].** `useRunStream.ts:18` still swallows the fetch error (`catch(() => setRun(null))`), and `Transcript.tsx:57-71` renders "No activity yet" whenever `live` is false - so a 404, a 500 and a finished empty run look identical, with no retry. Separately, `waitingForUser` is derived from the selected agent only (`run.tsx:72`), so a waiting child is invisible unless selected; and the backend sets an agent to `waiting` after every successful send (`controller.py:525`), so the banner can persist while the agent is working. Split connection state from run state, and drive the waiting banner from the `wait_for_user` event rather than the agent status.

**W8. The composer still cannot grow [b].** `Composer.tsx:38-51` keeps `rows={1}` with `max-h-40` and no autosize, so the multi-line scope and credential instructions the product asks for scroll inside a 38px box. Autosize to content up to about ten rows. The hint at `:61-63` is now more accurate than before (the field enables on `waitingForUser`), but "a message to a paused scan resumes it" should be state-dependent.

## 4. Notes

- Contrast is fine: `--color-faint` (#8a919c) measures about 5.9:1 on `--color-panel` and 6.2:1 on canvas; the 10px size is the issue, not the colour (`index.css:9-11`).
- `Markdown` still maps h1-h3 to `<p>` (`Markdown.tsx:15-17`): visually restrained, semantically flat, so a long agent report has no heading outline for screen-reader navigation.
- `AgentTree` still names every collapse control "Expand"/"Collapse" (`AgentTree.tsx:109`) and emits `sr-only` text like "last child2" (`:143`), a role concatenated with a depth number.
- `animate-pulse` and `animate-spin` (`Transcript.tsx:63`, `:105`; `ToolRow.tsx:76`) have no `motion-reduce` guard.
- The header prints `$0.00` before the run loads (`run.tsx:127`) and never shows budget remaining, which is the number an operator watches during a paid scan.
- `useRunStream.ts:44` (`useMemo(() => blocks, [blocks])`) is a no-op; `run.tsx:275` labels the count "blocks", which is implementation vocabulary, not operator vocabulary.

## 5. Scope and not covered

**What the working tree already fixes.** The rewrite landed during this pass and addresses several defects from the pre-rewrite page: tool events now read `data.tool_name` with `status`/`args`/`result` (`lib/blocks.ts:65-98`); changed events are merged by id instead of appended (`mergeBlocks`, `useRunStream.ts:29-30`); the transcript uses a pinned-scroll model with a "Jump to latest" pill (`Transcript.tsx:36-52`, `:112-123`); the agent tree now filters the transcript by default with an explicit merged view (`run.tsx:64-69`); a live region exists (`Transcript.tsx:82-85`); and the tool row gained a verb, target, status icon and copy button (`ToolRow.tsx`). Those are no longer findings.

**Claims checked.** Twelve data and state claims traced from the page to its producer: the tool field names, both event cursors, the SSE seed, the 200-item page limit, run statuses, send routing, the `wait_for_user` representation, and the error fields.

**Reproduced.** Two, by executing shipped code with a stubbed import (no workspace file modified): the cursor-space mismatch in finding 1 (300 inserts + 1,000 updates -> page `e50..e249`, `e0` absent), and, before the rewrite, the update-drop that the new `_event_changed` counter fixes.

**Not verified.** No browser session (no dev server started), so nothing is measured from pixels: the px/char and height figures are computed from the Tailwind classes (`max-w-[820px]`, `max-w-[68ch]`, 13.5px text, 12px gap). No TypeScript build was run, so the tree is assumed to typecheck from reading, not from `tsc`. No screen-reader session: findings 5 and W1 and notes 2-4 come from markup. No load test for W6.

**Not covered.** `BrowserPanel` against a real sandbox, the export and delete flows, the findings board, and the shell beyond what `run.tsx` imports. Run statuses beyond starting/running/waiting/terminal were not exercised. The tree may have moved again after 11:50; re-check the hashes at the top before acting on a line number.

**Not changed.** No source file was modified; this report is the only artifact written.
