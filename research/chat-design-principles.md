# Chat interface design rules (as applied to the Metis run page)

**Provenance.** This file was written by the parent agent from the design-research
child's answer. The child could not write files (no write tool in its runtime), so
only its summary survived; the individual URLs it consulted were not captured and
are **not** reproduced here. Treat the attributions below as "the child reported
studying this", not as quote-level citations. Anything that needed a verifiable
source is marked accordingly in the repo, not invented here.

The child's verdict: for a dense technical agent console, seven rules matter more
than styling.

## 1. Full-width turn blocks, not right-aligned bubbles

Prose sits in a readable column (~72ch) with an author rail; user turns are tinted
rather than pushed to the right. Bubbles waste horizontal space on wide screens and
break the left-to-right scan line an operator uses when skimming a long run.
Reported sources: Claude Code, Braintrust, GitHub Primer.

**Applied:** `Block.tsx` — left border as the rail, `max-w-[68ch]` for prose.

## 2. Tool calls: one line, expandable, failures open

`verb target · duration · status` on a single row; expanding shows args and result
inline; full output belongs in a drawer; a failure opens by default. This is the
single biggest density win over dumping JSON into the transcript.
Reported sources: Claude Code, Braintrust, GitHub Actions.

**Applied:** `ToolRow.tsx` — verb map, target extraction, `failed` auto-expanded,
12-line preview with "… N more lines", copy button.

## 3. Reasoning is folded and labelled, never raw chain-of-thought

`Thought for 8.4s` with a two-line preview, expandable. Show a summary, not the
internal monologue, unless the operator asks for it.
Reported sources: Claude Help Center, Anthropic, Claude Code.

**Applied:** `Block.tsx` `Thinking` — duration from `data.duration_ms`, streaming
pulse, `+N lines` affordance.

## 4. Scroll: pin only when already at the bottom

If the reader has scrolled up, freeze the view and offer `Jump to latest (N)`.
Never yank someone away from the line they are reading; do jump to the top of a new
user turn.
Reported sources: NN/g on chat UX, Warp, Braintrust.

**Applied:** `Transcript.tsx` — 48px bottom threshold, unread counter, pill.

## 5. The composer stays live while the run is running

A running scan must still accept steering input. Enter queues, Ctrl/Cmd+Enter
sends immediately; queued items are visible and removable.
Reported sources: Cursor, VS Code Chat, Claude Code.

**Partially applied:** the composer is enabled while a run is active or waiting;
queueing/steering is **not** implemented yet (the protocol has one `agent.send_message`
path today).

## 6. Status is state + elapsed + counts + inline actions

`Waiting for approval` beats a bare `paused`. The header should answer "what is it
doing, how long, how much, how many agents" without opening anything.
Reported sources: Shape of AI, ChatGPT, NN/g.

**Applied:** header shows target, status chip, elapsed, cost, agent count, live dot;
a second strip carries `run.error` and finding counts by severity.

## 7. Accessibility: one polite live region, never the whole log

`role="log"` with `aria-live="polite"` on the transcript makes a screen reader
announce every streaming token. Announce status changes instead; never move focus.
Reported sources: WCAG 2.2, MDN ARIA live regions.

**Applied:** the log has `aria-live="off"`; a visually hidden polite line announces
"run is live" / "the agent is waiting for your reply".

## Where sources disagree

Bubbles vs full-width: consumer chat products use bubbles; agent consoles do not.
The disagreement is real and follows from task: scanning a long run is closer to
reading logs than to a conversation, so the console convention wins here.
