import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  Download,
  ListTree,
  Monitor,
  ShieldAlert,
  Square,
  Trash2,
} from "lucide-react";
import { deleteRun, sendCommand, stopRun, type Me } from "../api";
import { useRunStream } from "../hooks/useRunStream";
import { AgentTree, agentPath } from "../components/chat/AgentTree";
import { BrowserPanel } from "../components/chat/BrowserPanel";
import { Composer } from "../components/chat/Composer";
import { Transcript } from "../components/chat/Transcript";
import { ReportDialog } from "../components/ReportDialog";
import type { ReportRecord } from "../components/chat/ToolResult";
import { Dialog } from "../ui/Dialog";
import { EmptyState, SeverityChip, StatusChip } from "../ui/kit";
import { elapsed, money, countdown, remainingWindow, tokens } from "../lib/format";

type Finding = Record<string, unknown>;

const ACTIVE = ["starting", "running", "waiting", "budget_paused"];

function asText(value: unknown): string {
  return typeof value === "string" ? value : value === undefined || value === null ? "" : String(value);
}

function FindingsList({
  findings,
  onOpen,
}: {
  findings: Finding[];
  onOpen: (finding: Finding) => void;
}) {
  if (findings.length === 0) {
    return (
      <EmptyState
        icon={<ShieldAlert size={16} />}
        title="No findings yet"
        hint="Validated reports land here as the scan progresses."
      />
    );
  }
  return (
    <ul className="divide-y divide-[var(--color-line)]">
      {findings.map((finding, index) => (
        <li key={asText(finding.id) || index}>
          <button
            type="button"
            onClick={() => onOpen(finding)}
            className="flex w-full flex-col gap-1 px-3 py-2.5 text-left transition-colors duration-120 hover:bg-white/[0.035]"
          >
            <span className="flex items-center gap-1.5">
              <SeverityChip severity={asText(finding.severity) || "info"} />
              <span className="min-w-0 flex-1 truncate text-[12px] text-[var(--color-ink)]">
                {asText(finding.title) || "Untitled report"}
              </span>
            </span>
            {asText(finding.endpoint) && (
              <span className="truncate font-mono text-[10.5px] text-[var(--color-faint)]">
                {asText(finding.endpoint)}
              </span>
            )}
          </button>
        </li>
      ))}
    </ul>
  );
}

export default function RunPage({ me, runId }: { me: Me; runId: string }) {
  const {
    run,
    blocks,
    live,
    total,
    hasEarlier,
    loadEarlier,
    loadingEarlier,
    loadAgentHistory,
    agentHistoryLoading,
    agentHistoryExhausted,
  } = useRunStream(runId);
  const [selected, setSelected] = useState("");
  const [treeOpen, setTreeOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<ReportRecord | null>(null);
  const [findingsOpen, setFindingsOpen] = useState(false);
  const [browserOpen, setBrowserOpen] = useState(false);
  const [clock, setClock] = useState(0);
  // Agents the operator just stopped, mapped to the status they had at that
  // moment. The gateway forwards the command and the worker reports the new
  // status, but that round trip is invisible for a moment (and forever on a
  // stub worker), so the rail and composer show the stop immediately. The
  // override expires as soon as the server reports any different status —
  // which is also what happens when a message wakes the agent again.
  const [stopping, setStopping] = useState<Map<string, string>>(new Map());

  const rawAgents = useMemo(() => run?.agents ?? [], [run]);
  const agents = useMemo(
    () =>
      rawAgents.map((agent) =>
        stopping.get(agent.id) === (agent.status ?? "")
          ? { ...agent, status: "stopped" }
          : agent
      ),
    [rawAgents, stopping]
  );
  const rootId = agents.find((agent) => !agent.parent_id)?.id ?? agents[0]?.id ?? "";
  const treeReady = agents.length > 0;
  const status = run?.status ?? "loading";
  const active = ACTIVE.includes(status);
  // Until the run record and the first transcript page land, the console shows
  // a loading state — no half-built tree, no empty rail.
  const booting = !run || (agents.length === 0 && blocks.length === 0 && active);

  const findings = (run?.vulnerabilities ?? []) as Finding[];
  const severity = findings.reduce<Record<string, number>>((counts, finding) => {
    const level = asText(finding.severity).toLowerCase() || "info";
    counts[level] = (counts[level] ?? 0) + 1;
    return counts;
  }, {});
  // The scan window is a countdown, not a label: born from created_at + the
  // requested duration, ticking with the same clock that drives the elapsed time.
  const now = clock || Date.now();
  const remaining = remainingWindow(run?.created_at, run?.duration, now);

  // A 1s clock so the elapsed timer and live agent lifetimes tick even when no
  // event arrives.
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => setClock(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [active, clock]);

  // The root agent is the run's entry point: it is what the console selects
  // until the operator picks another node, and where the selection returns when
  // the chosen agent disappears.
  useEffect(() => {
    if (agents.length === 0) return;
    if (!agents.some((agent) => agent.id === selected)) setSelected(rootId);
  }, [agents, selected, rootId]);

  // Once the worker reports a different status (terminal, or waiting again
  // after a message woke it), the optimistic stop has done its job.
  useEffect(() => {
    if (stopping.size === 0) return;
    setStopping((previous) => {
      const next = new Map(previous);
      for (const [id, at] of previous) {
        const agent = rawAgents.find((candidate) => candidate.id === id);
        if (!agent || (agent.status ?? "") !== at) next.delete(id);
      }
      return next.size === previous.size ? previous : next;
    });
  }, [rawAgents, stopping]);

  const names = useMemo(
    () => new Map(agents.map((agent) => [agent.id, agent.name ?? agent.id])),
    [agents]
  );
  const counts = useMemo(() => {
    const map = new Map<string, number>();
    for (const block of blocks) {
      if (!block.agentId) continue;
      map.set(block.agentId, (map.get(block.agentId) ?? 0) + 1);
    }
    return map;
  }, [blocks]);

  const visible = useMemo(
    () =>
      selected
        ? blocks.filter((block) => !block.agentId || block.agentId === selected)
        : blocks,
    [blocks, selected]
  );

  // An agent that finished outside the seeded tail shows an empty view: pull
  // its transcript from the gateway on demand instead of the placeholder.
  useEffect(() => {
    if (!selected || agentHistoryLoading || agentHistoryExhausted.has(selected)) return;
    if (blocks.some((block) => block.agentId === selected)) return;
    loadAgentHistory(selected);
  }, [selected, blocks, agentHistoryLoading, agentHistoryExhausted, loadAgentHistory]);

  const selectedAgent = agents.find((agent) => agent.id === selected);
  const waitingForUser = selectedAgent?.status === "waiting";
  const treeReadyForSend = Boolean(
    selectedAgent && ["starting", "running", "stopping"].includes(selectedAgent.status ?? "")
  );
  const path = selected ? agentPath(agents, selected) : [];
  const runningCount = agents.filter((agent) => ACTIVE.includes(agent.status ?? "")).length;

  const send = async (text: string) => {
    setError(null);
    try {
      await sendCommand(me.csrf, runId, "agent.send_message", {
        agent_id: selected || rootId,
        message: text,
      });
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Message was not delivered.");
      throw exception;
    }
  };

  /** An agent plus every descendant — what the worker cancels when stopped. */
  const subtreeOf = (rootId: string): string[] => {
    const ids = new Set([rootId]);
    let grew = true;
    while (grew) {
      grew = false;
      for (const agent of rawAgents) {
        const parent = agent.parent_id ?? "";
        if (parent && ids.has(parent) && !ids.has(agent.id)) {
          ids.add(agent.id);
          grew = true;
        }
      }
    }
    return [...ids];
  };

  const stopAgent = async (agentId = selected) => {
    if (!agentId) return;
    // The worker stops the whole subtree (cancel_descendants_graceful), so the
    // rail reflects that immediately: a stopped root means every live agent
    // stopped. Agents that already finished keep their outcome.
    const ids = subtreeOf(agentId).filter((id) => {
      const agent = rawAgents.find((candidate) => candidate.id === id);
      return (
        agent !== undefined && ACTIVE.includes(agent.status ?? "") && !stopping.has(id)
      );
    });
    if (ids.length === 0) return;
    const previous = stopping;
    const next = new Map(stopping);
    for (const id of ids) {
      const agent = rawAgents.find((candidate) => candidate.id === id);
      next.set(id, agent?.status ?? "running");
    }
    setError(null);
    setStopping(next);
    try {
      await sendCommand(me.csrf, runId, "agent.stop", { agent_id: agentId });
    } catch (exception) {
      setStopping(previous);
      setError(exception instanceof Error ? exception.message : "The agent did not stop.");
    }
  };

  const stopEverything = async () => {
    if (!window.confirm("Stop this scan? Running agents are cancelled.")) return;
    const live = rawAgents.filter((agent) => ACTIVE.includes(agent.status ?? ""));
    const previous = stopping;
    if (live.length > 0) {
      const next = new Map(stopping);
      for (const agent of live) next.set(agent.id, agent.status ?? "running");
      setStopping(next);
    }
    setBusy(true);
    try {
      await stopRun(me.csrf, runId);
    } catch (exception) {
      setStopping(previous);
      setError(exception instanceof Error ? exception.message : "The scan did not stop.");
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!window.confirm("Delete this run and its artifacts? This cannot be undone.")) return;
    setBusy(true);
    try {
      await deleteRun(me.csrf, runId);
      window.location.href = "/";
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Delete failed.");
      setBusy(false);
    }
  };

  const tree = (
    <AgentTree
      agents={agents}
      selected={selected}
      onSelect={(id) => {
        setSelected(id);
        setTreeOpen(false);
      }}
      onStop={(id) => void stopAgent(id)}
      counts={counts}
      now={clock || Date.now()}
    />
  );

  return (
    <div className="flex h-screen flex-col bg-[var(--color-canvas)]">
      <header className="flex h-14 shrink-0 flex-col justify-center border-b border-[var(--color-line)] px-3 sm:px-4">
        <div className="flex items-center gap-2">
          <a
            href="/"
            aria-label="Back to dashboard"
            className="grid h-7 w-7 shrink-0 place-items-center rounded-md text-[var(--color-muted)] transition-colors duration-120 hover:bg-[var(--color-raised)] hover:text-[var(--color-ink)]"
          >
            <ArrowLeft size={15} />
          </a>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="truncate font-mono text-[12.5px] text-[var(--color-ink)]">
                {run?.target ?? runId}
              </span>
              <StatusChip status={status} />
            </div>
            <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[10.5px] text-[var(--color-faint)]">
              <span className="tabular">
                {active ? elapsed(run?.created_at) : run?.created_at ? "finished" : "…"}
              </span>
              {run?.duration && (
                <>
                  <span aria-hidden>·</span>
                  <span>window {run.duration}</span>
                  {active && remaining !== null && (
                    <>
                      <span aria-hidden>·</span>
                      <span
                        className={`tabular ${remaining <= 300 ? "text-amber-300" : ""}`}
                        title={`${run.duration} window starting at ${run.created_at ?? "—"}`}
                      >
                        {remaining > 0 ? `${countdown(remaining)} left` : "window elapsed"}
                      </span>
                    </>
                  )}
                </>
              )}
              <span aria-hidden>·</span>
              <span className="tabular">{money(run?.usage?.cost)}</span>
              {run?.usage?.total_tokens ? (
                <>
                  <span aria-hidden>·</span>
                  <span className="tabular">{tokens(run.usage.total_tokens)} tokens</span>
                </>
              ) : null}
              <span aria-hidden>·</span>
              <span>{treeReady ? `${agents.length} agent${agents.length === 1 ? "" : "s"}` : "connecting…"}</span>
              <span aria-hidden>·</span>
              <span className={live ? "text-emerald-400" : ""}>
                {live ? "live" : status === "loading" ? "…" : "idle"}
              </span>
              {run?.mode && (
                <>
                  <span aria-hidden>·</span>
                  <span>{run.mode}</span>
                </>
              )}
            </div>
          </div>

          <div className="ml-auto flex items-center gap-0.5">
            {findings.length > 0 && (
              <span className="lg:hidden">
                <button
                  type="button"
                  onClick={() => setFindingsOpen(true)}
                  className="btn btn-ghost !min-h-7 !px-2 text-[11.5px]"
                >
                  <ShieldAlert size={12} /> {findings.length}
                </button>
              </span>
            )}
            {active && (
              <button
                type="button"
                onClick={() => void stopEverything()}
                disabled={busy}
                aria-label="Stop run"
                className="grid h-7 w-7 place-items-center rounded-md text-[var(--color-muted)] transition-colors duration-120 hover:bg-red-500/10 hover:text-red-300"
              >
                <Square size={12} />
              </button>
            )}
            <button
              type="button"
              aria-label="Open browser desktop"
              title="Show the sandbox browser beside the transcript"
              onClick={() => setBrowserOpen((value) => !value)}
              className={`flex h-7 items-center gap-1.5 rounded-md px-2 text-[12px] transition-colors duration-120 ${
                browserOpen
                  ? "bg-[var(--color-raised)] text-[var(--color-ink)]"
                  : "text-[var(--color-muted)] hover:bg-[var(--color-raised)] hover:text-[var(--color-ink)]"
              }`}
            >
              <Monitor size={13} />
              Browser
            </button>
            <a
              href={`/api/runs/${runId}/export`}
              aria-label="Export run"
              title="Download the run directory as a zip"
              className="grid h-7 w-7 place-items-center rounded-md text-[var(--color-muted)] transition-colors duration-120 hover:bg-[var(--color-raised)] hover:text-[var(--color-ink)]"
            >
              <Download size={13} />
            </a>
            <button
              type="button"
              aria-label="Delete run"
              disabled={busy}
              onClick={() => void remove()}
              className="grid h-7 w-7 place-items-center rounded-md text-[var(--color-muted)] transition-colors duration-120 hover:bg-red-500/10 hover:text-red-300"
            >
              <Trash2 size={13} />
            </button>
          </div>
        </div>
      </header>

      {(run?.error || error || findings.length > 0) && (
        <div className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-0.5 border-b border-[var(--color-line)] px-4 py-1 text-[11.5px]">
          {(run?.error || error) && (
            <span className="flex min-w-0 items-center gap-1.5 text-red-300">
              <AlertTriangle size={11} aria-hidden className="shrink-0" />
              <span className="truncate">{run?.error ?? error}</span>
            </span>
          )}
          {findings.length > 0 && (
            <span className="flex items-center gap-2 text-[var(--color-muted)]">
              <span className="text-[var(--color-faint)]">findings</span>
              {(["critical", "high", "medium", "low"] as const)
                .filter((level) => severity[level])
                .map((level) => (
                  <span key={level} className="tabular font-mono">
                    {severity[level]} {level}
                  </span>
                ))}
            </span>
          )}
        </div>
      )}

      <div className="flex min-h-0 flex-1">
        <aside
          aria-label="Agent tree"
          className="hidden w-[13.5rem] shrink-0 flex-col overflow-hidden border-r border-[var(--color-line)] bg-[var(--color-panel)]/30 md:flex"
        >
          {treeReady ? (
            <>
              <div className="flex items-center justify-between px-3 pb-1 pt-2.5">
                <span className="label">Agents</span>
                <span className="tabular font-mono text-[10px] text-[var(--color-faint)]">
                  {agents.length}
                </span>
              </div>
              <div className="min-h-0 flex-1 overflow-y-auto pb-2">{tree}</div>
              <div className="mt-auto border-t border-[var(--color-line)] px-3 py-2 font-mono text-[10px] text-[var(--color-faint)]">
                {runningCount > 0
                  ? `${runningCount} live · ${agents.length} total`
                  : `${agents.length} agent${agents.length === 1 ? "" : "s"}`}
              </div>
            </>
          ) : null}
        </aside>

        <main className="flex min-w-0 flex-1 flex-col">
          {treeReady && (
            <div className="flex shrink-0 items-center gap-1 border-b border-[var(--color-line)] px-3 py-1.5 md:hidden">
              <button
                type="button"
                onClick={() => setTreeOpen(true)}
                aria-label="Browse agents"
                className="flex min-w-0 flex-1 items-center gap-2 rounded-md border border-[var(--color-line)] bg-[var(--color-panel)] px-2 py-1 text-[11.5px] text-[var(--color-muted)]"
              >
                <ListTree size={13} aria-hidden className="shrink-0 text-[var(--color-faint)]" />
                <span className="truncate">{names.get(selected) ?? "Agents"}</span>
                <span className="ml-auto shrink-0 font-mono text-[10px] text-[var(--color-faint)]">
                  {agents.length}
                </span>
              </button>
            </div>
          )}
          <div className="flex h-9 shrink-0 items-center gap-2 border-b border-[var(--color-line)] px-3 text-[11px] text-[var(--color-faint)] sm:px-4">
            <nav aria-label="Agent path" className="min-w-0 flex-1 truncate">
              {path.length > 0 ? (
                path.map((name, index) => (
                  <span key={`${name}-${index}`}>
                    {index > 0 && <span className="px-1 text-[var(--color-faint)]">/</span>}
                    <span className={index === path.length - 1 ? "text-[var(--color-muted)]" : ""}>
                      {name}
                    </span>
                  </span>
                ))
              ) : (
                <span>{booting ? "loading…" : "no agent selected"}</span>
              )}
            </nav>
          </div>
          <Transcript
            blocks={visible}
            names={names}
            live={live}
            waitingForUser={waitingForUser}
            loading={booting}
            total={total}
            loaded={blocks.length}
            hasEarlier={hasEarlier}
            loadingEarlier={loadingEarlier}
            onLoadEarlier={loadEarlier}
            archived={!live && ["completed", "failed", "stopped"].includes(status)}
            onOpenReport={(opened) => setReport(opened)}
          />
          <Composer
            agentName={names.get(selected) ?? (treeReady ? "Metis" : "connecting…")}
            agentStatus={selectedAgent?.status ?? run?.status}
            onSend={send}
            // Only a *running* agent blocks the input (its own stop button takes
            // over). A stopped or finished agent stays messageable: the worker
            // queues the message and wakes it when it can, and answers with a
            // command error when it cannot.
            disabled={booting}
            disabledReason={booting ? "Loading the scan…" : undefined}
            notice={
              !booting && !active
                ? run?.resumable
                  ? "This scan is paused — message a stopped or failed agent to resume it."
                  : "This scan has ended — a message cannot restart it. Start a new scan."
                : undefined
            }
            onStopAgent={treeReadyForSend ? () => void stopAgent() : undefined}
            stopDisabled={busy}
          />
        </main>

        <aside
          aria-label="Findings"
          className="hidden w-[19rem] shrink-0 flex-col overflow-y-auto border-l border-[var(--color-line)] bg-[var(--color-panel)]/30 lg:flex"
        >
          <div className="flex h-9 items-center justify-between border-b border-[var(--color-line)] px-3">
            <span className="label">Findings</span>
            <span className="tabular font-mono text-[10.5px] text-[var(--color-faint)]">
              {findings.length}
            </span>
          </div>
          <FindingsList findings={findings} onOpen={(finding) => setReport(finding)} />
        </aside>
      </div>

      <BrowserPanel
        runId={runId}
        open={browserOpen}
        onClose={() => setBrowserOpen(false)}
      />

      <Dialog
        open={treeOpen}
        onClose={() => setTreeOpen(false)}
        title="Agents"
        description="The root agent, the subagents it spawned, and their workers."
      >
        <div className="max-h-[60vh] overflow-y-auto">{tree}</div>
      </Dialog>

      <Dialog
        open={findingsOpen}
        onClose={() => setFindingsOpen(false)}
        title="Findings"
        description="Validated reports for this run."
        width="wide"
      >
        <FindingsList
          findings={findings}
          onOpen={(finding) => {
            setFindingsOpen(false);
            setReport(finding);
          }}
        />
      </Dialog>

      <ReportDialog report={report} onClose={() => setReport(null)} />
    </div>
  );
}
