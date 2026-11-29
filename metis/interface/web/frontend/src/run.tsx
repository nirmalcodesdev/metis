import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, ArrowLeft, Download, GitBranch, Monitor, Square, Trash2, X } from "lucide-react";
import { deleteRun, sendCommand, stopRun, type Me } from "./api";
import { useRunStream } from "./hooks/useRunStream";
import { AgentTree } from "./components/chat/AgentTree";
import { BrowserPanel } from "./components/chat/BrowserPanel";
import { Composer } from "./components/chat/Composer";
import { Transcript } from "./components/chat/Transcript";

const STATUS_TONE: Record<string, string> = {
  running: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  starting: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  waiting: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  completed: "border-[var(--color-line)] bg-white/5 text-[var(--color-muted)]",
  failed: "border-red-500/30 bg-red-500/10 text-red-300",
  stopped: "border-[var(--color-line)] bg-white/5 text-[var(--color-muted)]",
};

function elapsed(createdAt?: string): string {
  if (!createdAt) return "";
  const started = Date.parse(createdAt.endsWith("Z") ? createdAt : `${createdAt}Z`);
  if (Number.isNaN(started)) return "";
  const seconds = Math.max(0, Math.round((Date.now() - started) / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  return minutes < 60 ? `${minutes}m` : `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

export default function RunPage({ me, runId }: { me: Me; runId: string }) {
  const { run, blocks, live, total, hasEarlier, loadEarlier, loadingEarlier } =
    useRunStream(runId);
  const [selected, setSelected] = useState("");
  const [drawer, setDrawer] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [gone, setGone] = useState(false);
  const [browserNote, setBrowserNote] = useState<string | null>(null);
  const [browserOpen, setBrowserOpen] = useState(false);
  const [showAllAgents, setShowAllAgents] = useState(false);

  const agents = run?.agents ?? [];
  const rootId = useMemo(
    () => agents.find((agent) => !agent.parent_id)?.id ?? agents[0]?.id ?? "",
    [agents]
  );
  const active = run ? ["starting", "running", "waiting"].includes(run.status) : false;

  useEffect(() => {
    if (!selected && rootId) setSelected(rootId);
  }, [rootId, selected]);

  const names = useMemo(
    () => new Map(agents.map((agent) => [agent.id, agent.name ?? agent.id])),
    [agents]
  );

  const counts = useMemo(() => {
    const map = new Map<string, number>();
    for (const finding of run?.vulnerabilities ?? []) {
      if (finding.agent_id) map.set(finding.agent_id, (map.get(finding.agent_id) ?? 0) + 1);
    }
    return map;
  }, [run?.vulnerabilities]);

  // The TUI shows one agent's transcript at a time; the merged view is an
  // explicit choice, not an accident of rendering every event.
  const visible = useMemo(
    () => (showAllAgents ? blocks : blocks.filter((block) => block.agentId === selected)),
    [blocks, selected, showAllAgents]
  );

  const selectedAgent = agents.find((agent) => agent.id === selected);
  const waitingForUser = selectedAgent?.status === "waiting";
  const status = run?.status ?? "loading";
  const findings = run?.vulnerabilities ?? [];
  const severity = findings.reduce<Record<string, number>>((counts, finding) => {
    const level = String(finding.severity ?? "info").toLowerCase();
    counts[level] = (counts[level] ?? 0) + 1;
    return counts;
  }, {});

  const send = async (text: string) => {
    setError(null);
    try {
      await sendCommand(me.csrf, runId, "agent.send_message", {
        agent_id: selected,
        message: text,
      });
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Message was not delivered.");
      throw exception;
    }
  };

  return (
    <div className="flex h-screen flex-col bg-[var(--color-canvas)]">
      <header className="shrink-0 border-b border-[var(--color-line)] bg-[var(--color-panel)]/50">
        <div className="flex h-12 items-center gap-2.5 px-3 sm:px-4">
          <a
            href="/"
            className="grid h-7 w-7 place-items-center rounded-md text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
            aria-label="Back to runs"
          >
            <ArrowLeft size={15} />
          </a>

          <button
            type="button"
            onClick={() => setDrawer(true)}
            className="flex h-7 min-w-0 items-center gap-1.5 rounded-md border border-[var(--color-line)] px-2 text-[11.5px] text-[var(--color-muted)] lg:hidden"
            aria-expanded={drawer}
          >
            <GitBranch size={12} />
            <span className="max-w-[7rem] truncate">{names.get(selected) ?? "agents"}</span>
            <span className="sr-only">Open agent tree</span>
          </button>

          <div className="min-w-0 flex-1">
            <div className="flex items-baseline gap-2">
              <span className="truncate font-mono text-[12.5px] text-[var(--color-ink)]">
                {run?.target ?? runId}
              </span>
              <span
                className={`shrink-0 rounded border px-1.5 py-px text-[10px] ${
                  STATUS_TONE[status] ?? STATUS_TONE.stopped
                }`}
              >
                {status}
              </span>
            </div>
            <div className="mt-0.5 flex items-center gap-2 font-mono text-[10.5px] text-[var(--color-faint)]">
              <span>{elapsed(run?.created_at)}</span>
              <span aria-hidden>·</span>
              <span>${(run?.usage?.cost ?? 0).toFixed(2)}</span>
              <span aria-hidden>·</span>
              <span>
                {agents.length} agent{agents.length === 1 ? "" : "s"}
              </span>
              <span aria-hidden>·</span>
              <span className={live ? "text-emerald-400" : ""}>{live ? "live" : "idle"}</span>
            </div>
          </div>

          <div className="flex items-center gap-0.5">
            {active && (
              <button
                className="grid h-7 w-7 place-items-center rounded-md text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
                aria-label="Stop run"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await stopRun(me.csrf, runId);
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                <Square size={12} />
              </button>
            )}
            <button
              type="button"
              className="grid h-7 w-7 place-items-center rounded-md text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
              aria-label="Open browser desktop"
              title={browserNote ?? "Show the sandbox browser beside the transcript"}
              onClick={() => {
                setBrowserNote(null);
                setBrowserOpen((value) => !value);
              }}
            >
              <Monitor size={13} />
            </button>
            <a
              href={`/api/runs/${runId}/export`}
              className="grid h-7 w-7 place-items-center rounded-md text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
              aria-label="Export run"
              title="Download the run directory as a zip"
            >
              <Download size={13} />
            </a>
            <button
              className="grid h-7 w-7 place-items-center rounded-md text-[var(--color-muted)] hover:bg-red-500/10 hover:text-red-300"
              aria-label="Delete run"
              disabled={busy || gone}
              onClick={async () => {
                if (!window.confirm("Delete this run and its artifacts? This cannot be undone."))
                  return;
                setBusy(true);
                try {
                  await deleteRun(me.csrf, runId);
                  setGone(true);
                  window.location.href = "/";
                } catch (exception) {
                  setError(exception instanceof Error ? exception.message : "Delete failed.");
                } finally {
                  setBusy(false);
                }
              }}
            >
              <Trash2 size={13} />
            </button>
          </div>
        </div>

        {browserNote && (
          <p
            role="status"
            className="border-t border-[var(--color-line)] px-4 py-1.5 text-[11.5px] text-[var(--color-muted)]"
          >
            {browserNote}
          </p>
        )}
        {(run?.error || findings.length > 0) && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-[var(--color-line)] px-4 py-1.5 text-[11.5px]">
            {run?.error && (
              <span className="flex min-w-0 items-center gap-1.5 text-red-300">
                <AlertTriangle size={11} className="shrink-0" />
                <span className="truncate">{run.error}</span>
              </span>
            )}
            {findings.length > 0 && (
              <span className="flex items-center gap-2 text-[var(--color-muted)]">
                <span className="text-[var(--color-faint)]">findings</span>
                {(["critical", "high", "medium", "low"] as const)
                  .filter((level) => severity[level])
                  .map((level) => (
                    <span key={level} className="font-mono">
                      {severity[level]} {level}
                    </span>
                  ))}
              </span>
            )}
          </div>
        )}
      </header>

      {drawer && (
        <div className="fixed inset-0 z-30 lg:hidden">
          <button
            type="button"
            className="absolute inset-0 bg-black/60"
            aria-label="Close agent tree"
            onClick={() => setDrawer(false)}
          />
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Agents"
            className="absolute inset-y-0 left-0 flex w-[min(19rem,85vw)] flex-col border-r border-[var(--color-line)] bg-[var(--color-panel)]"
          >
            <div className="flex h-12 items-center justify-between border-b border-[var(--color-line)] px-3">
              <span className="text-[11px] tracking-[0.08em] text-[var(--color-faint)] uppercase">
                Agents
              </span>
              <button
                type="button"
                onClick={() => setDrawer(false)}
                className="grid h-7 w-7 place-items-center rounded text-[var(--color-muted)] hover:bg-white/5"
                aria-label="Close"
              >
                <X size={14} />
              </button>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto py-2">
              <AgentTree
                agents={agents}
                selected={selected}
                onSelect={(id) => {
                  setSelected(id);
                  setDrawer(false);
                }}
                counts={counts}
              />
            </div>
          </div>
        </div>
      )}

      <div className="flex min-h-0 flex-1">
        <aside className="hidden w-56 shrink-0 flex-col border-r border-[var(--color-line)] bg-[var(--color-panel)]/30 lg:flex">
          <div className="flex items-center justify-between px-3 py-2.5">
            <span className="text-[10.5px] tracking-[0.08em] text-[var(--color-faint)] uppercase">
              Agents
            </span>
            <button
              type="button"
              onClick={() => setShowAllAgents((value) => !value)}
              aria-pressed={showAllAgents}
              className={`rounded border px-1.5 py-0.5 text-[10px] ${
                showAllAgents
                  ? "border-[var(--color-accent)]/40 bg-[var(--color-accent)]/10 text-blue-200"
                  : "border-[var(--color-line)] text-[var(--color-faint)] hover:text-[var(--color-muted)]"
              }`}
              title="Show every agent's events in one transcript"
            >
              merged
            </button>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto">
            <AgentTree agents={agents} selected={selected} onSelect={setSelected} counts={counts} />
          </div>
          <div className="border-t border-[var(--color-line)] px-3 py-2 font-mono text-[10.5px] text-[var(--color-faint)]">
            {visible.length === blocks.length
              ? `${blocks.length} blocks`
              : `${visible.length} of ${blocks.length} blocks`}
          </div>
        </aside>

        <main className="flex min-w-0 flex-1 flex-col">
          {error && (
            <p className="border-b border-red-500/20 bg-red-500/5 px-4 py-2 text-[12px] text-red-300">
              {error}
            </p>
          )}
          <Transcript
            blocks={visible}
            names={names}
            live={live}
            waitingForUser={waitingForUser}
            total={total}
            loaded={blocks.length}
            hasEarlier={hasEarlier}
            loadingEarlier={loadingEarlier}
            onLoadEarlier={loadEarlier}
            archived={!live && ["completed", "failed", "stopped"].includes(status)}
          />
          <Composer
            agentName={names.get(selected) ?? "root"}
            onSend={send}
            disabled={!active && !waitingForUser}
          />
        </main>

        <BrowserPanel runId={runId} open={browserOpen} onClose={() => setBrowserOpen(false)} />
      </div>
    </div>
  );
}
