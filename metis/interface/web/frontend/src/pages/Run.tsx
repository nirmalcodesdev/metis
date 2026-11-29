import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  Download,
  Monitor,
  ShieldAlert,
  Square,
  Trash2,
  Users,
} from "lucide-react";
import { deleteRun, sendCommand, stopRun, type Me } from "../api";
import { useRunStream } from "../hooks/useRunStream";
import { BrowserPanel } from "../components/chat/BrowserPanel";
import { Composer } from "../components/chat/Composer";
import { Transcript } from "../components/chat/Transcript";
import { ReportDialog } from "../components/ReportDialog";
import type { ReportRecord } from "../components/chat/ToolResult";
import { Dialog } from "../ui/Dialog";
import { EmptyState, SeverityChip, StatusChip } from "../ui/kit";
import { elapsed, money } from "../lib/format";

type Finding = Record<string, unknown>;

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
  const { run, blocks, live, total, hasEarlier, loadEarlier, loadingEarlier } = useRunStream(runId);
  const [selected, setSelected] = useState<string>("*");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<ReportRecord | null>(null);
  const [findingsOpen, setFindingsOpen] = useState(false);
  const [browserOpen, setBrowserOpen] = useState(false);
  const [clock, setClock] = useState(0);

  const agents = run?.agents ?? [];
  const rootId = agents.find((agent) => !agent.parent_id)?.id ?? agents[0]?.id ?? "";
  const status = run?.status ?? "loading";
  const active = ["starting", "running", "waiting"].includes(status);
  const findings = (run?.vulnerabilities ?? []) as Finding[];
  const severity = findings.reduce<Record<string, number>>((counts, finding) => {
    const level = asText(finding.severity).toLowerCase() || "info";
    counts[level] = (counts[level] ?? 0) + 1;
    return counts;
  }, {});

  // A 1s clock so the elapsed timer ticks even when no event arrives.
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => setClock(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [active, clock]);

  useEffect(() => {
    if (selected === "*") return;
    if (agents.length > 0 && !agents.some((agent) => agent.id === selected)) setSelected("*");
  }, [agents, selected]);

  const names = useMemo(
    () => new Map(agents.map((agent) => [agent.id, agent.name ?? agent.id])),
    [agents]
  );

  const visible = useMemo(
    () =>
      selected === "*" ? blocks : blocks.filter((block) => !block.agentId || block.agentId === selected),
    [blocks, selected]
  );

  const selectedAgent = agents.find((agent) => agent.id === selected);
  const waitingForUser = selectedAgent?.status === "waiting";

  const send = async (text: string) => {
    setError(null);
    try {
      await sendCommand(me.csrf, runId, "agent.send_message", {
        agent_id: selected === "*" ? rootId : selected,
        message: text,
      });
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Message was not delivered.");
      throw exception;
    }
  };

  const stopAgent = async () => {
    if (selected === "*") return;
    setBusy(true);
    setError(null);
    try {
      await sendCommand(me.csrf, runId, "agent.stop", { agent_id: selected });
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "The agent did not stop.");
    } finally {
      setBusy(false);
    }
  };

  const stopEverything = async () => {
    if (!window.confirm("Stop this scan? Running agents are cancelled.")) return;
    setBusy(true);
    try {
      await stopRun(me.csrf, runId);
    } catch (exception) {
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
                </>
              )}
              <span aria-hidden>·</span>
              <span className="tabular">{money(run?.usage?.cost)}</span>
              <span aria-hidden>·</span>
              <span>
                {agents.length} agent{agents.length === 1 ? "" : "s"}
              </span>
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
              className="grid h-7 w-7 place-items-center rounded-md text-[var(--color-muted)] transition-colors duration-120 hover:bg-[var(--color-raised)] hover:text-[var(--color-ink)]"
            >
              <Monitor size={13} />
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
          className="hidden w-[13.5rem] shrink-0 flex-col overflow-y-auto border-r border-[var(--color-line)] bg-[var(--color-panel)]/30 md:flex"
        >
          <div className="flex items-center justify-between px-2.5 pb-1 pt-2.5">
            <span className="label">Agents</span>
            <span className="tabular font-mono text-[10px] text-[var(--color-faint)]">{agents.length}</span>
          </div>
          <button
            type="button"
            onClick={() => setSelected("*")}
            aria-pressed={selected === "*"}
            className={`flex h-8 items-center gap-2 rounded-md px-2.5 text-[12px] transition-colors duration-120 ${
              selected === "*"
                ? "bg-[var(--color-raised)] text-[var(--color-ink)]"
                : "text-[var(--color-muted)] hover:bg-[var(--color-raised)]/60 hover:text-[var(--color-ink)]"
            }`}
          >
            <Users size={13} aria-hidden className="text-[var(--color-faint)]" />
            All agents
            <span className="tabular ml-auto font-mono text-[10px] text-[var(--color-faint)]">
              {blocks.length}
            </span>
          </button>
          <ul className="mt-0.5 space-y-0.5 px-1">
            {agents.map((agent) => {
              const count = blocks.filter((block) => block.agentId === agent.id).length;
              const current = selected === agent.id;
              return (
                <li key={agent.id} className="flex items-center gap-0.5">
                  <button
                    type="button"
                    onClick={() => setSelected(agent.id)}
                    aria-pressed={current}
                    className={`flex h-8 min-w-0 flex-1 items-center gap-2 rounded-md px-1.5 text-[12px] transition-colors duration-120 ${
                      current
                        ? "bg-[var(--color-raised)] text-[var(--color-ink)]"
                        : "text-[var(--color-muted)] hover:bg-[var(--color-raised)]/60 hover:text-[var(--color-ink)]"
                    }`}
                  >
                    <span
                      aria-hidden
                      className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                        agent.status === "running"
                          ? "bg-emerald-400"
                          : agent.status === "waiting"
                            ? "animate-pulse bg-amber-300"
                            : agent.status === "failed"
                              ? "bg-red-400"
                              : "bg-[var(--color-faint)]"
                      }`}
                    />
                    <span className="min-w-0 flex-1 truncate">{agent.name ?? agent.id}</span>
                    {count > 0 && (
                      <span className="tabular font-mono text-[10px] text-[var(--color-faint)]">
                        {count}
                      </span>
                    )}
                  </button>
                  {["running", "starting", "waiting"].includes(agent.status ?? "") && (
                    <button
                      type="button"
                      onClick={() => {
                        setSelected(agent.id);
                        void sendCommand(me.csrf, runId, "agent.stop", { agent_id: agent.id }).catch(
                          (exception: unknown) =>
                            setError(
                              exception instanceof Error ? exception.message : "The agent did not stop."
                            )
                        );
                      }}
                      aria-label={`Stop ${agent.name ?? agent.id}`}
                      title={`Stop ${agent.name ?? agent.id}`}
                      className="grid h-6 w-6 shrink-0 place-items-center rounded text-[var(--color-faint)] transition-colors duration-120 hover:bg-red-500/10 hover:text-red-300"
                    >
                      <Square size={10} />
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
          <div className="mt-auto border-t border-[var(--color-line)] px-2.5 py-2 font-mono text-[10px] text-[var(--color-faint)]">
            {selected === "*" ? "merged view" : `viewing ${names.get(selected) ?? selected}`}
          </div>
        </aside>

        <main className="flex min-w-0 flex-1 flex-col">
          <div
            role="group"
            aria-label="Agent filter"
            className="flex shrink-0 items-center gap-1 overflow-x-auto border-b border-[var(--color-line)] px-3 py-1.5 md:hidden"
          >
            <button
              type="button"
              onClick={() => setSelected("*")}
              aria-pressed={selected === "*"}
              className={`shrink-0 rounded-md border px-2 py-0.5 text-[11px] ${
                selected === "*"
                  ? "border-[var(--color-line-strong)] bg-[var(--color-raised)] text-[var(--color-ink)]"
                  : "border-transparent text-[var(--color-muted)]"
              }`}
            >
              All
            </button>
            {agents.map((agent) => (
              <button
                key={agent.id}
                type="button"
                onClick={() => setSelected(agent.id)}
                aria-pressed={selected === agent.id}
                className={`flex shrink-0 items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] ${
                  selected === agent.id
                    ? "border-[var(--color-line-strong)] bg-[var(--color-raised)] text-[var(--color-ink)]"
                    : "border-transparent text-[var(--color-muted)]"
                }`}
              >
                <span
                  aria-hidden
                  className={`h-1 w-1 rounded-full ${
                    agent.status === "waiting" ? "animate-pulse bg-amber-300" : "bg-[var(--color-faint)]"
                  }`}
                />
                {agent.name ?? agent.id}
              </button>
            ))}
          </div>
          <div className="flex h-9 shrink-0 items-center gap-2 border-b border-[var(--color-line)] px-3 text-[11px] text-[var(--color-faint)] sm:px-4">
            <span className="truncate">
              {selected === "*" ? "All agents" : (names.get(selected) ?? selected)}
            </span>
            <span aria-hidden>·</span>
            <span className="tabular font-mono">
              {visible.length === blocks.length
                ? `${blocks.length} blocks`
                : `${visible.length} of ${blocks.length}`}
            </span>
          </div>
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
            onOpenReport={(opened) => setReport(opened)}
          />
          <Composer
            agentName={
              selected === "*" ? (names.get(rootId) ?? "Metis") : (names.get(selected) ?? selected)
            }
            agentStatus={selected === "*" ? run?.status : selectedAgent?.status}
            onSend={send}
            disabled={!active && !waitingForUser}
            onStopAgent={selected === "*" ? undefined : () => void stopAgent()}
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
      <BrowserPanel runId={runId} open={browserOpen} onClose={() => setBrowserOpen(false)} />
    </div>
  );
}
