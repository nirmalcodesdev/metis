import { useEffect, useMemo, useState } from "react";
import { ArrowLeft, Download, GitBranch, Monitor, Square, Trash2, X } from "lucide-react";
import { deleteRun, fetchBrowserUrl, sendCommand, stopRun, type Me } from "./api";
import { useRunStream } from "./hooks/useRunStream";
import { AgentTree } from "./components/chat/AgentTree";
import { Composer } from "./components/chat/Composer";
import { Transcript } from "./components/chat/Transcript";

export default function RunPage({ me, runId }: { me: Me; runId: string }) {
  const { run, entries, live } = useRunStream(runId);
  const [selected, setSelected] = useState("");
  const [drawer, setDrawer] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [gone, setGone] = useState(false);
  const [browserBusy, setBrowserBusy] = useState(false);
  const [browserNote, setBrowserNote] = useState<string | null>(null);

  const agents = run?.agents ?? [];
  const rootId = useMemo(
    () => agents.find((agent) => !agent.parent_id)?.id ?? agents[0]?.id ?? "",
    [agents]
  );
  const active = run ? ["starting", "running"].includes(run.status) : false;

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
    <div className="flex h-screen flex-col">
      <header className="shrink-0 border-b border-[var(--color-line)] bg-[var(--color-panel)]/60">
        <div className="flex h-14 items-center gap-3 px-3 sm:px-5">
          <a
            href="/"
            className="grid h-8 w-8 place-items-center rounded-md text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
            aria-label="Back to runs"
          >
            <ArrowLeft size={16} />
          </a>
          <button
            type="button"
            onClick={() => setDrawer(true)}
            className="flex h-8 min-w-0 items-center gap-1.5 rounded-md border border-[var(--color-line)] px-2 text-[11.5px] text-[var(--color-muted)] lg:hidden"
            aria-label="Open agent tree"
            aria-expanded={drawer}
          >
            <GitBranch size={12} />
            <span className="max-w-[7rem] truncate">{names.get(selected) ?? "agents"}</span>
          </button>
          <div className="min-w-0 flex-1">
            <div className="truncate font-mono text-[13px]">{run?.target ?? runId}</div>
            <div className="flex items-center gap-2 text-[11px] text-[var(--color-faint)]">
              <span className={live ? "text-emerald-400" : ""}>{live ? "live" : "idle"}</span>
              <span aria-hidden>·</span>
              <span>{run?.status ?? "loading"}</span>
              <span aria-hidden>·</span>
              <span className="font-mono">${(run?.usage?.cost ?? 0).toFixed(2)}</span>
            </div>
          </div>
          {active && (
            <button
              className="grid h-8 w-8 place-items-center rounded-md text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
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
              <Square size={13} />
            </button>
          )}
          <button
            type="button"
            className="grid h-8 w-8 place-items-center rounded-md text-[var(--color-muted)] hover:bg-white/5 hover:text-white disabled:opacity-40"
            aria-label="Open browser desktop"
            title={browserNote ?? "Open the sandbox browser in a new tab"}
            disabled={browserBusy}
            onClick={async () => {
              setBrowserBusy(true);
              setBrowserNote(null);
              try {
                const result = await fetchBrowserUrl(runId);
                if (result.url) {
                  window.open(result.url, "_blank", "noopener,noreferrer");
                } else {
                  setBrowserNote(
                    "No desktop yet — the sandbox publishes one once its browser starts."
                  );
                }
              } catch (exception) {
                setBrowserNote(
                  exception instanceof Error ? exception.message : "Could not open the browser."
                );
              } finally {
                setBrowserBusy(false);
              }
            }}
          >
            <Monitor size={14} />
          </button>
          <a
            href={`/api/runs/${runId}/export`}
            className="grid h-8 w-8 place-items-center rounded-md text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
            aria-label="Export run"
            title="Download the run directory as a zip"
          >
            <Download size={14} />
          </a>
          <button
            className="grid h-8 w-8 place-items-center rounded-md text-[var(--color-muted)] hover:bg-red-500/10 hover:text-red-300"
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
            <Trash2 size={14} />
          </button>
        </div>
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
        <aside className="hidden w-60 shrink-0 flex-col border-r border-[var(--color-line)] bg-[var(--color-panel)]/40 lg:flex">
          <div className="px-3 py-3 text-[11px] tracking-[0.08em] text-[var(--color-faint)] uppercase">
            Agents
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto">
            <AgentTree agents={agents} selected={selected} onSelect={setSelected} counts={counts} />
          </div>
          <div className="border-t border-[var(--color-line)] px-3 py-2 text-[11px] text-[var(--color-faint)]">
            {entries.length} events
          </div>
        </aside>
        <main className="flex min-w-0 flex-1 flex-col">
          {error && (
            <p className="border-b border-red-500/20 bg-red-500/5 px-4 py-2 text-[12px] text-red-300">
              {error}
            </p>
          )}
          {browserNote && (
            <p
              role="status"
              className="border-b border-[var(--color-line)] bg-white/[0.02] px-4 py-2 text-[12px] text-[var(--color-muted)]"
            >
              {browserNote}
            </p>
          )}
          <div className="min-h-0 flex-1 overflow-y-auto">
            <div className="mx-auto w-full max-w-3xl px-4 py-5 sm:px-6">
              <Transcript entries={entries} names={names} />
            </div>
          </div>
          <Composer
            agentName={names.get(selected) ?? "root"}
            onSend={send}
            disabled={!active}
          />
        </main>
      </div>
    </div>
  );
}
