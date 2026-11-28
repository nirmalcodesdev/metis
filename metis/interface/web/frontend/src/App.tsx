import { useCallback, useEffect, useState } from "react";
import { Activity, LogOut, Menu, Plus, Settings2, ShieldCheck, Users, X } from "lucide-react";
import {
  createEngagement,
  fetchEngagements,
  fetchFindings,
  fetchMe,
  fetchRuns,
  signIn,
  signOut,
  startRun,
  updateEngagement,
  type Engagement,
  type FindingsPayload,
  type Me,
  type Run,
} from "./api";
import { EngagementRail } from "./components/EngagementRail";
import { FindingsBoard } from "./components/FindingsBoard";
import Settings from "./pages/Settings";
import Admin from "./pages/Admin";
import RunPage from "./run";

const ACTIVE = new Set(["starting", "running"]);

const STATUS_TONE: Record<string, string> = {
  running: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
  starting: "border-amber-500/25 bg-amber-500/10 text-amber-300",
  completed: "border-white/10 bg-white/5 text-zinc-300",
  failed: "border-red-500/25 bg-red-500/10 text-red-300",
  stopped: "border-white/10 bg-white/5 text-zinc-400",
};

function Status({ status }: { status: string }) {
  const tone = STATUS_TONE[status] ?? STATUS_TONE.stopped;
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] leading-4 ${tone}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {status}
    </span>
  );
}

function Splash() {
  return (
    <div className="grid min-h-screen place-items-center text-sm text-[var(--color-faint)]">
      Loading…
    </div>
  );
}

function Login({ onSignedIn }: { onSignedIn: () => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signIn(email, password);
      onSignedIn();
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Sign-in failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid min-h-screen place-items-center px-5 py-10">
      <form onSubmit={submit} className="w-full max-w-[360px]">
        <div className="mb-8 flex items-center gap-2 text-[var(--color-muted)]">
          <span className="grid h-7 w-7 place-items-center rounded-md border border-[var(--color-line)] bg-[var(--color-panel)]">
            <ShieldCheck size={15} className="text-[var(--color-accent)]" />
          </span>
          <span className="text-xs font-medium tracking-[0.14em] uppercase">Metis</span>
        </div>
        <h1 className="mb-1 text-[22px] font-semibold tracking-tight">Sign in to the console</h1>
        <p className="mb-7 text-[13px] text-[var(--color-muted)]">
          Accounts are created by the instance owner.
        </p>
        {error && (
          <p role="alert" className="mb-4 rounded-md border border-red-500/20 bg-red-500/5 px-3 py-2 text-[13px] text-red-300">
            {error}
          </p>
        )}
        <label className="mb-1.5 block text-xs text-[var(--color-muted)]" htmlFor="email">
          Email
        </label>
        <input
          id="email"
          type="email"
          autoComplete="username"
          required
          className="field mb-4"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
        />
        <label className="mb-1.5 block text-xs text-[var(--color-muted)]" htmlFor="password">
          Password
        </label>
        <input
          id="password"
          type="password"
          autoComplete="current-password"
          required
          className="field mb-6"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
        />
        <button className="btn w-full" disabled={busy}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </div>
  );
}

function NewRun({
  me,
  engagementId,
  onCreated,
}: {
  me: Me;
  engagementId: string | null;
  onCreated: () => void;
}) {
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState("deep");
  const [budget, setBudget] = useState("");
  const [instruction, setInstruction] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await startRun(me.csrf, { target, instruction, mode, budget, engagementId: engagementId ?? undefined });
      setTarget("");
      setInstruction("");
      onCreated();
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not start the scan.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form id="new-scan" onSubmit={submit} className="panel scroll-mt-20 p-4 sm:p-5">
      <div className="mb-1 flex items-center gap-2 text-sm font-medium">
        <Plus size={14} /> New scan
      </div>
      <p className="mb-4 text-xs text-[var(--color-muted)]">
        One worker and one sandbox per scan. Budget is a hard ceiling in USD.
      </p>
      {error && (
        <p role="alert" className="mb-3 rounded-md border border-red-500/20 bg-red-500/5 px-3 py-2 text-[13px] text-red-300">
          {error}
        </p>
      )}
      <label className="field-label" htmlFor="target">
        Target
      </label>
      <input
        id="target"
        className="field mb-3 font-mono text-[13px]"
        placeholder="https://example.com or ./path"
        required
        value={target}
        onChange={(event) => setTarget(event.target.value)}
      />
      <div className="mb-3 grid grid-cols-2 gap-3">
        <div>
          <label className="field-label" htmlFor="mode">
            Mode
          </label>
          <select
            id="mode"
            className="field"
            value={mode}
            onChange={(event) => setMode(event.target.value)}
          >
            <option value="quick">Quick</option>
            <option value="standard">Standard</option>
            <option value="deep">Deep</option>
          </select>
        </div>
        <div>
          <label className="field-label" htmlFor="budget">
            Budget
          </label>
          <input
            id="budget"
            className="field font-mono text-[13px]"
            inputMode="decimal"
            placeholder="10"
            value={budget}
            onChange={(event) => setBudget(event.target.value)}
          />
        </div>
      </div>
      <label className="field-label" htmlFor="instruction">
        Instructions <span className="text-[var(--color-faint)]">optional</span>
      </label>
      <textarea
        id="instruction"
        className="field mb-4 min-h-[72px] resize-y"
        placeholder="Scope, credentials, or focus areas."
        value={instruction}
        onChange={(event) => setInstruction(event.target.value)}
      />
      <button className="btn w-full" disabled={busy}>
        {busy ? "Starting…" : "Start scan"}
      </button>
    </form>
  );
}

function RunItem({ run }: { run: Run }) {
  const cost = run.usage?.cost ?? 0;
  const started = run.created_at.replace("T", " ").replace("Z", "");
  return (
    <li className="grid grid-cols-[minmax(0,1fr)_auto] items-start gap-x-4 gap-y-1.5 px-4 py-3.5 transition-colors hover:bg-white/[0.02] sm:grid-cols-[minmax(0,1fr)_auto_auto] sm:items-center">
      <div className="col-span-2 flex min-w-0 items-center gap-2.5 sm:col-span-1">
        <Status status={run.status} />
        <span className="truncate font-mono text-[13px] text-[var(--color-ink)]">
          <a href={`/runs/${run.id}`} className="hover:underline">
            {run.target}
          </a>
        </span>
      </div>
      <div className="col-span-2 flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[var(--color-faint)] sm:col-span-3">
        <span>{run.mode}</span>
        <span aria-hidden>·</span>
        <span className="font-mono">{started}</span>
        {run.error && (
          <>
            <span aria-hidden>·</span>
            <span className="min-w-0 truncate text-red-300">{run.error}</span>
          </>
        )}
      </div>
      <div className="col-start-2 row-start-1 justify-self-end font-mono text-xs text-[var(--color-muted)] sm:col-start-auto sm:row-start-auto">
        ${cost.toFixed(2)}
      </div>
      <div className="hidden text-[11px] text-[var(--color-faint)] sm:block">
        {run.budget ? `$${run.budget.toFixed(0)} cap` : "no cap"}
      </div>
    </li>
  );
}

function Console({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const [runs, setRuns] = useState<Run[]>([]);
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [railOpen, setRailOpen] = useState(false);
  const [findings, setFindings] = useState<FindingsPayload | null>(null);
  const [findingsError, setFindingsError] = useState<string | null>(null);
  const [findingsLoading, setFindingsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [loadedRuns, loadedEngagements] = await Promise.all([
        fetchRuns(),
        fetchEngagements(),
      ]);
      setRuns(loadedRuns);
      setEngagements(loadedEngagements);
      setError(null);
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not load runs.");
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const loadFindings = useCallback(async () => {
    setFindingsLoading(true);
    try {
      setFindings(await fetchFindings(selected));
      setFindingsError(null);
    } catch (exception) {
      setFindingsError(
        exception instanceof Error ? exception.message : "Could not load findings."
      );
    } finally {
      setFindingsLoading(false);
    }
  }, [selected]);

  useEffect(() => {
    void loadFindings();
  }, [loadFindings]);

  useEffect(() => {
    if (!runs.some((run) => ACTIVE.has(run.status))) return;
    const timer = window.setInterval(() => {
      void refresh();
      void loadFindings();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [runs, refresh, loadFindings]);

  const signOutNow = async () => {
    await signOut(me.csrf);
    onSignedOut();
  };

  const counts = runs.reduce((map, run) => {
    if (run.engagement_id) map.set(run.engagement_id, (map.get(run.engagement_id) ?? 0) + 1);
    return map;
  }, new Map<string, number>());
  const visibleRuns = selected
    ? runs.filter((run) => run.engagement_id === selected)
    : runs;
  const current = engagements.find((engagement) => engagement.id === selected) ?? null;

  const rail = (
    <EngagementRail
      engagements={engagements}
      selected={selected}
      onSelect={(id) => {
        setSelected(id);
        setRailOpen(false);
      }}
      runCounts={counts}
      onCreate={async (name, client) => {
        await createEngagement(me.csrf, { name, client, scope: "" });
        await refresh();
      }}
      onArchive={async (id) => {
        await updateEngagement(me.csrf, id, { status: "archived" });
        if (selected === id) setSelected(null);
        await refresh();
      }}
    />
  );

  return (
    <div className="min-h-screen">
      <header className="flex h-14 items-center justify-between border-b border-[var(--color-line)] bg-[var(--color-panel)] px-4 md:hidden">
        <button
          type="button"
          onClick={() => setRailOpen(true)}
          className="grid h-8 w-8 place-items-center rounded-md text-[var(--color-muted)] hover:bg-white/5"
          aria-label="Open engagements"
        >
          <Menu size={16} />
        </button>
        <span className="flex min-w-0 flex-1 items-center gap-2 px-2 text-sm font-semibold tracking-tight">
          <Activity size={15} className="shrink-0 text-[var(--color-accent)]" />
          <span className="truncate">{current ? current.name : "Metis"}</span>
        </span>
        <button className="btn btn-ghost !px-2.5 !py-1.5" onClick={signOutNow} aria-label="Sign out">
          <LogOut size={14} />
        </button>
      </header>

      {railOpen && (
        <div className="fixed inset-0 z-30 md:hidden">
          <button
            type="button"
            className="absolute inset-0 bg-black/60"
            aria-label="Close engagements"
            onClick={() => setRailOpen(false)}
          />
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Engagements"
            className="absolute inset-y-0 left-0 flex w-[min(19rem,85vw)] flex-col border-r border-[var(--color-line)] bg-[var(--color-panel)]"
          >
            <div className="flex h-12 items-center justify-between border-b border-[var(--color-line)] px-3">
              <span className="flex items-center gap-2 text-[13px] font-medium">
                <Activity size={14} className="text-[var(--color-accent)]" /> Metis
              </span>
              <button
                type="button"
                onClick={() => setRailOpen(false)}
                className="grid h-7 w-7 place-items-center rounded text-[var(--color-muted)] hover:bg-white/5"
                aria-label="Close"
              >
                <X size={14} />
              </button>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto">{rail}</div>
          </div>
        </div>
      )}

      <div className="mx-auto flex w-full max-w-[1440px]">
        <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-[var(--color-line)] bg-[var(--color-panel)] md:flex">
          <div className="flex h-14 items-center gap-2 px-4 text-sm font-semibold tracking-tight">
            <Activity size={15} className="text-[var(--color-accent)]" /> Metis
          </div>
          <nav className="flex min-h-0 flex-1 flex-col" aria-label="Engagements">
            {rail}
          </nav>
          <div className="mt-auto border-t border-[var(--color-line)] p-3">
            <a
              href="/admin"
              className="mb-1 flex items-center gap-2 rounded-md px-2 py-1.5 text-[12.5px] text-[var(--color-muted)] hover:bg-white/[0.04]"
            >
              <Users size={13} /> Team
            </a>
            <a
              href="/settings"
              className="mb-2 flex items-center gap-2 rounded-md px-2 py-1.5 text-[12.5px] text-[var(--color-muted)] hover:bg-white/[0.04]"
            >
              <Settings2 size={13} /> Settings
            </a>
            <div className="mb-2 truncate px-1 text-[11px] text-[var(--color-muted)]">{me.email}</div>
            <button className="btn btn-ghost w-full text-[13px]" onClick={signOutNow}>
              <LogOut size={13} /> Sign out
            </button>
          </div>
        </aside>

        <main className="min-w-0 flex-1">
          <header className="sticky top-0 z-10 hidden h-14 items-center justify-between border-b border-[var(--color-line)] bg-[var(--color-canvas)]/90 px-6 backdrop-blur md:flex">
            <h1 className="text-sm font-medium">{current ? current.name : "Runs"}</h1>
            <span className="text-xs text-[var(--color-faint)]">
              {visibleRuns.length} {visibleRuns.length === 1 ? "run" : "runs"}
            </span>
          </header>

          <div className="px-4 py-5 sm:px-6 sm:py-6">
            <div className="mb-4 flex items-baseline justify-between md:hidden">
              <h1 className="text-[15px] font-medium">{current ? current.name : "Runs"}</h1>
              <span className="text-xs text-[var(--color-faint)]">{visibleRuns.length} total</span>
            </div>
            {error && (
              <p role="alert" className="mb-4 rounded-md border border-red-500/20 bg-red-500/5 px-3 py-2 text-[13px] text-red-300">
                {error}
              </p>
            )}
            <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_320px] xl:items-start">
              <section className="min-w-0" aria-label="Runs">
                <div className="panel overflow-hidden">
                  {visibleRuns.length === 0 ? (
                    <div className="px-6 py-14 text-center sm:py-16">
                      <Activity size={20} className="mx-auto mb-3 text-[var(--color-faint)]" />
                      <p className="text-sm text-[var(--color-muted)]">No runs yet</p>
                      <p className="mx-auto mt-1 max-w-[38ch] text-xs text-[var(--color-faint)]">
                        Start a scan to watch agents, spend, and findings land here in real time.
                      </p>
                      <a className="btn mt-5 sm:hidden" href="#new-scan">
                        Start a scan
                      </a>
                    </div>
                  ) : (
                    <ul className="divide-y divide-[var(--color-line)]">
                      {visibleRuns.map((run) => (
                        <RunItem key={run.id} run={run} />
                      ))}
                    </ul>
                  )}
                </div>
              </section>
              <div className="min-w-0 xl:sticky xl:top-20">
                <NewRun me={me} engagementId={selected} onCreated={() => void refresh()} />
              </div>
            </div>

            <div className="mt-5">
              <FindingsBoard data={findings} loading={findingsLoading} error={findingsError} />
            </div>
          </div>
        </main>
      </div>
    </div>
  );
}

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);

  const load = useCallback(() => {
    fetchMe()
      .then(setMe)
      .catch(() => setMe(null));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  if (me === undefined) return <Splash />;
  if (me === null) return <Login onSignedIn={load} />;
  const match = /^\/runs\/([A-Za-z0-9]+)/.exec(window.location.pathname);
  if (match) return <RunPage me={me} runId={match[1]} />;
  if (window.location.pathname === "/settings") return <Settings me={me} />;
  if (window.location.pathname === "/admin") return <Admin me={me} />;
  return <Console me={me} onSignedOut={() => setMe(null)} />;
}
