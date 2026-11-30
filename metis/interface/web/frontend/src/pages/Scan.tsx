import { useEffect, useMemo, useState } from "react";
import { Activity, Radar } from "lucide-react";
import { fetchProfiles, fetchRuns, type Me, type Profile, type Run } from "../api";
import { LaunchDialog } from "../components/LaunchDialog";
import { Shell } from "../shell/Shell";
import { EmptyState, SectionHeader, SeverityChip, StatusChip } from "../ui/kit";
import { ago, money, plural, tokens } from "../lib/format";

const STATUS_FILTERS = [
  { value: "all", label: "All" },
  { value: "active", label: "Active" },
  { value: "completed", label: "Completed" },
  { value: "failed", label: "Failed" },
] as const;

type StatusFilter = (typeof STATUS_FILTERS)[number]["value"];

function isActive(status: string): boolean {
  return status === "running" || status === "starting" || status === "waiting";
}

/** Findings grouped by severity for one scan row: "2 critical", "1 high". */
function FindingCounts({ run }: { run: Run }) {
  const vulnerabilities = run.vulnerabilities ?? [];
  if (vulnerabilities.length === 0) {
    return <span className="text-[11.5px] text-[var(--color-faint)]">0 findings</span>;
  }
  const counts = new Map<string, number>();
  for (const finding of vulnerabilities) {
    const severity = (finding.severity ?? "info").toLowerCase();
    counts.set(severity, (counts.get(severity) ?? 0) + 1);
  }
  const order = ["critical", "high", "medium", "low", "info"];
  return (
    <span
      className="flex flex-wrap items-center gap-1"
      aria-label={`${plural(vulnerabilities.length, "finding")} on this scan`}
    >
      {order
        .filter((severity) => counts.has(severity))
        .map((severity) => (
          <SeverityChip key={severity} severity={severity} count={counts.get(severity)} />
        ))}
    </span>
  );
}

function ScanRow({ run }: { run: Run }) {
  const findings = run.vulnerabilities?.length ?? 0;
  return (
    <a
      href={`/runs/${run.id}`}
      className="group block border-b border-[var(--color-line)] px-3 py-3 transition-colors duration-120 last:border-b-0 hover:bg-white/[0.035]"
    >
      <div className="grid gap-1.5 sm:grid-cols-[minmax(0,1fr)_7rem_minmax(9rem,1.1fr)_4.5rem_4.5rem_5.5rem] sm:items-center sm:gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2 sm:hidden">
            <span className="truncate font-mono text-[12.5px] text-[var(--color-ink)]">{run.target}</span>
            <StatusChip status={run.status} />
          </div>
          <span className="hidden truncate font-mono text-[12.5px] text-[var(--color-ink)] sm:block">
            {run.target}
          </span>
          <p className="mt-0.5 truncate text-[11px] text-[var(--color-faint)]">
            {run.mode}
            {run.duration ? ` · ${run.duration}` : ""}
            {run.targets && run.targets.length > 1 ? ` · ${run.targets.length} targets` : ""}
            {run.instruction ? ` · ${run.instruction}` : ""}
          </p>
          {run.error && (
            <p className="mt-1 line-clamp-2 text-[11px] text-red-300/90" role="note">
              {run.error}
            </p>
          )}
        </div>
        <div className="hidden sm:block">
          <StatusChip status={run.status} />
        </div>
        <FindingCounts run={run} />
        <span className="tabular hidden text-right text-[12px] text-[var(--color-muted)] sm:block">
          {money(run.usage?.cost)}
        </span>
        <span className="tabular hidden text-right text-[12px] text-[var(--color-muted)] sm:block">
          {tokens(run.usage?.total_tokens)}
        </span>
        <span
          className="tabular hidden text-right text-[11.5px] text-[var(--color-faint)] sm:block"
          title={run.created_at}
        >
          {ago(run.created_at)} ago
        </span>
        <span className="sm:hidden">
          {findings > 0 && (
            <span className="tabular text-[11.5px] text-amber-200">{findings} findings · </span>
          )}
          <span className="tabular text-[11.5px] text-[var(--color-faint)]">
            {money(run.usage?.cost)}
          </span>
          <span className="ml-2 tabular text-[11.5px] text-[var(--color-faint)]">
            {tokens(run.usage?.total_tokens)} tokens
          </span>
        </span>
      </div>
    </a>
  );
}

/** Every scan on this instance, newest first, with per-scan finding counts. */
export default function Scan({ me }: { me: Me }) {
  const [runs, setRuns] = useState<Run[]>([]);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<StatusFilter>("all");
  const [launching, setLaunching] = useState(false);

  useEffect(() => {
    let cancelled = false;
    Promise.all([fetchRuns(), fetchProfiles()])
      .then(([loadedRuns, loadedProfiles]) => {
        if (cancelled) return;
        setRuns(loadedRuns);
        setProfiles(loadedProfiles);
        setError(null);
      })
      .catch((exception: unknown) => {
        if (!cancelled) {
          setError(exception instanceof Error ? exception.message : "Could not load scans.");
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const newestFirst = useMemo(() => runs.slice().reverse(), [runs]);
  const shown = newestFirst.filter((run) => {
    if (filter === "all") return true;
    if (filter === "active") return isActive(run.status);
    return run.status === filter;
  });
  const withFindings = runs.filter((run) => (run.vulnerabilities?.length ?? 0) > 0).length;
  const spend = runs.reduce((total, run) => total + (run.usage?.cost ?? 0), 0);
  const totalTokens = runs.reduce((total, run) => total + (run.usage?.total_tokens ?? 0), 0);
  const counts = {
    all: runs.length,
    active: runs.filter((run) => isActive(run.status)).length,
    completed: runs.filter((run) => run.status === "completed").length,
    failed: runs.filter((run) => run.status === "failed").length,
  };

  return (
    <Shell
      me={me}
      active="scan"
      title="Scans"
      subtitle={`${plural(runs.length, "scan")} · ${plural(withFindings, "scan")} with findings · ${money(spend)} spent · ${tokens(totalTokens)} tokens`}
      actions={
        <button
          type="button"
          className="btn"
          onClick={() => setLaunching(true)}
          aria-label="Start scan"
        >
          <Activity size={13} />
          <span className="hidden sm:inline">Start scan</span>
        </button>
      }
    >
      <div className="mx-auto w-full max-w-[1180px] space-y-5 px-4 py-5 sm:px-6">
        {error && (
          <p
            role="alert"
            className="rounded-lg border border-red-500/25 bg-red-500/[0.06] px-3 py-2 text-[12.5px] text-red-200"
          >
            {error}
          </p>
        )}

        <SectionHeader
          title="All scans"
          hint="Newest first. Click a scan to open its console, transcript and findings."
        />

        <div className="flex flex-wrap items-center gap-1.5" aria-label="Filter scans by status">
          {STATUS_FILTERS.map((item) => {
            const pressed = filter === item.value;
            return (
              <button
                key={item.value}
                type="button"
                onClick={() => setFilter(item.value)}
                aria-pressed={pressed}
                className={`rounded border px-2 py-1 text-[11.5px] transition-colors duration-120 ${
                  pressed
                    ? "border-[var(--color-line-strong)] bg-[var(--color-raised)] text-[var(--color-ink)]"
                    : "border-transparent text-[var(--color-muted)] hover:text-[var(--color-ink)]"
                }`}
              >
                {item.label} <span className="tabular text-[var(--color-faint)]">{counts[item.value]}</span>
              </button>
            );
          })}
        </div>

        <div className="panel overflow-hidden">
          {loading && runs.length === 0 ? (
            <EmptyState title="Loading scans…" />
          ) : runs.length === 0 ? (
            <EmptyState
              icon={<Radar size={18} />}
              title="No scans yet"
              hint="Start one directly: pick targets, an optional window, and the agent takes it from there."
              action={
                <button type="button" className="btn btn-ghost !min-h-8 text-[12px]" onClick={() => setLaunching(true)}>
                  Start your first scan
                </button>
              }
            />
          ) : shown.length === 0 ? (
            <EmptyState title="Nothing matches this filter" hint="Pick another status above." />
          ) : (
            <div>
              <div
                aria-hidden
                className="hidden grid-cols-[minmax(0,1fr)_7rem_minmax(9rem,1.1fr)_4.5rem_4.5rem_5.5rem] gap-3 border-b border-[var(--color-line)] px-3 py-1.5 text-[10.5px] uppercase tracking-[0.07em] text-[var(--color-faint)] sm:grid"
              >
                <span>Target</span>
                <span>Status</span>
                <span>Findings</span>
                <span className="text-right">Cost</span>
                <span className="text-right">Tokens</span>
                <span className="text-right">Started</span>
              </div>
              {shown.map((run) => (
                <ScanRow key={run.id} run={run} />
              ))}
            </div>
          )}
        </div>
      </div>

      <LaunchDialog open={launching} onClose={() => setLaunching(false)} me={me} profiles={profiles} />
    </Shell>
  );
}
