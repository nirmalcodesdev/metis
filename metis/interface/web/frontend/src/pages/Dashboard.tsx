import { useEffect, useMemo, useState } from "react";
import { Activity, ArrowRight, Hash, Radar, ShieldAlert, Wallet } from "lucide-react";
import {
  fetchFindings,
  fetchProfiles,
  fetchRuns,
  type FindingsPayload,
  type Me,
  type Profile,
  type Run,
} from "../api";
import { LaunchDialog } from "../components/LaunchDialog";
import { Shell } from "../shell/Shell";
import { EmptyState, SEVERITIES, SectionHeader, SeverityChip, StatCard, StatusChip } from "../ui/kit";
import { ago, money, plural, tokens } from "../lib/format";

function ScanRow({ run }: { run: Run }) {
  const findings = run.vulnerabilities?.length ?? 0;
  return (
    <a
      href={`/runs/${run.id}`}
      className="group grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 border-b border-[var(--color-line)] px-3 py-2.5 transition-colors duration-120 last:border-b-0 hover:bg-white/[0.035] sm:grid-cols-[minmax(0,1fr)_6rem_4.5rem]"
    >
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <span className="truncate font-mono text-[12.5px] text-[var(--color-ink)]">{run.target}</span>
          <StatusChip status={run.status} />
        </div>
        <p className="mt-0.5 text-[11px] text-[var(--color-faint)]">
          {run.mode}
          {run.duration ? ` · ${run.duration}` : ""} · started {ago(run.created_at)} ago
        </p>
      </div>
      <span className="hidden text-right text-[11.5px] text-[var(--color-muted)] sm:block">
        {findings > 0 ? (
          <span className="tabular inline-flex items-center gap-1 rounded-md border border-amber-500/25 bg-amber-500/[0.07] px-1.5 py-0.5 text-[11px] text-amber-200">
            <ShieldAlert size={11} aria-hidden />
            {findings}
          </span>
        ) : (
          <span className="text-[11px] text-[var(--color-faint)]">—</span>
        )}
      </span>
      <span className="flex items-center justify-end gap-2">
        <span className="tabular hidden text-[12px] text-[var(--color-muted)] sm:block">
          {money(run.usage?.cost)}
        </span>
        <ArrowRight
          size={13}
          aria-hidden
          className="text-[var(--color-faint)] transition-transform duration-120 group-hover:translate-x-0.5 group-hover:text-[var(--color-ink)]"
        />
      </span>
    </a>
  );
}

/** Stats-only overview: the numbers, the latest scans, the latest findings. */
export default function Dashboard({ me }: { me: Me }) {
  const [runs, setRuns] = useState<Run[]>([]);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [findings, setFindings] = useState<FindingsPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [level, setLevel] = useState<string>("all");
  const [launching, setLaunching] = useState(false);

  useEffect(() => {
    let cancelled = false;
    Promise.all([fetchRuns(), fetchFindings(), fetchProfiles()])
      .then(([loadedRuns, loadedFindings, loadedProfiles]) => {
        if (cancelled) return;
        setRuns(loadedRuns);
        setFindings(loadedFindings);
        setProfiles(loadedProfiles);
        setError(null);
      })
      .catch((exception: unknown) => {
        if (!cancelled) {
          setError(exception instanceof Error ? exception.message : "Could not load the dashboard.");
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
  const active = runs.filter((run) => run.status === "running" || run.status === "starting");
  const failed = runs.filter((run) => run.status === "failed");
  const spend = runs.reduce((total, run) => total + (run.usage?.cost ?? 0), 0);
  const totalTokens = runs.reduce((total, run) => total + (run.usage?.total_tokens ?? 0), 0);
  const inputTokens = runs.reduce((total, run) => total + (run.usage?.input_tokens ?? 0), 0);
  const outputTokens = runs.reduce((total, run) => total + (run.usage?.output_tokens ?? 0), 0);
  const completed = runs.filter((run) => run.status === "completed").length;
  const finished = completed + failed.length;
  const successRate = finished === 0 ? null : Math.round((completed / finished) * 100);
  const recent = newestFirst.slice(0, 8);
  const shownFindings = (findings?.findings ?? [])
    .filter((finding) => level === "all" || finding.severity === level)
    .slice(0, 10);

  return (
    <Shell
      me={me}
      active="dashboard"
      title="Dashboard"
      subtitle={`${plural(runs.length, "scan")} on this instance`}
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
      <div className="mx-auto w-full max-w-[1180px] space-y-6 px-4 py-5 sm:px-6">
        {error && (
          <p
            role="alert"
            className="rounded-lg border border-red-500/25 bg-red-500/[0.06] px-3 py-2 text-[12.5px] text-red-200"
          >
            {error}
          </p>
        )}

        <section aria-label="Summary" className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
          <StatCard
            label="Scans"
            value={runs.length}
            icon={<Radar size={13} />}
            hint={`${active.length} active · ${failed.length} failed`}
          />
          <StatCard
            label="Findings"
            value={findings?.findings.length ?? 0}
            icon={<ShieldAlert size={13} />}
            tone={
              (findings?.counts.critical ?? 0) > 0
                ? "danger"
                : (findings?.counts.high ?? 0) > 0
                  ? "warn"
                  : "default"
            }
            hint={
              (findings?.findings.length ?? 0) === 0 ? (
                "No validated reports yet"
              ) : (
                <span className="flex flex-wrap gap-1.5 pt-0.5">
                  {SEVERITIES.filter((severity) => (findings?.counts[severity] ?? 0) > 0).map(
                    (severity) => (
                      <SeverityChip
                        key={severity}
                        severity={severity}
                        count={findings?.counts[severity] ?? 0}
                      />
                    )
                  )}
                </span>
              )
            }
          />
          <StatCard
            label="Spend"
            value={money(spend)}
            icon={<Wallet size={13} />}
            hint={spend === 0 ? "No billable usage yet" : `Across ${plural(runs.length, "scan")}`}
          />
          <StatCard
            label="Tokens"
            value={tokens(totalTokens)}
            icon={<Hash size={13} />}
            hint={
              totalTokens === 0
                ? "No LLM usage yet"
                : `${tokens(inputTokens)} in · ${tokens(outputTokens)} out`
            }
          />
          <StatCard
            label="Success rate"
            value={successRate === null ? "—" : `${successRate}%`}
            icon={<Activity size={13} />}
            tone={successRate !== null && successRate < 80 ? "warn" : "default"}
            hint={finished === 0 ? "No finished scans yet" : `${completed} completed · ${failed.length} failed`}
          />
        </section>

        <section aria-label="Recent scans">
          <SectionHeader
            title="Recent scans"
            hint="Newest first. The full detail lives on the Scans page."
            actions={
              <a href="/scan" className="text-[11.5px] text-[var(--color-muted)] hover:text-[var(--color-ink)]">
                All scans →
              </a>
            }
          />
          <div className="panel overflow-hidden">
            {loading && runs.length === 0 ? (
              <EmptyState title="Loading scans…" />
            ) : recent.length === 0 ? (
              <EmptyState
                icon={<Radar size={18} />}
                title="No scans yet"
                hint="Start one directly: pick targets, an optional window, and the agent takes it from there."
                action={
                  <button
                    type="button"
                    className="btn btn-ghost !min-h-8 text-[12px]"
                    onClick={() => setLaunching(true)}
                  >
                    Start your first scan
                  </button>
                }
              />
            ) : (
              recent.map((run) => <ScanRow key={run.id} run={run} />)
            )}
          </div>
        </section>

        <section aria-label="Findings">
          <SectionHeader
            title="Latest findings"
            hint="Validated reports across every scan, newest first."
          />
          <div className="panel overflow-hidden">
            <div className="flex flex-wrap items-center gap-1.5 border-b border-[var(--color-line)] px-3 py-2">
              {(["all", ...SEVERITIES] as const).map((item) => {
                const pressed = level === item;
                const count =
                  item === "all" ? findings?.findings.length ?? 0 : findings?.counts[item] ?? 0;
                return (
                  <button
                    key={item}
                    type="button"
                    onClick={() => setLevel(item)}
                    aria-pressed={pressed}
                    className={`rounded border px-1.5 py-0.5 text-[11px] transition-colors duration-120 ${
                      pressed
                        ? "border-[var(--color-line-strong)] bg-[var(--color-raised)] text-[var(--color-ink)]"
                        : "border-transparent text-[var(--color-muted)] hover:text-[var(--color-ink)]"
                    }`}
                  >
                    {item} <span className="tabular text-[var(--color-faint)]">{count}</span>
                  </button>
                );
              })}
            </div>
            {(findings?.findings.length ?? 0) === 0 ? (
              <EmptyState
                icon={<ShieldAlert size={18} />}
                title="No findings yet"
                hint="Findings appear when a scan produces validated reports."
              />
            ) : shownFindings.length === 0 ? (
              <EmptyState title={`No ${level} findings`} hint="Pick another severity." />
            ) : (
              <ul className="divide-y divide-[var(--color-line)]">
                {shownFindings.map((finding) => (
                  <li key={`${finding.run_id}:${finding.id}`}>
                    <a
                      href={`/runs/${finding.run_id}`}
                      className="flex items-center gap-3 px-3 py-2.5 transition-colors duration-120 hover:bg-white/[0.035]"
                    >
                      <SeverityChip severity={finding.severity} />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-[12.5px] text-[var(--color-ink)]">
                          {finding.title}
                        </span>
                        <span className="block truncate font-mono text-[11px] text-[var(--color-faint)]">
                          {finding.endpoint || finding.run_target}
                        </span>
                      </span>
                      <span className="hidden shrink-0 text-[11px] text-[var(--color-faint)] sm:block">
                        {finding.run_target}
                      </span>
                    </a>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      </div>

      <LaunchDialog open={launching} onClose={() => setLaunching(false)} me={me} profiles={profiles} />
    </Shell>
  );
}
