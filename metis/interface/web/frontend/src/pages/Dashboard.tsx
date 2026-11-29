import { useEffect, useMemo, useState } from "react";
import { Activity, ArrowRight, Radar, ShieldAlert, Wallet } from "lucide-react";
import {
  fetchEngagements,
  fetchFindings,
  fetchRuns,
  type Engagement,
  type FindingsPayload,
  type Me,
  type Run,
} from "../api";
import { Shell } from "../shell/Shell";
import { EmptyState, SEVERITIES, SectionHeader, SeverityChip, StatCard, StatusChip } from "../ui/kit";
import { ago, money, plural } from "../lib/format";

function RunRow({ run, engagement }: { run: Run; engagement?: Engagement }) {
  const findings = run.vulnerabilities?.length ?? 0;
  return (
    <a
      href={`/runs/${run.id}`}
      className="group grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 border-b border-[var(--color-line)] px-3 py-2.5 transition-colors duration-120 last:border-b-0 hover:bg-white/[0.035] sm:grid-cols-[minmax(0,1fr)_9rem_6rem_4.5rem]"
    >
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <span className="truncate font-mono text-[12.5px] text-[var(--color-ink)]">{run.target}</span>
          <StatusChip status={run.status} />
        </div>
        <div className="mt-0.5 flex items-center gap-2 text-[11px] text-[var(--color-faint)]">
          <span className="tabular">{ago(run.created_at)} ago</span>
          <span aria-hidden>·</span>
          <span className="truncate">{engagement?.name ?? "unassigned"}</span>
        </div>
      </div>
      <span className="hidden text-[11.5px] text-[var(--color-muted)] sm:block">
        {run.mode}
        {run.duration ? ` · ${run.duration}` : ""}
      </span>
      <span className="tabular hidden text-right text-[12px] text-[var(--color-muted)] sm:block">
        {money(run.usage?.cost)}
      </span>
      <span className="flex items-center justify-end gap-2">
        {findings > 0 ? (
          <span className="tabular inline-flex items-center gap-1 rounded-md border border-amber-500/25 bg-amber-500/[0.07] px-1.5 py-0.5 text-[11px] text-amber-200">
            <ShieldAlert size={11} aria-hidden />
            {findings}
          </span>
        ) : (
          <span className="text-[11px] text-[var(--color-faint)]">—</span>
        )}
        <ArrowRight
          size={13}
          aria-hidden
          className="text-[var(--color-faint)] transition-transform duration-120 group-hover:translate-x-0.5 group-hover:text-[var(--color-ink)]"
        />
      </span>
    </a>
  );
}

export default function Dashboard({ me }: { me: Me }) {
  const engagementId = new URLSearchParams(window.location.search).get("engagement") ?? "";
  const [runs, setRuns] = useState<Run[]>([]);
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [findings, setFindings] = useState<FindingsPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const [loadedRuns, loadedEngagements, loadedFindings] = await Promise.all([
          fetchRuns(),
          fetchEngagements(),
          fetchFindings(engagementId || null),
        ]);
        if (cancelled) return;
        setRuns(loadedRuns);
        setEngagements(loadedEngagements);
        setFindings(loadedFindings);
        setError(null);
      } catch (exception) {
        if (!cancelled) {
          setError(exception instanceof Error ? exception.message : "Could not load the dashboard.");
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [engagementId]);

  const scoped = useMemo(
    () => (engagementId ? runs.filter((run) => run.engagement_id === engagementId) : runs),
    [runs, engagementId]
  );
  const active = scoped.filter((run) => run.status === "running" || run.status === "starting");
  const failed = scoped.filter((run) => run.status === "failed");
  const spend = scoped.reduce((total, run) => total + (run.usage?.cost ?? 0), 0);
  const engagement = engagements.find((item) => item.id === engagementId);
  const engagementNames = useMemo(
    () => new Map(engagements.map((item) => [item.id, item])),
    [engagements]
  );
  const recent = scoped.slice().reverse().slice(0, 12);
  const [level, setLevel] = useState<string>("all");
  const shownFindings = (findings?.findings ?? [])
    .filter((finding) => level === "all" || finding.severity === level)
    .slice(0, 10);

  return (
    <Shell
      me={me}
      active="dashboard"
      title={engagement ? engagement.name : "Dashboard"}
      subtitle={
        engagement
          ? [engagement.client, engagement.scope].filter(Boolean).join(" · ") || "Engagement"
          : `${plural(scoped.length, "run")} · ${plural(engagements.length, "engagement")}`
      }
      actions={
        <a
          href={engagementId ? `/scan?engagement=${engagementId}` : "/scan"}
          className="btn"
          aria-label="New scan"
        >
          <Activity size={13} />
          <span className="hidden sm:inline">New scan</span>
        </a>
      }
    >
      <div className="mx-auto w-full max-w-[1180px] space-y-6 px-4 py-5 sm:px-6">
        {error && (
          <p role="alert" className="rounded-lg border border-red-500/25 bg-red-500/[0.06] px-3 py-2 text-[12.5px] text-red-200">
            {error}
          </p>
        )}

        <section aria-label="Summary" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <StatCard
            label="Runs"
            value={scoped.length}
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
            hint={spend === 0 ? "No billable usage yet" : `Across ${plural(scoped.length, "run")}`}
          />
          <StatCard
            label="Engagements"
            value={engagements.filter((item) => item.status === "active").length}
            icon={<Activity size={13} />}
            hint={`${engagements.filter((item) => item.status === "archived").length} archived`}
          />
        </section>

        <section aria-label="Recent runs">
          <SectionHeader
            title="Recent runs"
            hint="Newest first. Click a run to open its console."
          />
          <div className="panel overflow-hidden">
            {loading && scoped.length === 0 ? (
              <EmptyState title="Loading runs…" />
            ) : recent.length === 0 ? (
              <EmptyState
                icon={<Radar size={18} />}
                title="No runs yet"
                hint="Start a scan and its agents, spend and findings land here."
                action={
                  <a href="/scan" className="btn btn-ghost !min-h-8 text-[12px]">
                    Open scan launcher
                  </a>
                }
              />
            ) : (
              <div>
                <div
                  aria-hidden
                  className="hidden grid-cols-[minmax(0,1fr)_9rem_6rem_4.5rem] border-b border-[var(--color-line)] px-3 py-1.5 text-[10.5px] uppercase tracking-[0.07em] text-[var(--color-faint)] sm:grid"
                >
                  <span>Target</span>
                  <span>Scope</span>
                  <span className="text-right">Cost</span>
                  <span className="text-right">Alerts</span>
                </div>
                {recent.map((run) => (
                  <RunRow key={run.id} run={run} engagement={engagementNames.get(run.engagement_id ?? "")} />
                ))}
              </div>
            )}
          </div>
        </section>

        <section aria-label="Findings">
          <SectionHeader
            title="Latest findings"
            hint={
              engagement
                ? `Validated reports filed against ${engagement.name}.`
                : "Validated reports across every visible engagement."
            }
            actions={
              <a href="/scan" className="text-[11.5px] text-[var(--color-muted)] hover:text-[var(--color-ink)]">
                By engagement →
              </a>
            }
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
    </Shell>
  );
}
