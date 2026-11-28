import { useState } from "react";
import { ShieldAlert } from "lucide-react";
import type { Finding, FindingsPayload } from "../api";

const LEVELS: Finding["severity"][] = ["critical", "high", "medium", "low", "info"];

const SEVERITY_TONE: Record<Finding["severity"], string> = {
  critical: "border-red-500/40 bg-red-500/10 text-red-300",
  high: "border-orange-500/40 bg-orange-500/10 text-orange-300",
  medium: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  low: "border-sky-500/30 bg-sky-500/10 text-sky-300",
  info: "border-[var(--color-line)] bg-white/5 text-[var(--color-muted)]",
};

export function FindingsBoard({
  data,
  loading,
  error,
}: {
  data: FindingsPayload | null;
  loading: boolean;
  error: string | null;
}) {
  const [only, setOnly] = useState<Finding["severity"] | null>(null);

  if (error) {
    return (
      <section className="panel p-4" aria-label="Findings">
        <h2 className="mb-1 text-sm font-medium">Findings</h2>
        <p role="alert" className="text-[12.5px] text-red-300">
          {error}
        </p>
      </section>
    );
  }

  const counts = data?.counts;
  const findings = data?.findings ?? [];
  const shown = only ? findings.filter((finding) => finding.severity === only) : findings;
  const total = findings.length;

  return (
    <section className="panel overflow-hidden" aria-label="Findings">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--color-line)] px-4 py-3">
        <h2 className="flex items-center gap-2 text-sm font-medium">
          <ShieldAlert size={14} className="text-[var(--color-muted)]" />
          Findings
          <span className="font-mono text-[11px] text-[var(--color-faint)]">{total}</span>
        </h2>
        <div className="flex flex-wrap items-center gap-1">
          <button
            type="button"
            onClick={() => setOnly(null)}
            aria-pressed={only === null}
            className={`rounded-full border px-2 py-0.5 text-[11px] ${
              only === null
                ? "border-[var(--color-accent)]/40 bg-[var(--color-accent)]/10 text-blue-200"
                : "border-[var(--color-line)] text-[var(--color-muted)] hover:bg-white/[0.04]"
            }`}
          >
            all
          </button>
          {LEVELS.map((level) => (
            <button
              key={level}
              type="button"
              onClick={() => setOnly(only === level ? null : level)}
              aria-pressed={only === level}
              className={`rounded-full border px-2 py-0.5 font-mono text-[11px] ${
                only === level
                  ? SEVERITY_TONE[level]
                  : "border-[var(--color-line)] text-[var(--color-muted)] hover:bg-white/[0.04]"
              }`}
            >
              {level} {counts?.[level] ?? 0}
            </button>
          ))}
        </div>
      </div>

      {loading && total === 0 ? (
        <p className="px-4 py-6 text-[12.5px] text-[var(--color-faint)]">Loading findings…</p>
      ) : shown.length === 0 ? (
        <div className="px-4 py-8 text-center">
          <p className="text-[13px] text-[var(--color-muted)]">
            {total === 0 ? "No findings yet" : `No ${only} findings`}
          </p>
          <p className="mx-auto mt-1 max-w-[46ch] text-[11.5px] text-[var(--color-faint)]">
            {total === 0
              ? "Findings appear here as validated reports land in a run's vulnerabilities.json."
              : "Clear the filter to see every severity."}
          </p>
        </div>
      ) : (
        <ul className="divide-y divide-[var(--color-line)]">
          {shown.map((finding) => (
            <li
              key={`${finding.run_id}-${finding.id}`}
              className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-4 py-2.5"
            >
              <span
                className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10.5px] lowercase ${SEVERITY_TONE[finding.severity]}`}
              >
                {finding.severity}
              </span>
              <span className="min-w-0 flex-1 truncate text-[13px]">{finding.title}</span>
              {finding.endpoint && (
                <span className="min-w-0 truncate font-mono text-[11px] text-[var(--color-faint)]">
                  {finding.endpoint}
                </span>
              )}
              <a
                href={`/runs/${finding.run_id}`}
                className="shrink-0 font-mono text-[11px] text-[var(--color-muted)] hover:underline"
                title={finding.run_target}
              >
                {finding.id || "run"}
              </a>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
