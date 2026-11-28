import type { EnvEntry } from "../../api";

const SOURCE_TONE: Record<EnvEntry["source"], string> = {
  profile: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  gateway: "border-sky-500/30 bg-sky-500/10 text-sky-300",
  unset: "border-[var(--color-line)] bg-white/5 text-[var(--color-faint)]",
};

export function EnvPanel({ entries, error }: { entries: EnvEntry[]; error: string | null }) {
  return (
    <section className="panel overflow-hidden" aria-label="Environment">
      <div className="border-b border-[var(--color-line)] px-4 py-3">
        <h2 className="text-sm font-medium">Environment a scan inherits</h2>
        <p className="mt-0.5 text-[11.5px] text-[var(--color-faint)]">
          Profiles take precedence over this instance's own environment. Unset means the scan
          starts without that variable.
        </p>
      </div>
      {error ? (
        <p role="alert" className="px-4 py-3 text-[12.5px] text-red-300">
          {error}
        </p>
      ) : (
        <ul className="divide-y divide-[var(--color-line)]">
          {entries.map((entry) => (
            <li key={entry.name} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2">
              <code className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-[var(--color-muted)]">
                {entry.name}
              </code>
              <span
                className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] ${SOURCE_TONE[entry.source]}`}
              >
                {entry.source}
              </span>
              <span className="w-24 shrink-0 text-right font-mono text-[11px] text-[var(--color-faint)]">
                {entry.preview || "—"}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
