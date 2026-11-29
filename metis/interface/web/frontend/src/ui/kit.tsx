import type { ReactNode } from "react";

const STATUS_LABEL: Record<string, string> = {
  starting: "starting",
  running: "running",
  waiting: "waiting",
  completed: "completed",
  failed: "failed",
  stopped: "stopped",
  loading: "…",
};

const STATUS_TONE: Record<string, string> = {
  running: "text-emerald-300",
  starting: "text-amber-300",
  waiting: "text-amber-300",
  failed: "text-red-300",
  completed: "text-[var(--color-muted)]",
  stopped: "text-[var(--color-muted)]",
};

export function StatusChip({ status }: { status: string }) {
  const tone = STATUS_TONE[status] ?? "text-[var(--color-muted)]";
  const pulse = status === "starting" || status === "waiting";
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border border-[var(--color-line)] bg-[var(--color-raised)]/60 px-1.5 py-0.5 text-[11px] font-medium ${tone}`}
    >
      <span
        aria-hidden
        className={`h-1.5 w-1.5 rounded-full ${
          status === "running"
            ? "bg-emerald-400"
            : status === "failed"
              ? "bg-red-400"
              : pulse
                ? "animate-pulse bg-amber-300"
                : "bg-[var(--color-faint)]"
        }`}
      />
      {STATUS_LABEL[status] ?? status}
    </span>
  );
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** Three hues only: red for critical, amber for high, everything else neutral. */
export function SeverityChip({ severity, count }: { severity: string; count?: number }) {
  const level = severity.toLowerCase();
  const tone =
    level === "critical"
      ? "border-red-500/30 bg-red-500/10 text-red-300"
      : level === "high"
        ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
        : "border-[var(--color-line)] bg-[var(--color-raised)]/60 text-[var(--color-muted)]";
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-1.5 py-0.5 text-[11px] font-medium ${tone}`}
    >
      <span
        aria-hidden
        className={`h-1.5 w-1.5 rounded-full ${
          level === "critical"
            ? "bg-red-400"
            : level === "high"
              ? "bg-amber-300"
              : "bg-[var(--color-faint)]"
        }`}
      />
      {count === undefined ? level : `${count} ${level}`}
    </span>
  );
}

export function StatCard({
  label,
  value,
  unit,
  hint,
  tone = "default",
  icon,
}: {
  label: string;
  value: string | number;
  unit?: string;
  hint?: ReactNode;
  tone?: "default" | "danger" | "warn" | "success";
  icon?: ReactNode;
}) {
  const empty = value === "" || value === undefined;
  const valueTone =
    tone === "danger"
      ? "text-red-300"
      : tone === "warn"
        ? "text-amber-300"
        : tone === "success"
          ? "text-emerald-300"
          : "text-[var(--color-ink)]";
  return (
    <section className="panel flex flex-col gap-1 px-4 py-3.5">
      <div className="flex items-center justify-between gap-2">
        <h3 className="label">{label}</h3>
        {icon && <span aria-hidden className="text-[var(--color-faint)]">{icon}</span>}
      </div>
      <p className={`tabular text-[30px] leading-[1.1] font-medium tracking-[-0.02em] ${valueTone}`}>
        {empty ? "—" : value}
        {unit && !empty && (
          <span className="ml-1.5 text-[12px] font-normal text-[var(--color-faint)]">{unit}</span>
        )}
      </p>
      {hint && <p className="text-[11.5px] leading-snug text-[var(--color-faint)]">{hint}</p>}
    </section>
  );
}

export function EmptyState({
  icon,
  title,
  hint,
  action,
}: {
  icon?: ReactNode;
  title: string;
  hint?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center px-6 py-12 text-center">
      {icon && <span aria-hidden className="mb-2.5 text-[var(--color-faint)]">{icon}</span>}
      <p className="text-[13px] text-[var(--color-muted)]">{title}</p>
      {hint && (
        <p className="mt-1 max-w-[46ch] text-[12px] leading-relaxed text-[var(--color-faint)]">{hint}</p>
      )}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function SectionHeader({
  title,
  hint,
  actions,
}: {
  title: string;
  hint?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-3 flex min-h-8 items-end justify-between gap-3">
      <div className="min-w-0">
        <h2 className="text-[14px] font-medium tracking-[-0.01em]">{title}</h2>
        {hint && <p className="mt-0.5 text-[11.5px] text-[var(--color-faint)]">{hint}</p>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  );
}

export { SEVERITIES };
