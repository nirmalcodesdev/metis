import { Dialog } from "../ui/Dialog";
import { SeverityChip } from "../ui/kit";
import { Markdown } from "./chat/Markdown";
import type { ReportRecord } from "./chat/ToolResult";

const SECTIONS: { keys: string[]; label: string }[] = [
  { keys: ["summary", "description", "details"], label: "Description" },
  { keys: ["impact"], label: "Impact" },
  { keys: ["evidence", "proof", "poc", "reproduction"], label: "Evidence" },
  { keys: ["recommendation", "remediation", "fix"], label: "Remediation" },
  { keys: ["references", "links"], label: "References" },
];

const HIDDEN = new Set([
  "title",
  "name",
  "severity",
  "endpoint",
  "target",
  "url",
  "id",
  "agent_id",
  "run_id",
  "summary",
  "description",
  "details",
  "impact",
  "evidence",
  "proof",
  "poc",
  "reproduction",
  "recommendation",
  "remediation",
  "fix",
  "references",
  "links",
]);

function asText(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return value.map(asText).filter(Boolean).join("\n");
  if (value && typeof value === "object") return Object.values(value).map(asText).join("\n");
  return "";
}

function section(report: ReportRecord, keys: string[]): string {
  for (const key of keys) {
    const body = asText(report[key]);
    if (body.trim()) return body;
  }
  return "";
}

/** A validated finding, read as a document rather than a JSON object. */
export function ReportDialog({
  report,
  onClose,
}: {
  report: ReportRecord | null;
  onClose: () => void;
}) {
  if (!report) return null;
  const title = asText(report.title ?? report.name ?? "Vulnerability report");
  const severity = asText(report.severity ?? "info").toLowerCase();
  const endpoint = asText(report.endpoint ?? report.target ?? report.url ?? "");
  const extras = Object.entries(report).filter(
    ([key, value]) => !HIDDEN.has(key) && asText(value).trim().length > 0
  );

  return (
    <Dialog
      open
      onClose={onClose}
      title={title}
      description={endpoint || undefined}
      width="wide"
      footer={
        <button type="button" className="btn btn-ghost" onClick={onClose}>
          Close
        </button>
      }
    >
      <div className="space-y-5">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityChip severity={severity} />
          {endpoint && (
            <span className="rounded border border-[var(--color-line)] bg-[var(--color-canvas)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--color-muted)]">
              {endpoint}
            </span>
          )}
        </div>

        {SECTIONS.map(({ keys, label }) => {
          const body = section(report, keys);
          if (!body) return null;
          return (
            <section key={label}>
              <h3 className="mb-1.5 text-[11px] font-medium tracking-[0.07em] text-[var(--color-faint)] uppercase">
                {label}
              </h3>
              <div className="text-[12.5px] leading-relaxed text-[var(--color-ink)]/90">
                {body.length > 60 ? <Markdown text={body} /> : <p>{body}</p>}
              </div>
            </section>
          );
        })}

        {extras.length > 0 && (
          <section>
            <h3 className="mb-1.5 text-[11px] font-medium tracking-[0.07em] text-[var(--color-faint)] uppercase">
              Metadata
            </h3>
            <dl className="grid gap-x-4 gap-y-1 text-[12px] sm:grid-cols-[10rem_minmax(0,1fr)]">
              {extras.map(([key, value]) => (
                <div key={key} className="flex flex-col gap-0.5 sm:flex-row">
                  <dt className="shrink-0 text-[11px] text-[var(--color-faint)] uppercase tracking-[0.06em] sm:pt-0.5">
                    {key.replaceAll("_", " ")}
                  </dt>
                  <dd className="min-w-0 break-words text-[var(--color-muted)]">
                    {asText(value).slice(0, 800)}
                  </dd>
                </div>
              ))}
            </dl>
          </section>
        )}
      </div>
    </Dialog>
  );
}
