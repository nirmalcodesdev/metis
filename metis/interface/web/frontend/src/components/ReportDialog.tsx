import { useMemo, useState } from "react";
import { Check, ChevronDown, ChevronUp, Copy } from "lucide-react";
import { Dialog } from "../ui/Dialog";
import { SeverityChip } from "../ui/kit";
import { Markdown } from "./chat/Markdown";
import type { ReportRecord } from "./chat/ToolResult";

/**
 * A validated finding, read as a document — the same field set the TUI's
 * report view shows: identity (ID, agent, target, timestamp), classification
 * (severity, CVSS/CVE/CWE, fix effort), the narrative sections, the proof of
 * concept, code locations, remediation and assumptions.
 */

const SECTION_KEYS: { keys: string[]; label: string }[] = [
  { keys: ["description", "summary", "details"], label: "Description" },
  { keys: ["impact"], label: "Impact" },
  { keys: ["technical_analysis", "analysis"], label: "Technical Analysis" },
  { keys: ["evidence", "proof", "reproduction"], label: "Evidence" },
  { keys: ["remediation_steps", "remediation", "recommendation", "fix"], label: "Remediation" },
  { keys: ["assumptions"], label: "Assumptions" },
  { keys: ["references", "links"], label: "References" },
];

const META_KEYS = new Set([
  "id",
  "title",
  "name",
  "severity",
  "cvss",
  "cvss_breakdown",
  "cve",
  "cwe",
  "method",
  "endpoint",
  "url",
  "target",
  "agent_id",
  "agent_name",
  "run_id",
  "timestamp",
  "fix_effort",
  "dependency_metadata",
  "poc_description",
  "poc_script_code",
  "code_locations",
  ...SECTION_KEYS.flatMap((entry) => entry.keys),
]);

function asText(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return value.map(asText).filter(Boolean).join("\n");
  if (value && typeof value === "object") {
    return Object.entries(value as Record<string, unknown>)
      .map(([key, item]) => `${key}: ${asText(item)}`)
      .join("\n");
  }
  return "";
}

function pick(report: ReportRecord, keys: string[]): string {
  for (const key of keys) {
    const body = asText(report[key]);
    if (body.trim()) return body.trim();
  }
  return "";
}

/** Strip a single markdown fence so the code is shown in a real <pre>. */
function unfence(text: string): { language: string; code: string } {
  const match = /^```([\w+-]*)\r?\n([\s\S]*?)\r?\n?```$/.exec(text.trim());
  if (match) return { language: match[1] || "text", code: match[2] };
  return { language: "text", code: text };
}

function Code({ code, maxHeight = "18rem" }: { code: string; maxHeight?: string }) {
  return (
    <pre
      className="overflow-auto rounded-md border border-[var(--color-line)] bg-[var(--color-canvas)] p-3 font-mono text-[11.5px] leading-[1.6] text-[var(--color-ink)]/90 whitespace-pre"
      style={{ maxHeight }}
    >
      {code}
    </pre>
  );
}

/** A long section starts clamped; the reader decides whether to unfold it. */
function Section({ label, body }: { label: string; body: string }) {
  const [open, setOpen] = useState(false);
  const lines = body.split("\n").length;
  const long = lines > 12 || body.length > 1400;
  return (
    <section>
      <h3 className="mb-1.5 text-[11px] font-medium tracking-[0.07em] text-[var(--color-faint)] uppercase">
        {label}
      </h3>
      <div
        className={`text-[12.5px] leading-relaxed text-[var(--color-ink)]/90 break-words ${
          long && !open ? "max-h-[15rem] overflow-hidden" : ""
        }`}
      >
        <Markdown text={body} />
      </div>
      {long && (
        <button
          type="button"
          onClick={() => setOpen((value) => !value)}
          className="mt-1.5 inline-flex items-center gap-1 rounded px-1 py-0.5 text-[11px] text-[var(--color-muted)] hover:text-[var(--color-ink)]"
        >
          {open ? <ChevronUp size={11} /> : <ChevronDown size={11} />}
          {open ? "Show less" : `Show more (${lines} lines)`}
        </button>
      )}
    </section>
  );
}

function MetaRow({ label, value }: { label: string; value: string }) {
  if (!value) return null;
  return (
    <div className="flex flex-col gap-0.5 sm:flex-row sm:gap-3">
      <dt className="w-32 shrink-0 text-[10.5px] uppercase tracking-[0.06em] text-[var(--color-faint)] sm:pt-0.5">
        {label}
      </dt>
      <dd className="min-w-0 break-words font-mono text-[11.5px] text-[var(--color-muted)]">
        {value}
      </dd>
    </div>
  );
}

/** Markdown export, mirroring the TUI's vulnerability report writer. */
function toMarkdown(report: ReportRecord): string {
  const title = pick(report, ["title", "name"]) || "Untitled Vulnerability";
  const lines: string[] = [`# ${title}`, ""];
  const field = (label: string, value: string) => {
    if (value) lines.push(`**${label}:** ${value}`);
  };
  field("ID", pick(report, ["id"]));
  field("Severity", pick(report, ["severity"]).toUpperCase());
  field("Found", pick(report, ["timestamp"]));
  field("Agent", pick(report, ["agent_name"]));
  field("Target", pick(report, ["target"]));
  const dependency = report.dependency_metadata;
  if (dependency && typeof dependency === "object") {
    const dep = dependency as Record<string, unknown>;
    field("Package", asText(dep.package_name));
    field("Ecosystem", asText(dep.package_ecosystem));
    field("Installed Version", asText(dep.installed_version));
    field("Fixed Version", asText(dep.fixed_version));
    field("Introduced By", asText(dep.introduced_by));
    field("Dependency Chain", asText(dep.dependency_path));
  }
  field("Endpoint", pick(report, ["endpoint", "url"]));
  field("Method", pick(report, ["method"]));
  field("CVE", pick(report, ["cve"]));
  field("CWE", pick(report, ["cwe"]));
  field("CVSS", pick(report, ["cvss"]));
  field("Fix Effort", pick(report, ["fix_effort"]));
  lines.push("");
  for (const { keys, label } of SECTION_KEYS) {
    const body = pick(report, keys);
    if (body) lines.push(`## ${label}`, "", body, "");
  }
  const pocDescription = pick(report, ["poc_description"]);
  const pocScript = pick(report, ["poc_script_code"]);
  if (pocDescription || pocScript) {
    lines.push("## Proof of Concept", "");
    if (pocDescription) lines.push(pocDescription, "");
    if (pocScript) {
      const { language, code } = unfence(pocScript);
      lines.push(`\`\`\`${language}`, code, "```", "");
    }
  }
  return lines.join("\n").trimEnd() + "\n";
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Clipboard API needs a secure context; fall back to a hidden textarea.
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const copied = document.execCommand("copy");
    document.body.removeChild(area);
    return copied;
  }
}

export function ReportDialog({
  report,
  onClose,
}: {
  report: ReportRecord | null;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const markdown = useMemo(() => (report ? toMarkdown(report) : ""), [report]);
  if (!report) return null;

  const title = pick(report, ["title", "name"]) || "Vulnerability report";
  const severity = (pick(report, ["severity"]) || "info").toLowerCase();
  const endpoint = pick(report, ["endpoint", "url", "target"]);
  const cvss = pick(report, ["cvss"]);
  const method = pick(report, ["method"]);
  const cve = pick(report, ["cve"]);
  const cwe = pick(report, ["cwe"]);
  const fixEffort = pick(report, ["fix_effort"]);

  const dependency = report.dependency_metadata;
  const dep = dependency && typeof dependency === "object" ? (dependency as Record<string, unknown>) : null;
  const locations = Array.isArray(report.code_locations) ? report.code_locations : [];
  const pocDescription = pick(report, ["poc_description"]);
  const pocScript = pick(report, ["poc_script_code"]);
  const extras = Object.entries(report).filter(
    ([key, value]) => !META_KEYS.has(key) && asText(value).trim().length > 0
  );

  const onCopy = async () => {
    if (await copyText(markdown)) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title={title}
      description={endpoint || undefined}
      width="wide"
      footer={
        <>
          <button type="button" className="btn btn-ghost" onClick={() => void onCopy()}>
            {copied ? <Check size={13} /> : <Copy size={13} />}
            {copied ? "Copied" : "Copy report"}
          </button>
          <button type="button" className="btn" onClick={onClose}>
            Close
          </button>
        </>
      }
    >
      <div className="space-y-5">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityChip severity={severity} />
          {cvss && (
            <span className="rounded border border-[var(--color-line)] bg-[var(--color-raised)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--color-muted)]">
              CVSS {cvss}
            </span>
          )}
          {cve && (
            <span className="rounded border border-[var(--color-line)] bg-[var(--color-raised)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--color-muted)]">
              {cve}
            </span>
          )}
          {cwe && (
            <span className="rounded border border-[var(--color-line)] bg-[var(--color-raised)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--color-muted)]">
              {cwe}
            </span>
          )}
          {method && (
            <span className="rounded border border-[var(--color-line)] bg-[var(--color-raised)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--color-muted)]">
              {method.toUpperCase()}
            </span>
          )}
          {fixEffort && (
            <span className="rounded border border-[var(--color-line)] bg-[var(--color-raised)] px-1.5 py-0.5 text-[11px] text-[var(--color-muted)]">
              fix: {fixEffort}
            </span>
          )}
        </div>

        <section>
          <h3 className="mb-1.5 text-[11px] font-medium tracking-[0.07em] text-[var(--color-faint)] uppercase">
            Finding
          </h3>
          <dl className="grid gap-y-1">
            <MetaRow label="ID" value={pick(report, ["id"])} />
            <MetaRow label="Agent" value={pick(report, ["agent_name", "agent_id"])} />
            <MetaRow label="Target" value={pick(report, ["target"])} />
            <MetaRow label="Found" value={pick(report, ["timestamp"])} />
            <MetaRow label="Endpoint" value={endpoint} />
            {dep && (
              <>
                <MetaRow label="Package" value={asText(dep.package_name)} />
                <MetaRow label="Ecosystem" value={asText(dep.package_ecosystem)} />
                <MetaRow label="Installed" value={asText(dep.installed_version)} />
                <MetaRow label="Fixed" value={asText(dep.fixed_version)} />
                <MetaRow label="Introduced by" value={asText(dep.introduced_by)} />
                <MetaRow label="Dependency chain" value={asText(dep.dependency_path)} />
              </>
            )}
          </dl>
        </section>

        {SECTION_KEYS.map(({ keys, label }) => {
          const body = pick(report, keys);
          if (!body) return null;
          return <Section key={label} label={label} body={body} />;
        })}

        {(pocDescription || pocScript) && (
          <section>
            <h3 className="mb-1.5 text-[11px] font-medium tracking-[0.07em] text-[var(--color-faint)] uppercase">
              Proof of Concept
            </h3>
            {pocDescription && (
              <div className="mb-2 text-[12.5px] leading-relaxed text-[var(--color-ink)]/90 break-words">
                <Markdown text={pocDescription} />
              </div>
            )}
            {pocScript && <Code code={unfence(pocScript).code} />}
          </section>
        )}

        {locations.length > 0 && (
          <section>
            <h3 className="mb-1.5 text-[11px] font-medium tracking-[0.07em] text-[var(--color-faint)] uppercase">
              Code Analysis
            </h3>
            <ul className="space-y-3">
              {locations.map((item, index) => {
                const loc = (item ?? {}) as Record<string, unknown>;
                const file = asText(loc.file) || "unknown";
                const start = asText(loc.start_line);
                const end = asText(loc.end_line);
                const lineRef = start ? (end && end !== start ? `:${start}-${end}` : `:${start}`) : "";
                const snippet = asText(loc.snippet);
                const before = asText(loc.fix_before);
                const after = asText(loc.fix_after);
                return (
                  <li key={`${file}-${index}`} className="rounded-md border border-[var(--color-line)] p-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11.5px] text-[var(--color-ink)]">
                        {file}
                        {lineRef}
                      </span>
                      {asText(loc.label) && (
                        <span className="text-[11px] text-[var(--color-faint)]">{asText(loc.label)}</span>
                      )}
                    </div>
                    {snippet && (
                      <div className="mt-2">
                        <Code code={snippet} maxHeight="12rem" />
                      </div>
                    )}
                    {(before || after) && (
                      <div className="mt-2">
                        <p className="mb-1 text-[10.5px] uppercase tracking-[0.06em] text-[var(--color-faint)]">
                          Suggested fix
                        </p>
                        <Code
                          code={[
                            ...before.split("\n").filter(Boolean).map((line) => `- ${line}`),
                            ...after.split("\n").filter(Boolean).map((line) => `+ ${line}`),
                          ].join("\n")}
                          maxHeight="12rem"
                        />
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          </section>
        )}

        {extras.length > 0 && (
          <section>
            <h3 className="mb-1.5 text-[11px] font-medium tracking-[0.07em] text-[var(--color-faint)] uppercase">
              Metadata
            </h3>
            <dl className="grid gap-y-1">
              {extras.map(([key, value]) => (
                <MetaRow key={key} label={key.replaceAll("_", " ")} value={asText(value).slice(0, 800)} />
              ))}
            </dl>
          </section>
        )}
      </div>
    </Dialog>
  );
}
