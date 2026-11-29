import { useState } from "react";
import { Copy, FileText, ShieldAlert } from "lucide-react";
import { Markdown } from "./Markdown";
import type { ToolDetail } from "../../lib/blocks";

export type ReportRecord = Record<string, unknown>;

const COMMAND_TOOLS = new Set([
  "exec_command",
  "bash",
  "shell",
  "terminal",
  "run_command",
  "write_stdin",
]);
const REPORT_TOOLS = new Set([
  "create_vulnerability_report",
  "update_vulnerability_report",
  "create_report",
]);
const MESSAGE_TOOLS = new Set([
  "send_message_to_agent",
  "send_message",
  "respond_to_user",
  "wait_for_user",
  "agent_finish",
  "finish_agent",
  "wait_for_agents",
]);
const FILE_TOOLS = new Set([
  "read_file",
  "write_file",
  "edit_file",
  "create_file",
  "apply_patch",
  "view_file",
  "list_dir",
  "list_reports",
]);

function record(value: unknown): ReportRecord | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as ReportRecord)
    : null;
}

function text(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return value.map(text).join("\n");
  if (value && typeof value === "object") return JSON.stringify(value, null, 2);
  return "";
}

/** Engine results are loose; dig out the human-readable payload. */
function output(result: unknown): string {
  if (typeof result === "string") return result;
  const body = record(result);
  if (!body) return result === null || result === undefined ? "" : text(result);
  for (const key of ["output", "stdout", "text", "content", "message", "result"]) {
    const value = body[key];
    if (typeof value === "string" && value.trim()) return value;
  }
  return text(body);
}

function exitCode(result: unknown): number | null {
  const body = record(result);
  for (const key of ["exit_code", "exitCode", "returncode", "return_code", "code"]) {
    const value = body?.[key];
    if (typeof value === "number") return value;
    if (typeof value === "string" && /^\d+$/.test(value)) return Number(value);
  }
  return null;
}

function stderr(result: unknown): string {
  const value = record(result)?.["stderr"];
  return typeof value === "string" ? value : "";
}

function isDiff(body: string): boolean {
  return /^diff --git/m.test(body) || (/^--- .+$/m.test(body) && /^\+\+\+ /m.test(body));
}

function Diff({ body }: { body: string }) {
  const lines = body.split("\n").slice(0, 400);
  return (
    <pre className="max-h-[420px] overflow-auto px-3 py-2.5 font-mono text-[11.5px] leading-[1.6]">
      {lines.map((line, index) => {
        const tone =
          line.startsWith("+") && !line.startsWith("+++")
            ? "bg-emerald-500/[0.08] text-emerald-200"
            : line.startsWith("-") && !line.startsWith("---")
              ? "bg-red-500/[0.08] text-red-200"
              : line.startsWith("@@")
                ? "text-[var(--color-accent)]"
                : "text-[var(--color-muted)]";
        return (
          <span key={index} className={`block whitespace-pre ${tone}`}>
            {line || " "}
          </span>
        );
      })}
    </pre>
  );
}

function Output({ body, failed }: { body: string; failed: boolean }) {
  const [copied, setCopied] = useState(false);
  if (!body.trim()) {
    return <p className="px-3 py-2 text-[11.5px] text-[var(--color-faint)]">No output.</p>;
  }
  return (
    <div className="relative">
      <button
        type="button"
        onClick={async () => {
          await navigator.clipboard.writeText(body).catch(() => undefined);
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1200);
        }}
        className="absolute right-2 top-1.5 flex items-center gap-1 rounded border border-[var(--color-line)] bg-[var(--color-canvas)] px-1.5 py-0.5 text-[10px] text-[var(--color-faint)] opacity-0 transition-opacity duration-120 hover:text-[var(--color-ink)] focus-visible:opacity-100 group-hover/tool:opacity-100"
        aria-label="Copy output"
      >
        <Copy size={9} /> {copied ? "copied" : "copy"}
      </button>
      {isDiff(body) ? (
        <Diff body={body} />
      ) : (
        <pre
          className={`max-h-[420px] overflow-auto px-3 py-2.5 font-mono text-[11.5px] leading-[1.6] whitespace-pre ${
            failed ? "text-red-200/90" : "text-[var(--color-ink)]/85"
          }`}
        >
          {body}
        </pre>
      )}
    </div>
  );
}

function DefList({ data }: { data: ReportRecord }) {
  const entries = Object.entries(data).filter(
    ([key, value]) =>
      !["id", "agent_id", "run_id"].includes(key) &&
      value !== null &&
      value !== undefined &&
      value !== "" &&
      !(Array.isArray(value) && value.length === 0)
  );
  if (entries.length === 0) return null;
  return (
    <dl className="grid gap-x-4 gap-y-1 px-3 py-2.5 text-[12px] sm:grid-cols-[9rem_minmax(0,1fr)]">
      {entries.map(([key, value]) => (
        <div key={key} className="flex flex-col gap-0.5 sm:flex-row">
          <dt className="shrink-0 text-[11px] uppercase tracking-[0.06em] text-[var(--color-faint)] sm:pt-0.5">
            {key.replaceAll("_", " ")}
          </dt>
          <dd className="min-w-0 break-words text-[var(--color-muted)]">{text(value).slice(0, 600)}</dd>
        </div>
      ))}
    </dl>
  );
}

export function ReportCard({
  data,
  onOpen,
}: {
  data: ReportRecord;
  onOpen: (report: ReportRecord) => void;
}) {
  const title = text(data.title ?? data.name ?? "Vulnerability report");
  const severity = text(data.severity ?? "info").toLowerCase();
  const endpoint = text(data.endpoint ?? data.target ?? data.url ?? "");
  const tone =
    severity === "critical"
      ? "border-red-500/35 bg-red-500/[0.07]"
      : severity === "high"
        ? "border-amber-500/30 bg-amber-500/[0.06]"
        : "border-[var(--color-line)] bg-[var(--color-raised)]/40";
  return (
    <button
      type="button"
      onClick={() => onOpen(data)}
      className={`mt-2 flex w-full items-center gap-2.5 rounded-md border px-3 py-2 text-left transition-colors duration-120 hover:border-[var(--color-line-strong)] ${tone}`}
    >
      <ShieldAlert
        size={14}
        aria-hidden
        className={severity === "critical" ? "text-red-300" : severity === "high" ? "text-amber-300" : "text-[var(--color-faint)]"}
      />
      <span className="min-w-0 flex-1">
        <span className="block truncate text-[12.5px] font-medium text-[var(--color-ink)]">{title}</span>
        {endpoint && (
          <span className="block truncate font-mono text-[11px] text-[var(--color-faint)]">{endpoint}</span>
        )}
      </span>
      <span className="shrink-0 text-[10.5px] uppercase tracking-[0.07em] text-[var(--color-faint)]">
        {severity} · open
      </span>
    </button>
  );
}

function MessageRow({ tool }: { tool: ToolDetail }) {
  const args = record(tool.args) ?? {};
  const body = text(args.message ?? args.content ?? args.text ?? "");
  const recipient = text(args.agent_id ?? args.to ?? "");
  return (
    <div className="px-3 py-2">
      {recipient && (
        <p className="mb-1 text-[10.5px] uppercase tracking-[0.07em] text-[var(--color-faint)]">
          to {recipient}
        </p>
      )}
      <p className="max-w-[70ch] whitespace-pre-wrap text-[12.5px] leading-relaxed text-[var(--color-ink)]/90">
        {body || "…"}
      </p>
    </div>
  );
}

/**
 * The body of an expanded tool row.
 *
 * No JSON dumps: a command shows its output (with a diff view when it is one and
 * an exit code when it failed), a file tool shows the path, a report becomes a
 * card you can open, and anything unknown falls back to a definition list.
 */
export function ToolBody({
  tool,
  onOpenReport,
}: {
  tool: ToolDetail;
  onOpenReport: (report: ReportRecord) => void;
}) {
  const args = record(tool.args) ?? {};
  const failed = tool.status === "failed";
  const code = exitCode(tool.result);

  if (REPORT_TOOLS.has(tool.name)) {
    const data: ReportRecord = { ...args, ...(record(tool.result) ?? {}) };
    return (
      <div className="px-3 pb-3">
        <ReportCard data={data} onOpen={onOpenReport} />
      </div>
    );
  }

  if (MESSAGE_TOOLS.has(tool.name)) {
    return <MessageRow tool={tool} />;
  }

  if (COMMAND_TOOLS.has(tool.name)) {
    const command = text(args.command ?? args.cmd ?? args.input ?? "");
    const err = stderr(tool.result);
    return (
      <div className="group/tool">
        {command && (
          <div className="flex items-start gap-2 border-b border-[var(--color-line)]/60 px-3 py-2">
            <span aria-hidden className="mt-0.5 font-mono text-[11px] text-[var(--color-faint)]">$</span>
            <pre className="min-w-0 flex-1 overflow-x-auto font-mono text-[11.5px] leading-[1.6] whitespace-pre text-[var(--color-ink)]">
              {command}
            </pre>
            {code !== null && (
              <span
                className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                  code === 0
                    ? "border-[var(--color-line)] text-[var(--color-faint)]"
                    : "border-red-500/30 bg-red-500/10 text-red-300"
                }`}
              >
                exit {code}
              </span>
            )}
          </div>
        )}
        <Output body={output(tool.result)} failed={failed} />
        {err && <Output body={err} failed />}
      </div>
    );
  }

  if (FILE_TOOLS.has(tool.name)) {
    const path = text(args.path ?? args.file_path ?? args.file ?? "");
    const content = text(args.content ?? args.patch ?? "");
    return (
      <div className="group/tool">
        {path && (
          <div className="flex items-center gap-2 border-b border-[var(--color-line)]/60 px-3 py-2">
            <FileText size={12} aria-hidden className="text-[var(--color-faint)]" />
            <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-[var(--color-ink)]">
              {path}
            </span>
          </div>
        )}
        {content ? <Output body={content} failed={failed} /> : <Output body={output(tool.result)} failed={failed} />}
      </div>
    );
  }

  const body = output(tool.result);
  return (
    <div className="group/tool">
      <DefList data={args} />
      {body && <Output body={body} failed={failed} />}
    </div>
  );
}

/** Long prose results (reports, summaries) keep their markdown. */
export function ProseBody({ body }: { body: string }) {
  return (
    <div className="px-3 py-2.5">
      <Markdown text={body} />
    </div>
  );
}
