import { useEffect, useRef, useState } from "react";
import { AlertTriangle, Check, ChevronRight, Loader2 } from "lucide-react";
import type { ToolDetail } from "../../lib/blocks";
import { ToolBody, type ReportRecord } from "./ToolResult";

const VERBS: Record<string, string> = {
  exec_command: "Ran",
  write_stdin: "Sent input",
  bash: "Ran",
  view_image: "Viewed",
  read_file: "Read",
  write_file: "Wrote",
  edit_file: "Edited",
  apply_patch: "Patched",
  create_file: "Created",
  list_dir: "Listed",
  list_reports: "Listed",
  list_requests: "Listed",
  view_request: "Read",
  repeat_request: "Repeated",
  record_coverage: "Recorded",
  get_threat_model: "Read",
  web_search: "Searched",
  search: "Searched",
  fetch: "Fetched",
  send_message_to_agent: "Messaged",
  send_message: "Messaged",
  wait_for_agents: "Waited",
  wait_for_agent: "Waited",
  wait_for_user: "Waiting",
  respond_to_user: "Replied",
  agent_finish: "Finished",
  finish_agent: "Finished",
  finish_scan: "Finished",
  create_vulnerability_report: "Reported",
  update_vulnerability_report: "Updated report",
  create_todo: "Added todo",
  update_todo: "Updated todo",
  think: "Thought",
  load_skill: "Loaded skill",
};

const TARGET_KEYS = [
  "command",
  "cmd",
  "url",
  "target",
  "query",
  "path",
  "file_path",
  "title",
  "name",
  "message",
  "task",
];

function summarise(tool: ToolDetail): { verb: string; target: string } {
  const verb =
    VERBS[tool.name] ??
    tool.name.replaceAll("_", " ").replace(/^./, (char) => char.toUpperCase());
  const args = tool.args ?? {};
  for (const key of TARGET_KEYS) {
    const value = args[key];
    if (typeof value === "string" && value.trim()) {
      return { verb, target: value.trim().replace(/\s+/g, " ") };
    }
  }
  return { verb, target: "" };
}

function StatusIcon({ status }: { status: ToolDetail["status"] }) {
  if (status === "running") return <Loader2 size={12} className="animate-spin text-amber-300" aria-hidden />;
  if (status === "failed") return <AlertTriangle size={12} className="text-red-400" aria-hidden />;
  if (status === "completed") return <Check size={12} className="text-emerald-400/80" aria-hidden />;
  return <span aria-hidden className="h-1.5 w-1.5 rounded-full bg-[var(--color-faint)]" />;
}

const STATUS_LABEL: Record<ToolDetail["status"], string> = {
  running: "running",
  completed: "done",
  failed: "failed",
  unknown: "",
};

export function ToolRow({
  tool,
  onOpenReport,
}: {
  tool: ToolDetail;
  onOpenReport: (report: ReportRecord) => void;
}) {
  const [open, setOpen] = useState(tool.status === "failed");
  const wasFailed = useRef(tool.status === "failed");
  const touched = useRef(false);
  const { verb, target } = summarise(tool);

  // A row almost always mounts as "running" and fails later via a merge.
  useEffect(() => {
    const failed = tool.status === "failed";
    if (failed && !wasFailed.current && !touched.current) setOpen(true);
    wasFailed.current = failed;
  }, [tool.status]);

  return (
    <div
      className={`overflow-hidden rounded-md border ${
        tool.status === "failed"
          ? "border-red-500/25 bg-red-500/[0.03]"
          : "border-[var(--color-line)]/80 bg-[var(--color-panel)]/50"
      }`}
    >
      <button
        type="button"
        onClick={() => {
          touched.current = true;
          setOpen((value) => !value);
        }}
        aria-expanded={open}
        className="flex w-full items-center gap-2 px-2.5 py-1.5 text-left transition-colors duration-120 hover:bg-white/[0.03]"
      >
        <ChevronRight
          size={11}
          aria-hidden
          className={`shrink-0 text-[var(--color-faint)] transition-transform duration-150 ${
            open ? "rotate-90" : ""
          }`}
        />
        <StatusIcon status={tool.status} />
        <span className="shrink-0 text-[12px] text-[var(--color-muted)]">{verb}</span>
        {target && (
          <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-[var(--color-ink)]/85">
            {target}
          </span>
        )}
        <span className="ml-auto shrink-0 font-mono text-[10.5px] text-[var(--color-faint)]">
          {STATUS_LABEL[tool.status]}
        </span>
      </button>

      {open && (
        <div className="border-t border-[var(--color-line)]/70 bg-[var(--color-canvas)]/40">
          <ToolBody tool={tool} onOpenReport={onOpenReport} />
        </div>
      )}
    </div>
  );
}
