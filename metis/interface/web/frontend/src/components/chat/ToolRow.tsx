import { useEffect, useRef, useState } from "react";
import { AlertTriangle, Check, ChevronRight, Copy, Loader2 } from "lucide-react";
import type { ToolDetail } from "../../lib/blocks";

const VERBS: Record<string, string> = {
  shell: "Ran",
  terminal: "Ran",
  run_command: "Ran",
  exec: "Ran",
  exec_command: "Ran",
  bash: "Ran",
  web_search: "Searched",
  search: "Searched",
  fetch: "Fetched",
  http_request: "Requested",
  read_file: "Read",
  write_file: "Wrote",
  edit_file: "Edited",
  create_file: "Wrote",
  apply_patch: "Patched",
  list_dir: "Listed",
  create_vulnerability_report: "Reported",
  update_vulnerability_report: "Updated report",
  agents_graph: "Agent",
  spawn_agent: "Spawned agent",
  send_message: "Messaged agent",
  send_message_to_agent: "Messaged agent",
  wait_for_agent: "Waited for agent",
  wait_for_agents: "Waited for agents",
  finish_agent: "Finished agent",
  stop_agent: "Stopped agent",
  create_todo: "Added todo",
  update_todo: "Updated todo",
  mark_todo_done: "Completed todo",
  list_todos: "Listed todos",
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
  const verb = VERBS[tool.name] ?? tool.name;
  const args = tool.args ?? {};
  for (const key of TARGET_KEYS) {
    const value = args[key];
    if (typeof value === "string" && value.trim()) {
      return { verb, target: value.trim().replace(/\s+/g, " ") };
    }
    if (Array.isArray(value) && value.length > 0) {
      return { verb, target: value.map(String).join(", ") };
    }
  }
  return { verb, target: "" };
}

function pretty(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return "";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function StatusIcon({ status }: { status: ToolDetail["status"] }) {
  if (status === "running") {
    return <Loader2 size={12} className="animate-spin text-amber-300" aria-hidden />;
  }
  if (status === "failed") {
    return <AlertTriangle size={12} className="text-red-400" aria-hidden />;
  }
  if (status === "completed") {
    return <Check size={12} className="text-emerald-400" aria-hidden />;
  }
  return <span className="h-1.5 w-1.5 rounded-full bg-[var(--color-faint)]" aria-hidden />;
}

const STATUS_LABEL: Record<ToolDetail["status"], string> = {
  running: "running",
  completed: "done",
  failed: "failed",
  unknown: "no status",
};

export function ToolRow({ tool }: { tool: ToolDetail }) {
  const [open, setOpen] = useState(tool.status === "failed");
  const [copied, setCopied] = useState(false);
  const wasFailed = useRef(tool.status === "failed");
  const touched = useRef(false);

  // A row almost always mounts as "running" and fails later via a merge, so
  // the initial state above never fires: open on the running -> failed edge,
  // unless the reader deliberately closed it already.
  useEffect(() => {
    const failed = tool.status === "failed";
    if (failed && !wasFailed.current && !touched.current) setOpen(true);
    wasFailed.current = failed;
  }, [tool.status]);

  const { verb, target } = summarise(tool);
  const output = pretty(tool.result);
  const args = pretty(tool.args);
  const body = [args && `args\n${args}`, output && `result\n${output}`]
    .filter(Boolean)
    .join("\n\n");
  const lines = body ? body.split("\n") : [];
  const hidden = Math.max(0, lines.length - 12);
  const preview = lines.slice(0, 12).join("\n");

  return (
    <div className="rounded-md border border-[var(--color-line)]/70 bg-[var(--color-panel)]/45">
      <button
        type="button"
        onClick={() => {
          touched.current = true;
          setOpen((value) => !value);
        }}
        aria-expanded={open}
        className="flex w-full items-baseline gap-2 px-3 py-1.5 text-left"
      >
        <ChevronRight
          size={11}
          aria-hidden
          className={`mt-1 shrink-0 text-[var(--color-faint)] transition-transform ${open ? "rotate-90" : ""}`}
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

      {open && body && (
        <div className="border-t border-[var(--color-line)]/70">
          <div className="flex items-center justify-between px-3 py-1">
            <span className="text-[10.5px] tracking-[0.06em] text-[var(--color-faint)] uppercase">
              {tool.name}
            </span>
            <button
              type="button"
              className="flex items-center gap-1 text-[10.5px] text-[var(--color-faint)] hover:text-white"
              onClick={async () => {
                await navigator.clipboard.writeText(body);
                setCopied(true);
                window.setTimeout(() => setCopied(false), 1200);
              }}
            >
              <Copy size={10} /> {copied ? "copied" : "copy"}
            </button>
          </div>
          <pre className="max-h-72 overflow-auto px-3 pb-2 font-mono text-[11.5px] leading-[1.5] whitespace-pre text-[var(--color-ink)]/80">
            {preview}
          </pre>
          {hidden > 0 && (
            <p className="px-3 pb-2 text-[11px] text-[var(--color-faint)]">
              {`… ${hidden} more lines`}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
