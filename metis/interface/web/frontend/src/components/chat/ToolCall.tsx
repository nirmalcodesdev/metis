import { useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import type { ChatEntry } from "../../lib/events";

export function ToolCall({ entry }: { entry: ChatEntry }) {
  const [open, setOpen] = useState(false);
  const compact = entry.text.replace(/\s+/g, " ").trim();
  return (
    <div className="rounded-md border border-[var(--color-line)]/70 bg-[var(--color-panel)]/40">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        className="flex w-full items-center gap-2 px-3 py-1.5 text-left font-mono text-[11.5px] text-[var(--color-muted)]"
        aria-expanded={open}
      >
        {open ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
        <span className="shrink-0 text-[var(--color-faint)]">{entry.tool}</span>
        <span className="min-w-0 flex-1 truncate">{compact || "running"}</span>
      </button>
      {open && compact && (
        <pre className="max-h-64 overflow-auto border-t border-[var(--color-line)]/70 px-3 py-2 font-mono text-[11.5px] whitespace-pre-wrap text-[var(--color-ink)]/80">
          {entry.text}
        </pre>
      )}
    </div>
  );
}
