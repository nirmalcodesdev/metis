import { useState } from "react";
import { ChevronRight } from "lucide-react";
import type { Block as BlockModel } from "../../lib/blocks";
import { Markdown } from "./Markdown";
import { ToolRow } from "./ToolRow";
import type { ReportRecord } from "./ToolResult";

function duration(ms?: number): string {
  if (!ms) return "";
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  return `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`;
}

function Thinking({ block }: { block: BlockModel }) {
  const [open, setOpen] = useState(false);
  const lines = block.text.split("\n");
  const preview = lines.slice(0, 2).join("\n");
  const hidden = Math.max(0, lines.length - 2);
  const label = block.streaming
    ? "Thinking…"
    : block.durationMs
      ? `Thought for ${duration(block.durationMs)}`
      : "Thought";

  return (
    <div className="pl-3">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-expanded={open}
        className="flex items-center gap-1.5 text-[11.5px] text-[var(--color-faint)] transition-colors duration-120 hover:text-[var(--color-muted)]"
      >
        <ChevronRight
          size={10}
          aria-hidden
          className={`transition-transform duration-150 ${open ? "rotate-90" : ""}`}
        />
        {label}
        {hidden > 0 && !open && <span className="font-mono text-[10.5px]">· +{hidden} lines</span>}
      </button>
      {(open || block.streaming) && (
        <p className="mt-1 max-w-[70ch] whitespace-pre-wrap text-[11.5px] leading-[1.7] text-[var(--color-muted)]">
          {open ? block.text : preview}
        </p>
      )}
    </div>
  );
}

/** One transcript block: author on the rail, content in the measure. */
export function Block({
  block,
  agentName,
  onOpenReport,
}: {
  block: BlockModel;
  agentName: string;
  onOpenReport: (report: ReportRecord) => void;
}) {
  if (block.kind === "tool" && block.tool) {
    return (
      <div className="relative pl-4">
        <span
          aria-hidden
          className="absolute left-0 top-2 h-1.5 w-1.5 rounded-full bg-[var(--color-line-strong)]"
        />
        <ToolRow tool={block.tool} onOpenReport={onOpenReport} />
      </div>
    );
  }

  if (block.kind === "thinking") {
    return <Thinking block={block} />;
  }

  if (block.kind === "user") {
    const fromEngine = Boolean(block.sender);
    const label = fromEngine
      ? block.source === "spawn"
        ? `Task from ${block.sender}`
        : `From ${block.sender}`
      : "You";
    return (
      <div
        className={`border-l-2 pl-3.5 ${
          fromEngine ? "border-[var(--color-line-strong)]" : "border-[var(--color-accent)]/60"
        }`}
      >
        <p className="mb-1 text-[11px] font-medium tracking-[0.06em] text-[var(--color-faint)] uppercase">
          {label}
        </p>
        <p className="max-w-[70ch] whitespace-pre-wrap text-[12.5px] leading-[1.65] text-[var(--color-ink)]/90">
          {block.text}
        </p>
      </div>
    );
  }

  if (block.kind === "system") {
    return (
      <p className="pl-3.5 font-mono text-[11px] text-[var(--color-faint)]">{block.text}</p>
    );
  }

  return (
    <div className="pl-3.5">
      <p className="mb-1 text-[11px] font-medium tracking-[0.06em] text-[var(--color-faint)] uppercase">
        {agentName}
      </p>
      <div className="max-w-[70ch] text-[12.5px] leading-[1.7] text-[var(--color-ink)]/95">
        <Markdown text={block.text} />
      </div>
    </div>
  );
}
