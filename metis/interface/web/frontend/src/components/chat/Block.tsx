import { useState } from "react";
import { ChevronRight } from "lucide-react";
import type { Block as BlockModel } from "../../lib/blocks";
import { Markdown } from "./Markdown";
import { ToolRow } from "./ToolRow";

function duration(ms?: number): string {
  if (!ms) return "";
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  return `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`;
}

const RAIL: Record<BlockModel["kind"], string> = {
  user: "border-[var(--color-accent)]/60",
  assistant: "border-[var(--color-line)]",
  thinking: "border-[var(--color-line)]/60",
  tool: "border-transparent",
  system: "border-transparent",
};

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
    <div className="border-l border-dashed border-[var(--color-line)] pl-3">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-expanded={open}
        className="flex items-center gap-1.5 text-[11.5px] text-[var(--color-faint)] hover:text-[var(--color-muted)]"
      >
        <ChevronRight size={10} aria-hidden className={`transition-transform ${open ? "rotate-90" : ""}`} />
        {label}
        {hidden > 0 && !open && <span className="font-mono text-[10.5px]">· +{hidden} lines</span>}
      </button>
      {(open || block.streaming) && (
        <p className="mt-1 max-w-[68ch] text-[11.5px] leading-[1.65] whitespace-pre-wrap text-[var(--color-muted)] italic">
          {open ? block.text : preview}
        </p>
      )}
    </div>
  );
}

/** One transcript block: author rail on the left, content on the right. */
export function Block({ block, agentName }: { block: BlockModel; agentName: string }) {
  if (block.kind === "tool" && block.tool) {
    return <ToolRow tool={block.tool} />;
  }

  if (block.kind === "thinking") {
    return <Thinking block={block} />;
  }

  if (block.kind === "system") {
    return (
      <p className="py-0.5 text-[11px] text-[var(--color-faint)]">{block.text.slice(0, 240)}</p>
    );
  }

  const isUser = block.kind === "user";
  return (
    <article className={`border-l pl-3 ${RAIL[block.kind]}`}>
      <header className="mb-1 flex items-baseline gap-2">
        <span
          className={`text-[11px] font-medium tracking-[0.02em] ${
            isUser ? "text-blue-300" : "text-[var(--color-muted)]"
          }`}
        >
          {isUser ? "You" : agentName}
        </span>
      </header>
      <div
        className={`max-w-[68ch] text-[13.5px] leading-[1.7] ${
          isUser ? "text-[var(--color-ink)]" : "text-[var(--color-ink)]/90"
        }`}
      >
        {isUser ? (
          <p className="whitespace-pre-wrap">{block.text}</p>
        ) : block.text ? (
          <Markdown text={block.text} />
        ) : (
          <p className="text-[var(--color-faint)]">…</p>
        )}
      </div>
    </article>
  );
}
