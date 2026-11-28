import { useEffect, useRef } from "react";
import { Message, SystemNotice } from "./Message";
import { ToolCall } from "./ToolCall";
import type { ChatEntry } from "../../lib/events";

export function Transcript({
  entries,
  names,
}: {
  entries: ChatEntry[];
  names: Map<string, string>;
}) {
  const end = useRef<HTMLDivElement>(null);

  useEffect(() => {
    end.current?.scrollIntoView({ block: "end" });
  }, [entries.length]);

  if (entries.length === 0) {
    return (
      <div className="grid place-items-center py-24 text-center">
        <span className="mb-3 h-2 w-2 animate-pulse rounded-full bg-emerald-400" />
        <p className="text-[13px] text-[var(--color-muted)]">Waiting for the first event…</p>
        <p className="mt-1 text-[11px] text-[var(--color-faint)]">
          The transcript fills as the root agent and its workers report in.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {entries.map((entry) => {
        if (entry.kind === "tool") return <ToolCall key={entry.id} entry={entry} />;
        if (entry.kind === "system") return <SystemNotice key={entry.id} entry={entry} />;
        return (
          <Message
            key={entry.id}
            entry={entry}
            agentName={names.get(entry.agentId ?? "") ?? "Metis"}
          />
        );
      })}
      <div ref={end} />
    </div>
  );
}
