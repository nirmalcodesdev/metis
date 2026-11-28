import type { ChatEntry } from "../../lib/events";
import { Markdown } from "./Markdown";

const NAME_FALLBACK = "Metis";

export function Message({ entry, agentName }: { entry: ChatEntry; agentName: string }) {
  const isUser = entry.kind === "user";
  const isThinking = entry.kind === "thinking";
  const name = isUser ? "You" : agentName || NAME_FALLBACK;

  return (
    <article className={`flex gap-2.5 ${isUser ? "flex-row-reverse" : ""}`}>
      <span
        aria-hidden
        className={`mt-0.5 grid h-6 w-6 shrink-0 place-items-center rounded-md border text-[10px] font-semibold uppercase ${
          isUser
            ? "border-[var(--color-accent)]/30 bg-[var(--color-accent)]/15 text-blue-300"
            : "border-[var(--color-line)] bg-white/[0.04] text-[var(--color-muted)]"
        }`}
      >
        {name.slice(0, 1)}
      </span>
      <div className={`min-w-0 max-w-[85%] ${isUser ? "text-right" : ""}`}>
        <div className={`mb-1 flex items-baseline gap-2 text-[11px] ${isUser ? "justify-end" : ""}`}>
          <span className="font-medium text-[var(--color-muted)]">{name}</span>
          {isThinking && <span className="text-[var(--color-faint)]">thinking</span>}
        </div>
        <div
          className={
            isThinking
              ? "border-l-2 border-[var(--color-line)] pl-3 text-left text-[12.5px] leading-relaxed text-[var(--color-muted)] italic whitespace-pre-wrap"
              : `whitespace-pre-wrap break-words rounded-lg border px-3.5 py-2.5 text-[13px] leading-relaxed ${
                  isUser
                    ? "border-[var(--color-accent)]/25 bg-[var(--color-accent)]/10 text-blue-50"
                    : "border-[var(--color-line)] bg-[var(--color-panel)] text-[var(--color-ink)]/90"
                }`
          }
        >
          {entry.text ? (
            isThinking || isUser ? entry.text : <Markdown text={entry.text} />
          ) : (
            <span className="text-[var(--color-faint)]">—</span>
          )}
        </div>
      </div>
    </article>
  );
}

export function SystemNotice({ entry }: { entry: ChatEntry }) {
  return (
    <p className="text-center text-[11px] text-[var(--color-faint)]">
      {entry.text.slice(0, 240)}
    </p>
  );
}
