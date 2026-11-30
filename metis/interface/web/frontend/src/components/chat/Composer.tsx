import { useEffect, useRef, useState } from "react";
import { CornerDownLeft, Square } from "lucide-react";

/** An agent that is working: the composer's action is Stop, not Send. */
const BUSY = new Set(["starting", "running", "stopping"]);

/**
 * The composer is a dock, not a chat bubble: it names the agent it addresses,
 * shows that agent's state, and while the agent is working the primary action
 * *is* the stop button — there is no second, separate Stop agent control.
 */
export function Composer({
  agentName,
  agentStatus,
  disabled,
  disabledReason,
  onSend,
  onStopAgent,
  stopDisabled,
}: {
  agentName: string;
  agentStatus?: string;
  disabled: boolean;
  /** Why sending is unavailable, shown under the input. */
  disabledReason?: string;
  onSend: (text: string) => Promise<void>;
  onStopAgent?: () => void;
  stopDisabled?: boolean;
}) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const area = useRef<HTMLTextAreaElement>(null);

  const working = BUSY.has(agentStatus ?? "") && onStopAgent !== undefined;
  const locked = disabled || working;

  useEffect(() => {
    const node = area.current;
    if (!node) return;
    node.style.height = "0px";
    node.style.height = `${Math.min(node.scrollHeight, 200)}px`;
  }, [text]);

  const submit = async () => {
    const message = text.trim();
    if (!message || locked || busy) return;
    setBusy(true);
    setNote(null);
    try {
      await onSend(message);
      setText("");
    } catch (exception) {
      setNote(exception instanceof Error ? exception.message : "Message was not delivered.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <footer className="shrink-0 border-t border-[var(--color-line)] bg-[var(--color-panel)]/50 px-3 py-2.5 sm:px-4">
      <div className="mx-auto flex w-full max-w-[820px] flex-col gap-0.5">
        <div className="flex items-center gap-2 pb-1">
          <div className="flex min-w-0 items-center gap-1.5 text-[11px] text-[var(--color-faint)]">
            <span>To</span>
            <span className="inline-flex max-w-[16rem] items-center gap-1.5 rounded border border-[var(--color-line)] bg-[var(--color-raised)]/60 px-1.5 py-0.5 text-[11px] text-[var(--color-muted)]">
              <span
                aria-hidden
                className={`h-1.5 w-1.5 rounded-full ${
                  agentStatus === "running"
                    ? "bg-emerald-400"
                    : agentStatus === "waiting"
                      ? "animate-pulse bg-amber-300"
                      : agentStatus === "stopping"
                        ? "animate-pulse bg-red-400"
                        : "bg-[var(--color-faint)]"
                }`}
              />
              <span className="truncate">{agentName}</span>
              {agentStatus && <span className="text-[var(--color-faint)]">· {agentStatus}</span>}
            </span>
          </div>
        </div>

        <div
          className={`flex items-end gap-2 rounded-lg border bg-[var(--color-canvas)] p-2 transition-colors duration-120 ${
            locked
              ? "border-[var(--color-line)]/70 opacity-80"
              : "border-[var(--color-line)] focus-within:border-[color-mix(in_srgb,var(--color-accent)_55%,var(--color-line))]"
          }`}
        >
          <textarea
            ref={area}
            rows={1}
            value={text}
            disabled={locked || busy}
            onChange={(event) => setText(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter" && !event.shiftKey) {
                event.preventDefault();
                void submit();
              }
            }}
            placeholder={
              working
                ? "Working — stop the agent to take over"
                : disabled
                  ? "This agent is not accepting messages"
                  : "Message the agent…"
            }
            aria-label={`Message ${agentName}`}
            className="max-h-[200px] min-h-[34px] flex-1 resize-none bg-transparent px-1 py-1.5 text-[12.5px] leading-[1.55] outline-none placeholder:text-[var(--color-faint)] disabled:cursor-not-allowed"
          />
          {working ? (
            <button
              type="button"
              onClick={onStopAgent}
              disabled={stopDisabled}
              aria-label={`Stop ${agentName}`}
              title={`Stop ${agentName}`}
              className="grid h-8 w-8 shrink-0 place-items-center rounded-md border border-red-500/40 bg-red-500/15 text-red-300 transition-colors duration-120 hover:bg-red-500/25 disabled:opacity-50"
            >
              <Square size={12} />
            </button>
          ) : (
            <button
              type="button"
              onClick={() => void submit()}
              disabled={disabled || busy || text.trim().length === 0}
              aria-label="Send message"
              className="btn h-8 w-8 shrink-0 !min-h-8 !px-0"
            >
              <CornerDownLeft size={13} />
            </button>
          )}
        </div>

        <p className="pt-0.5 text-[10.5px] text-[var(--color-faint)]">
          {note ? (
            <span className="text-red-300">{note}</span>
          ) : working ? (
            "The agent is working — stop it to send a new message."
          ) : disabled ? (
            (disabledReason ?? "The scan has finished — open a new scan to keep going.")
          ) : (
            "Enter sends · Shift+Enter for a new line · a message to a waiting agent resumes it."
          )}
        </p>
      </div>
    </footer>
  );
}
