import { useRef, useState } from "react";
import TextareaAutosize from "react-textarea-autosize";
import { ArrowUp, Square } from "lucide-react";

/** An agent that is working: the composer's action is Stop, not Send. */
const BUSY = new Set(["starting", "running", "stopping"]);

function Kbd({ children }: { children: string }) {
  return (
    <kbd className="rounded border border-[var(--color-line)] bg-[var(--color-raised)] px-1 py-px font-mono text-[9.5px] text-[var(--color-muted)]">
      {children}
    </kbd>
  );
}

/**
 * Chat composer. One dock: the addressed agent on top, an auto-growing input
 * (react-textarea-autosize) with a single circular action, and one hint line.
 * While the agent works the action is the red stop; otherwise it is send.
 */
export function Composer({
  agentName,
  agentStatus,
  disabled,
  disabledReason,
  notice,
  onSend,
  onStopAgent,
  stopDisabled,
}: {
  agentName: string;
  agentStatus?: string;
  disabled: boolean;
  disabledReason?: string;
  /** A standing fact about the run (e.g. it has ended), shown while idle. */
  notice?: string;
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
  const hintId = "composer-hint";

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

  const dot =
    agentStatus === "running"
      ? "bg-emerald-400"
      : agentStatus === "waiting"
        ? "animate-pulse bg-amber-300"
        : agentStatus === "completed"
          ? "bg-emerald-500/60"
          : agentStatus === "failed" || agentStatus === "crashed"
            ? "bg-red-400"
            : "bg-[var(--color-faint)]";

  return (
    <footer className="shrink-0 border-t border-[var(--color-line)] bg-[var(--color-panel)]/40 px-3 pb-3 pt-2.5 sm:px-4">
      <div className="mx-auto w-full max-w-[820px]">
        <div className={`composer ${locked ? "opacity-80" : ""}`}>
          <div className="flex items-center gap-2 px-3 pt-2">
            <span className="text-[11px] text-[var(--color-muted)]">To</span>
            <span className="inline-flex min-w-0 max-w-[18rem] items-center gap-1.5 rounded-md border border-[var(--color-line)] bg-[var(--color-raised)]/60 px-1.5 py-0.5 text-[11px] text-[var(--color-muted)]">
              <span aria-hidden className={`h-1.5 w-1.5 shrink-0 rounded-full ${dot}`} />
              <span className="truncate">{agentName}</span>
              {agentStatus && <span className="shrink-0 text-[var(--color-muted)]">· {agentStatus}</span>}
            </span>
            {working && (
              <span className="ml-auto shrink-0 text-[10px] uppercase tracking-[0.07em] text-[var(--color-muted)]">
                working
              </span>
            )}
          </div>

          <div className="flex items-end gap-2 px-2 pb-2 pt-1">
            <TextareaAutosize
              ref={area}
              minRows={1}
              maxRows={8}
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
                    ? "Loading the scan…"
                    : "Message the agent…"
              }
              aria-label={`Message ${agentName}`}
              aria-describedby={hintId}
              className="w-full resize-none bg-transparent px-1.5 py-1.5 text-[12.5px] leading-[1.55] outline-none placeholder:text-[var(--color-faint)] disabled:cursor-not-allowed"
            />
            {working ? (
              <button
                type="button"
                onClick={onStopAgent}
                disabled={stopDisabled}
                aria-label={`Stop ${agentName}`}
                title={`Stop ${agentName}`}
                className="mb-px grid h-8 w-8 shrink-0 place-items-center rounded-full border border-red-500/40 bg-red-500/15 text-red-300 transition-colors duration-120 hover:bg-red-500/25 disabled:opacity-50"
              >
                <Square size={11} />
              </button>
            ) : (
              <button
                type="button"
                onClick={() => void submit()}
                disabled={locked || busy || text.trim().length === 0}
                aria-label="Send message"
                title="Send message"
                className="mb-px grid h-8 w-8 shrink-0 place-items-center rounded-full bg-[var(--color-accent-solid)] text-white transition-colors duration-120 hover:bg-[var(--color-accent-solid-hover)] disabled:bg-white/[0.06] disabled:text-[var(--color-faint)]"
              >
                <ArrowUp size={15} />
              </button>
            )}
          </div>
        </div>

        <div className="flex items-center justify-between gap-3 px-1.5 pt-1.5">
          <p
            id={hintId}
            role={note ? "alert" : undefined}
            className={`text-[10.5px] leading-snug ${note ? "text-red-300" : "text-[var(--color-faint)]"}`}
          >
            {note
              ? note
              : working
                ? "The agent is working — stop it to send a new message."
                : disabled
                  ? (disabledReason ?? "Loading the scan…")
                  : (notice ?? "A message to a waiting or stopped agent wakes it again.")}
          </p>
          {!locked && (
            <span className="hidden shrink-0 items-center gap-1.5 text-[10px] text-[var(--color-faint)] sm:flex">
              <Kbd>Enter</Kbd>
              <span>send</span>
              <Kbd>Shift</Kbd>
              <Kbd>Enter</Kbd>
              <span>newline</span>
            </span>
          )}
        </div>
      </div>
    </footer>
  );
}
