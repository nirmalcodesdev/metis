import { useState } from "react";
import { CornerDownLeft } from "lucide-react";

export function Composer({
  agentName,
  onSend,
  disabled,
}: {
  agentName: string;
  onSend: (text: string) => Promise<void>;
  disabled: boolean;
}) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);

  const send = async () => {
    const value = text.trim();
    if (!value || busy || disabled) return;
    setBusy(true);
    try {
      await onSend(value);
      setText("");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="border-t border-[var(--color-line)] bg-[var(--color-canvas)]">
      <div className="mx-auto w-full max-w-3xl px-4 py-3 sm:px-6">
        <div className="mb-1.5 flex items-center gap-1.5 text-[11px] text-[var(--color-faint)]">
          <span>To</span>
          <span className="rounded border border-[var(--color-line)] bg-[var(--color-panel)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--color-muted)]">
            {agentName || "no agent"}
          </span>
        </div>
        <div className="flex items-end gap-2 rounded-lg border border-[var(--color-line)] bg-[var(--color-panel)] p-2 focus-within:border-[var(--color-accent)]/50">
          <textarea
            className="max-h-40 min-h-[38px] flex-1 resize-none bg-transparent px-1 py-1.5 text-[13px] outline-none placeholder:text-[var(--color-faint)]"
            placeholder={disabled ? "This run is not accepting messages" : "Message the agent…"}
            rows={1}
            value={text}
            disabled={disabled}
            onChange={(event) => setText(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter" && !event.shiftKey) {
                event.preventDefault();
                void send();
              }
            }}
          />
          <button
            className="grid h-9 w-9 shrink-0 place-items-center rounded-md bg-[var(--color-accent)] text-white disabled:opacity-40"
            onClick={() => void send()}
            disabled={disabled || busy || !text.trim()}
            aria-label="Send message"
          >
            <CornerDownLeft size={15} />
          </button>
        </div>
        <p className="mt-1.5 text-[10.5px] text-[var(--color-faint)]">
          {disabled
            ? "This scan is not running; start a new scan to keep going."
            : "Enter sends · Shift+Enter for a new line · a message to a paused scan resumes it."}
        </p>
      </div>
    </div>
  );
}
