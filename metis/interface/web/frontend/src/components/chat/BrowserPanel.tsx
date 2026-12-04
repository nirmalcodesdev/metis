import { useEffect, useState } from "react";
import { ExternalLink, Monitor, X } from "lucide-react";
import { fetchBrowserUrl } from "../../api";

/**
 * The sandbox desktop, embedded beside the transcript rather than opened in a
 * stray tab: the operator should see what the agent sees without leaving the run.
 */
export function BrowserPanel({
  runId,
  open,
  onClose,
}: {
  runId: string;
  open: boolean;
  onClose: () => void;
}) {
  const [url, setUrl] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    let current = true;
    setNote(null);
    fetchBrowserUrl(runId)
      .then((result) => {
        if (!current) return;
        if (result.url) setUrl(result.url);
        else
          setNote(
            "No desktop yet — the sandbox publishes one once its browser starts. Ask the agent to launch (or relaunch) the interactive browser gateway and reopen this panel.",
          );
      })
      .catch((exception: unknown) => {
        if (!current) return;
        setNote(exception instanceof Error ? exception.message : "Could not open the desktop.");
      });
    return () => {
      current = false;
    };
  }, [open, runId]);

  if (!open) return null;

  return (
    <aside
      aria-label="Browser desktop"
      className="flex h-full w-[55%] max-w-[900px] min-w-[320px] shrink-0 flex-col border-l border-[var(--color-line)] bg-[var(--color-panel)]/40"
    >
      <div className="flex h-10 shrink-0 items-center gap-2 border-b border-[var(--color-line)] px-3">
        <Monitor size={13} className="text-[var(--color-muted)]" />
        <span className="text-[12px] text-[var(--color-muted)]">Browser desktop</span>
        {url && (
          <a
            href={url}
            target="_blank"
            rel="noreferrer"
            className="ml-auto flex h-6 items-center gap-1 rounded px-1.5 text-[11.5px] text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
            aria-label="Open the desktop in a new tab"
            title="Open the desktop full-screen in a new tab"
          >
            <ExternalLink size={12} />
            New tab
          </a>
        )}
        <button
          type="button"
          onClick={onClose}
          className={`${url ? "" : "ml-auto"} grid h-6 w-6 place-items-center rounded text-[var(--color-faint)] hover:bg-white/5 hover:text-white`}
          aria-label="Close browser desktop"
        >
          <X size={13} />
        </button>
      </div>
      {note ? (
        <p role="status" className="px-4 py-4 text-[12.5px] text-[var(--color-muted)]">
          {note}
        </p>
      ) : url ? (
        <iframe
          title="Metis browser desktop"
          src={url}
          className="min-h-0 flex-1 border-0 bg-black"
          sandbox="allow-scripts allow-same-origin allow-forms"
        />
      ) : (
        <p className="px-4 py-4 text-[12.5px] text-[var(--color-faint)]">Connecting…</p>
      )}
    </aside>
  );
}
