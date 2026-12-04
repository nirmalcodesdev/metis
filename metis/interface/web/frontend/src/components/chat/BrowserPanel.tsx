import { useEffect, useState } from "react";
import { ChevronsUpDown, ExternalLink, Monitor, X } from "lucide-react";
import { fetchBrowserUrl } from "../../api";

const HEIGHTS = { md: "42vh", lg: "58vh", xl: "76vh" } as const;
const ORDER: Array<keyof typeof HEIGHTS> = ["md", "lg", "xl"];

/**
 * The sandbox desktop, docked at the bottom of the run page like a terminal
 * pane. The console proxies the desktop over an authenticated per-run ticket,
 * so the operator never touches the sandbox's loopback port.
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
  const [size, setSize] = useState<keyof typeof HEIGHTS>("md");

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
      className="flex w-full shrink-0 flex-col border-t border-[var(--color-line)] bg-[var(--color-panel)]"
      style={{ height: HEIGHTS[size] }}
    >
      <div className="flex h-9 shrink-0 items-center gap-2 border-b border-[var(--color-line)] px-3">
        <Monitor size={13} className="text-[var(--color-muted)]" />
        <span className="text-[12px] text-[var(--color-muted)]">Browser desktop</span>
        <span className="flex items-center gap-1.5 text-[11px] text-[var(--color-faint)]">
          <span
            className={`inline-block h-1.5 w-1.5 rounded-full ${
              url ? "bg-emerald-400" : "bg-amber-400"
            }`}
          />
          {url ? "live" : "waiting"}
        </span>
        <div className="ml-auto flex items-center gap-1">
          <button
            type="button"
            aria-label="Resize panel"
            title="Toggle panel height"
            onClick={() => setSize(ORDER[(ORDER.indexOf(size) + 1) % ORDER.length])}
            className="grid h-6 w-6 place-items-center rounded text-[var(--color-faint)] hover:bg-white/5 hover:text-white"
          >
            <ChevronsUpDown size={12} />
          </button>
          {url && (
            <a
              href={url}
              target="_blank"
              rel="noreferrer"
              className="flex h-6 items-center gap-1 rounded px-1.5 text-[11.5px] text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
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
            className="grid h-6 w-6 place-items-center rounded text-[var(--color-faint)] hover:bg-white/5 hover:text-white"
            aria-label="Close browser desktop"
          >
            <X size={13} />
          </button>
        </div>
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
          sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox"
        />
      ) : (
        <p className="px-4 py-4 text-[12.5px] text-[var(--color-faint)]">Connecting…</p>
      )}
    </aside>
  );
}
