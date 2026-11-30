import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ArrowDown } from "lucide-react";
import type { Block as BlockModel } from "../../lib/blocks";
import { Block } from "./Block";

/**
 * The transcript is a log, not a chat window: full-width blocks, pinned to the
 * bottom only while the reader is already there. Scrolling up must freeze the
 * view instead of yanking it back, which is the behaviour of every serious
 * agent console and the thing an operator hits first during a long scan.
 */
export function Transcript({
  blocks,
  names,
  live,
  waitingForUser,
  loading,
  total,
  loaded,
  hasEarlier,
  loadingEarlier,
  onLoadEarlier,
  archived,
  onOpenReport,
}: {
  blocks: BlockModel[];
  names: Map<string, string>;
  live: boolean;
  waitingForUser: boolean;
  /** The run record has not landed yet: show a placeholder, never a half-state. */
  loading?: boolean;
  total: number;
  /** Blocks held in memory; the label is honest even when an agent filter is on. */
  loaded: number;
  hasEarlier: boolean;
  loadingEarlier: boolean;
  onLoadEarlier: () => void;
  /** Terminal run with no events in memory: the transcript did not survive. */
  archived: boolean;
  onOpenReport: (report: Record<string, unknown>) => void;
}) {
  const scroller = useRef<HTMLDivElement>(null);
  const [pinned, setPinned] = useState(true);
  const [unread, setUnread] = useState(0);
  const lastCount = useRef(blocks.length);
  const lastHeight = useRef(0);
  const prepending = useRef(false);

  const scrollToEnd = useCallback((behavior: ScrollBehavior = "smooth") => {
    const node = scroller.current;
    if (!node) return;
    node.scrollTo({ top: node.scrollHeight, behavior });
    setUnread(0);
    setPinned(true);
  }, []);

  // Keyed on the blocks array, not its length: a streaming message keeps the
  // count while its text grows, and the pinned view must still follow it.
  useLayoutEffect(() => {
    const node = scroller.current;
    if (!node) return;
    const grown = blocks.length - lastCount.current;
    const wasPrepending = prepending.current;
    prepending.current = false;
    if (wasPrepending && lastHeight.current) {
      // Older events landed above: keep the reader's line where it was.
      node.scrollTop += node.scrollHeight - lastHeight.current;
    } else if (pinned) {
      node.scrollTop = node.scrollHeight;
    } else if (grown > 0) {
      setUnread((value) => value + grown);
    }
    lastCount.current = blocks.length;
    lastHeight.current = node.scrollHeight;
  }, [blocks, pinned]);

  const requestEarlier = () => {
    prepending.current = true;
    onLoadEarlier();
  };

  const onScroll = () => {
    const node = scroller.current;
    if (!node) return;
    const distance = node.scrollHeight - node.scrollTop - node.clientHeight;
    const atBottom = distance < 48;
    setPinned(atBottom);
    if (atBottom) setUnread(0);
  };

  if (loading) {
    return (
      <div
        className="min-h-0 flex-1 overflow-hidden"
        aria-busy="true"
        role="status"
        aria-label="Loading transcript"
      >
        <span className="sr-only">Loading the scan transcript…</span>
        <div className="mx-auto w-full max-w-[820px] space-y-6 px-4 py-6 sm:px-6" aria-hidden>
          {[0, 1, 2].map((row) => (
            <div
              key={row}
              className="animate-pulse space-y-2 motion-reduce:animate-none"
              style={{ animationDelay: `${row * 120}ms` }}
            >
              <div className="h-2.5 w-24 rounded-full bg-white/[0.07]" />
              <div className="h-2.5 w-full max-w-[520px] rounded-full bg-white/[0.05]" />
              <div className="h-2.5 w-4/5 max-w-[420px] rounded-full bg-white/[0.035]" />
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (blocks.length === 0) {
    return (
      <div className="grid flex-1 place-items-center px-6 py-20 text-center">
        <div>
          <span
            className={`mx-auto mb-3 block h-1.5 w-1.5 rounded-full ${
              live ? "animate-pulse bg-emerald-400" : "bg-[var(--color-faint)]"
            }`}
          />
          <p className="text-[13px] text-[var(--color-muted)]">
            {live
              ? "Waiting for the first event…"
              : archived
                ? "No transcript for this run"
                : "No activity yet"}
          </p>
          <p className="mx-auto mt-1 max-w-[46ch] text-[12px] text-[var(--color-faint)]">
            {archived && !live
              ? "Transcripts are kept in the gateway's memory. Findings, artifacts and the run record survive a restart; the event log does not."
              : "Prose, tool calls and reasoning appear here as the agent works."}
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="relative min-h-0 flex-1">
      {/* One polite status line, not the whole log: announcing every token makes
          a screen reader unusable during a scan. */}
      <p className="sr-only" aria-live="polite">
        {waitingForUser
          ? "The agent is waiting for your reply"
          : live
            ? "The run is live"
            : ""}
      </p>
      <div
        ref={scroller}
        onScroll={onScroll}
        role="log"
        aria-live="off"
        aria-label="Run transcript"
        className="h-full overflow-y-auto"
      >
        <div className="mx-auto w-full max-w-[820px] space-y-3 px-4 py-6 sm:px-6">
          {hasEarlier && (
            <div className="flex justify-center pb-1">
              <button
                type="button"
                onClick={requestEarlier}
                disabled={loadingEarlier}
                className="rounded-full border border-[var(--color-line)] bg-[var(--color-panel)] px-3 py-1 text-[11.5px] text-[var(--color-muted)] hover:text-white disabled:opacity-60"
              >
                {loadingEarlier
                  ? "Loading earlier…"
                  : `Load earlier · showing ${loaded} of ${total}`}
              </button>
            </div>
          )}
          {blocks.map((block) => (
            <Block
              key={block.id}
              block={block}
              agentName={names.get(block.agentId ?? "") ?? "Metis"}
              onOpenReport={onOpenReport}
            />
          ))}
          {waitingForUser && (
            <p className="flex items-center gap-2 pt-1 text-[12px] text-amber-300">
              <span className="h-1.5 w-1.5 rounded-full bg-amber-300" aria-hidden />
              waiting for your reply
            </p>
          )}
          {live && (
            <p className="flex items-center gap-2 pt-1 text-[11.5px] text-[var(--color-faint)]">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" aria-hidden />
              live
            </p>
          )}
        </div>
      </div>

      {!pinned && (
        <button
          type="button"
          onClick={() => scrollToEnd()}
          className="absolute bottom-4 left-1/2 flex -translate-x-1/2 items-center gap-1.5 rounded-full border border-[var(--color-line)] bg-[var(--color-panel)] px-3 py-1.5 text-[11.5px] text-[var(--color-muted)] shadow-lg hover:text-white"
        >
          <ArrowDown size={12} />
          {unread > 0 ? `Jump to latest · ${unread} new` : "Jump to latest"}
        </button>
      )}
    </div>
  );
}
