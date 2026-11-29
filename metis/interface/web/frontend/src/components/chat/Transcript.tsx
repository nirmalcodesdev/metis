import { useCallback, useEffect, useRef, useState } from "react";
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
}: {
  blocks: BlockModel[];
  names: Map<string, string>;
  live: boolean;
  waitingForUser: boolean;
}) {
  const scroller = useRef<HTMLDivElement>(null);
  const [pinned, setPinned] = useState(true);
  const [unread, setUnread] = useState(0);
  const lastCount = useRef(blocks.length);

  const scrollToEnd = useCallback((behavior: ScrollBehavior = "smooth") => {
    const node = scroller.current;
    if (!node) return;
    node.scrollTo({ top: node.scrollHeight, behavior });
    setUnread(0);
    setPinned(true);
  }, []);

  useEffect(() => {
    const grown = blocks.length - lastCount.current;
    lastCount.current = blocks.length;
    if (grown <= 0) return;
    if (pinned) {
      const node = scroller.current;
      if (node) node.scrollTop = node.scrollHeight;
    } else {
      setUnread((value) => value + grown);
    }
  }, [blocks.length, pinned]);

  const onScroll = () => {
    const node = scroller.current;
    if (!node) return;
    const distance = node.scrollHeight - node.scrollTop - node.clientHeight;
    const atBottom = distance < 48;
    setPinned(atBottom);
    if (atBottom) setUnread(0);
  };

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
            {live ? "Waiting for the first event…" : "No activity yet"}
          </p>
          <p className="mx-auto mt-1 max-w-[46ch] text-[12px] text-[var(--color-faint)]">
            Prose, tool calls and reasoning appear here as the agent works.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="relative min-h-0 flex-1">
      <div
        ref={scroller}
        onScroll={onScroll}
        role="log"
        aria-live="polite"
        aria-relevant="additions text"
        aria-busy={live}
        aria-label="Run transcript"
        className="h-full overflow-y-auto"
      >
        <div className="mx-auto w-full max-w-[820px] space-y-3 px-4 py-6 sm:px-6">
          {blocks.map((block) => (
            <Block
              key={block.id}
              block={block}
              agentName={names.get(block.agentId ?? "") ?? "Metis"}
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
