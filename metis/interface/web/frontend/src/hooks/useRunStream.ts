import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { fetchRun, fetchRunEvents, type Run, type RawEvent } from "../api";
import { mergeBlocks, toBlock, type Block } from "../lib/blocks";

const MAX_BLOCKS = 5000;
const PAGE = 200;

export function useRunStream(runId: string): {
  run: Run | null;
  blocks: Block[];
  live: boolean;
  /** Events known to the gateway; > blocks.length means older pages exist. */
  total: number;
  hasEarlier: boolean;
  loadEarlier: () => void;
  loadingEarlier: boolean;
  /** Per-agent back-pagination: fills the transcript of an early agent. */
  loadAgentHistory: (agentId: string) => void;
  agentHistoryLoading: string | null;
  agentHistoryExhausted: Set<string>;
} {
  const [run, setRun] = useState<Run | null>(null);
  const [blocks, setBlocks] = useState<Block[]>([]);
  const [live, setLive] = useState(false);
  const [total, setTotal] = useState(0);
  const [loadingEarlier, setLoadingEarlier] = useState(false);
  const [exhausted, setExhausted] = useState(false);
  const [agentHistoryLoading, setAgentHistoryLoading] = useState<string | null>(null);
  const [agentHistoryExhausted, setAgentHistoryExhausted] = useState<Set<string>>(new Set());
  /** Sequence cursor of the oldest contiguous page loaded so far. */
  const [oldest, setOldest] = useState(0);
  const seeded = useRef(false);
  /** Per-agent cursors for the filtered transcript walk. */
  const agentCursors = useRef<Map<string, number>>(new Map());

  /**
   * Seed a contiguous tail by sequence.
   *
   * The stream seeds the last N *changes*, and a change window is scattered: it
   * mixes the newest events with older rows that merely updated, so its oldest
   * item is not a cursor you can walk backwards from. One page by sequence
   * gives the reader a real tail to extend.
   *
   * Called when the stream reports events, not on mount: a run whose worker has
   * not attached yet answers with an empty page, and seeding then would leave
   * the page with no tail at all.
   */
  const seed = useCallback(() => {
    if (seeded.current) return;
    seeded.current = true;
    fetchRunEvents(runId, 0, PAGE)
      .then((page) => {
        if (page.total === 0) {
          seeded.current = false; // worker not up yet; retry on the next batch
          return;
        }
        setBlocks((previous) => mergeBlocks(previous, page.events.map(toBlock)));
        setTotal(page.total);
        setOldest(page.before);
        if (page.before === 0) setExhausted(true);
      })
      .catch(() => {
        seeded.current = false;
      });
  }, [runId]);

  useEffect(() => {
    let closed = false;
    fetchRun(runId).then(setRun).catch(() => setRun(null));
    const source = new EventSource(`/api/runs/${runId}/stream`);

    source.addEventListener("state", (event) => {
      if (!closed) setRun(JSON.parse((event as MessageEvent).data) as Run);
    });
    source.addEventListener("events", (event) => {
      if (closed) return;
      const payload = JSON.parse((event as MessageEvent).data) as {
        events: RawEvent[];
        total?: number;
      };
      if (typeof payload.total === "number") {
        setTotal(payload.total);
        if (payload.total > 0) seed();
      }
      const incoming = payload.events.map(toBlock);
      // The gateway republishes a changed event rather than appending a new one,
      // so state is merged by id: a tool row must be able to leave "running".
      setBlocks((previous) => mergeBlocks(previous, incoming).slice(-MAX_BLOCKS));
    });
    source.addEventListener("end", () => {
      setLive(false);
      seed();
      source.close();
    });
    source.onopen = () => setLive(true);
    source.onerror = () => setLive(false);
    return () => {
      closed = true;
      source.close();
    };
  }, [runId, seed]);

  /** Fetch the window before the oldest loaded page, to read a deep run. */
  const loadEarlier = useCallback(() => {
    if (loadingEarlier || exhausted || !oldest) return;
    setLoadingEarlier(true);
    fetchRunEvents(runId, oldest, PAGE)
      .then((page) => {
        if (page.events.length > 0) {
          setBlocks((previous) => mergeBlocks(previous, page.events.map(toBlock)));
        }
        setTotal(page.total);
        setOldest(page.before);
        if (page.before === 0 || page.events.length === 0) setExhausted(true);
      })
      .catch(() => undefined)
      .finally(() => setLoadingEarlier(false));
  }, [runId, loadingEarlier, exhausted, oldest]);

  /**
   * Fetch one agent's transcript from the gateway, newest first, merging into
   * the shared blocks. The per-agent view filters the loaded window client
   * side; without this, an agent that finished early shows the empty
   * placeholder because its events are older than the seeded tail.
   */
  const loadAgentHistory = useCallback(
    (agentId: string) => {
      if (agentHistoryLoading || agentHistoryExhausted.has(agentId)) return;
      setAgentHistoryLoading(agentId);
      const walk = async (before: number, pages: number): Promise<void> => {
        if (pages > 25) {
          setAgentHistoryExhausted((prev) => new Set(prev).add(agentId));
          return;
        }
        const page = await fetchRunEvents(runId, before, PAGE, agentId);
        if (page.events.length > 0) {
          setBlocks((previous) => mergeBlocks(previous, page.events.map(toBlock)));
        }
        agentCursors.current.set(agentId, page.before);
        if (page.before === 0 || page.events.length === 0) {
          setAgentHistoryExhausted((prev) => new Set(prev).add(agentId));
          return;
        }
        const gained = page.events.some((event) => event.agent_id === agentId);
        if (gained) return; // enough for the view; more loads on demand
        await walk(page.before, pages + 1);
      };
      const cursor = agentCursors.current.get(agentId) ?? 0;
      walk(cursor, 0)
        .catch(() => undefined)
        .finally(() => setAgentHistoryLoading(null));
    },
    [runId, agentHistoryLoading, agentHistoryExhausted],
  );

  const ordered = useMemo(() => blocks, [blocks]);
  return {
    run,
    blocks: ordered,
    live,
    total,
    hasEarlier: !exhausted && total > blocks.length,
    loadEarlier,
    loadingEarlier,
    loadAgentHistory,
    agentHistoryLoading,
    agentHistoryExhausted,
  };
}
