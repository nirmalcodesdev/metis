import { useEffect, useMemo, useState } from "react";
import { fetchRun, type Run, type RawEvent } from "../api";
import { mergeBlocks, toBlock, type Block } from "../lib/blocks";

const MAX_BLOCKS = 1500;

export function useRunStream(runId: string): {
  run: Run | null;
  blocks: Block[];
  live: boolean;
} {
  const [run, setRun] = useState<Run | null>(null);
  const [blocks, setBlocks] = useState<Block[]>([]);
  const [live, setLive] = useState(false);

  useEffect(() => {
    let closed = false;
    fetchRun(runId).then(setRun).catch(() => setRun(null));
    const source = new EventSource(`/api/runs/${runId}/stream`);

    source.addEventListener("state", (event) => {
      if (!closed) setRun(JSON.parse((event as MessageEvent).data) as Run);
    });
    source.addEventListener("events", (event) => {
      if (closed) return;
      const payload = JSON.parse((event as MessageEvent).data) as { events: RawEvent[] };
      const incoming = payload.events.map(toBlock);
      // The gateway republishes a changed event rather than appending a new one,
      // so state is merged by id: a tool row must be able to leave "running".
      setBlocks((previous) => mergeBlocks(previous, incoming).slice(-MAX_BLOCKS));
    });
    source.addEventListener("end", () => {
      setLive(false);
      source.close();
    });
    source.onopen = () => setLive(true);
    source.onerror = () => setLive(false);
    return () => {
      closed = true;
      source.close();
    };
  }, [runId]);

  const ordered = useMemo(() => blocks, [blocks]);
  return { run, blocks: ordered, live };
}
