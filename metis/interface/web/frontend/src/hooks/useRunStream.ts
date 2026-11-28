import { useEffect, useMemo, useState } from "react";
import { fetchRun, type Run, type RawEvent } from "../api";
import { toEntry, type ChatEntry } from "../lib/events";

const MAX_EVENTS = 400;

export function useRunStream(runId: string): {
  run: Run | null;
  entries: ChatEntry[];
  live: boolean;
} {
  const [run, setRun] = useState<Run | null>(null);
  const [events, setEvents] = useState<RawEvent[]>([]);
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
      setEvents((previous) => [...previous, ...payload.events].slice(-MAX_EVENTS));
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

  const entries = useMemo(() => events.map(toEntry), [events]);
  return { run, entries, live };
}
