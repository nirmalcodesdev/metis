export interface RawEvent {
  id: string;
  type?: string;
  agent_id?: string;
  timestamp?: string;
  seq?: number;
  rev?: number;
  data?: unknown;
}

/** Event kinds the engine emits, per the TUI's own dispatcher. */
export type BlockKind = "user" | "assistant" | "thinking" | "tool" | "system";

export interface ToolDetail {
  name: string;
  status: "running" | "completed" | "failed" | "unknown";
  args: Record<string, unknown> | null;
  result: unknown;
}

export interface Block {
  id: string;
  kind: BlockKind;
  agentId: string | null;
  seq: number;
  text: string;
  /** Present for kind === "tool". */
  tool?: ToolDetail;
  /** Reasoning duration, when the engine reports it. */
  durationMs?: number;
  /** Set when a user-role block came from the engine rather than the operator. */
  sender?: string;
  /** "spawn" for a child's opening task, otherwise unset. */
  source?: string;
  streaming?: boolean;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function stringValue(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return "";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

const TOOL_STATUS = new Set(["running", "completed", "failed"]);

function asStatus(value: unknown): ToolDetail["status"] {
  const status = String(value ?? "").toLowerCase();
  if (status === "error") return "failed";
  return TOOL_STATUS.has(status) ? (status as ToolDetail["status"]) : "unknown";
}

/**
 * One event → one transcript block.
 *
 * Mirrors the TUI's `renderEvent`: it switches on `type`, and for tools it keys
 * on `data.tool_name` (not `name`), carrying `args`, `result` and `status`
 * through so a tool row can describe itself instead of dumping JSON.
 */
export function toBlock(event: RawEvent): Block {
  const data = asRecord(event.data) ?? {};
  const type = String(event.type ?? "").toLowerCase();
  const role = String(data.role ?? "").toLowerCase();
  const seq = typeof event.seq === "number" ? event.seq : 0;

  if (type === "tool") {
    const name = String(data.tool_name ?? data.tool ?? "tool");
    return {
      id: event.id,
      kind: "tool",
      agentId: event.agent_id ?? null,
      seq,
      text: "",
      tool: {
        name,
        status: asStatus(data.status),
        args: asRecord(data.args),
        result: data.result ?? null,
      },
    };
  }

  const content = stringValue(data.content ?? data.text ?? "");

  if (type === "thinking" || role === "thinking") {
    const duration = Number(data.duration_ms ?? 0);
    return {
      id: event.id,
      kind: "thinking",
      agentId: event.agent_id ?? null,
      seq,
      text: content,
      durationMs: Number.isFinite(duration) && duration > 0 ? duration : undefined,
      streaming: String(data.status ?? "") === "streaming",
    };
  }

  if (role === "user") {
    const metadata = asRecord(data.metadata);
    const sender = metadata ? stringValue(metadata.sender) : "";
    return {
      id: event.id,
      kind: "user",
      agentId: event.agent_id ?? null,
      seq,
      text: content,
      sender: sender || undefined,
      source: metadata ? stringValue(metadata.source) || undefined : undefined,
    };
  }

  if (role === "system") {
    return { id: event.id, kind: "system", agentId: event.agent_id ?? null, seq, text: content };
  }

  if (role === "assistant" || content) {
    return { id: event.id, kind: "assistant", agentId: event.agent_id ?? null, seq, text: content };
  }

  return {
    id: event.id,
    kind: "system",
    agentId: event.agent_id ?? null,
    seq,
    text: content || String(event.type ?? ""),
  };
}

/** Merge by id (the same event is republished when it changes), keep order. */
export function mergeBlocks(previous: Block[], incoming: Block[]): Block[] {
  const byId = new Map(previous.map((block) => [block.id, block]));
  for (const block of incoming) byId.set(block.id, block);
  return [...byId.values()].sort((a, b) => a.seq - b.seq || a.id.localeCompare(b.id));
}
