export interface RawEvent {
  id: string;
  type?: string;
  agent_id?: string;
  timestamp?: string;
  data?: unknown;
  content?: string;
  text?: string;
}

export interface ChatEntry {
  id: string;
  kind: "user" | "assistant" | "thinking" | "tool" | "system";
  agentId: string | null;
  text: string;
  tool: string | null;
}

function text(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return "";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

/**
 * Mirrors the TUI contract: a chat event carries `data.role` and `data.content`;
 * tool events carry `data.name` (or a `tool` type); everything else is status.
 */
export function toEntry(event: RawEvent): ChatEntry {
  const data = (event.data ?? {}) as Record<string, unknown>;
  const type = String(event.type ?? "").toLowerCase();
  const role = String(data.role ?? "").toLowerCase();
  const content = text(data.content ?? event.content ?? data.text ?? event.text);

  const toolName =
    typeof data.name === "string"
      ? data.name
      : typeof data.tool === "string"
        ? data.tool
        : null;

  if (type.includes("tool") || (toolName && !role)) {
    const summary =
      content ||
      text(data.result ?? data.output ?? data.args ?? data.arguments ?? data.input);
    return {
      id: event.id,
      kind: "tool",
      agentId: event.agent_id ?? null,
      text: summary,
      tool: toolName ?? event.type ?? "tool",
    };
  }
  if (role === "user") {
    return { id: event.id, kind: "user", agentId: event.agent_id ?? null, text: content, tool: null };
  }
  if (role === "thinking" || type.includes("thinking") || type.includes("reasoning")) {
    return {
      id: event.id,
      kind: "thinking",
      agentId: event.agent_id ?? null,
      text: content,
      tool: null,
    };
  }
  if (role === "assistant" || content) {
    return {
      id: event.id,
      kind: "assistant",
      agentId: event.agent_id ?? null,
      text: content,
      tool: null,
    };
  }
  return {
    id: event.id,
    kind: "system",
    agentId: event.agent_id ?? null,
    text: content || String(event.type ?? ""),
    tool: null,
  };
}
