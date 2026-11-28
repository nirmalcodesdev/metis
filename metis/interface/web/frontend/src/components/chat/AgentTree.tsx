import { useMemo, useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import type { Agent } from "../../api";

interface Node {
  agent: Agent;
  depth: number;
  last: boolean;
  ancestorsLast: boolean[];
}

function flatten(agents: Agent[], collapsed: Set<string>): Node[] {
  const byId = new Map(agents.map((agent) => [agent.id, agent]));
  const children = new Map<string, Agent[]>();
  const roots: Agent[] = [];
  for (const agent of agents) {
    const parent = agent.parent_id ?? null;
    if (parent && byId.has(parent) && parent !== agent.id) {
      children.set(parent, [...(children.get(parent) ?? []), agent]);
    } else {
      roots.push(agent);
    }
  }
  const out: Node[] = [];
  const seen = new Set<string>();
  const walk = (agent: Agent, depth: number, last: boolean, ancestorsLast: boolean[]) => {
    if (seen.has(agent.id)) return;
    seen.add(agent.id);
    out.push({ agent, depth, last, ancestorsLast });
    if (collapsed.has(agent.id)) return;
    const kids = children.get(agent.id) ?? [];
    kids.forEach((child, index) => walk(child, depth + 1, index === kids.length - 1, [...ancestorsLast, last]));
  };
  roots.forEach((root, index) => walk(root, 0, index === roots.length - 1, []));
  for (const agent of agents) if (!seen.has(agent.id)) walk(agent, 0, true, []);
  return out;
}

const STATUS_COLOR: Record<string, string> = {
  running: "bg-emerald-400",
  waiting: "bg-amber-400",
  budget_paused: "bg-amber-400",
  completed: "bg-emerald-500/50",
  failed: "bg-red-400",
  crashed: "bg-red-400",
  stopped: "bg-zinc-600",
};

export function AgentTree({
  agents,
  selected,
  onSelect,
  counts,
}: {
  agents: Agent[];
  selected: string;
  onSelect: (id: string) => void;
  counts?: Map<string, number>;
}) {
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const nodes = useMemo(() => flatten(agents, collapsed), [agents, collapsed]);
  const hasChildren = useMemo(() => {
    const parents = new Set(agents.map((agent) => agent.parent_id).filter(Boolean));
    return (id: string) => parents.has(id);
  }, [agents]);

  const toggle = (id: string) => {
    setCollapsed((previous) => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  return (
    <nav aria-label="Agent tree" className="px-1.5">
      {nodes.length === 0 && (
        <p className="px-2 py-3 text-[12px] text-[var(--color-faint)]">
          Waiting for the root agent…
        </p>
      )}
      {nodes.map(({ agent, depth, last, ancestorsLast }) => {
        const parent = hasChildren(agent.id);
        return (
          <div
            key={agent.id}
            className="relative flex items-center"
            style={{ paddingLeft: depth * 14 }}
          >
            {depth > 0 && (
              <span
                aria-hidden
                className="pointer-events-none absolute top-0 bottom-0 border-l border-[var(--color-line)]"
                style={{ left: depth * 14 - 7 }}
              />
            )}
            {depth > 0 && (
              <span
                aria-hidden
                className="pointer-events-none absolute border-t border-[var(--color-line)]"
                style={{ left: depth * 14 - 7, top: "50%", width: 6 }}
              />
            )}
            {parent ? (
              <button
                type="button"
                onClick={() => toggle(agent.id)}
                aria-label={collapsed.has(agent.id) ? "Expand" : "Collapse"}
                aria-expanded={!collapsed.has(agent.id)}
                className="mr-0.5 grid h-4 w-4 shrink-0 place-items-center text-[var(--color-faint)] hover:text-[var(--color-ink)]"
              >
                {collapsed.has(agent.id) ? <ChevronRight size={11} /> : <ChevronDown size={11} />}
              </button>
            ) : (
              <span className="mr-0.5 h-4 w-4 shrink-0" aria-hidden />
            )}
            <button
              type="button"
              onClick={() => onSelect(agent.id)}
              className={`flex min-w-0 flex-1 items-center gap-2 rounded px-1.5 py-1 text-left text-[12.5px] ${
                selected === agent.id
                  ? "bg-white/[0.08] text-[var(--color-ink)]"
                  : "text-[var(--color-muted)] hover:bg-white/[0.04]"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 shrink-0 rounded-full ${STATUS_COLOR[agent.status ?? ""] ?? "bg-zinc-600"}`}
                title={agent.status}
              />
              <span className="min-w-0 flex-1 truncate">{agent.name ?? agent.id}</span>
              {(counts?.get(agent.id) ?? 0) > 0 && (
                <span className="shrink-0 font-mono text-[10px] text-[var(--color-faint)]">
                  ({counts?.get(agent.id)})
                </span>
              )}
              {agent.status && (
                <span className="shrink-0 font-mono text-[10px] text-[var(--color-faint)]">
                  {agent.status}
                </span>
              )}
            </button>
            <span className="sr-only">{last ? "last child" : "child"}{ancestorsLast.length}</span>
          </div>
        );
      })}
    </nav>
  );
}
