import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  CircleCheck,
  CirclePause,
  CircleSlash,
  CircleX,
  Clock,
  LoaderCircle,
  Square,
  type LucideIcon,
} from "lucide-react";
import type { Agent } from "../../api";

/**
 * Agent hierarchy for one run, rendered as a WAI-ARIA tree
 * (https://www.w3.org/WAI/ARIA/apg/patterns/treeview).
 *
 * The worker reports a real parent for every agent — subagents can spawn their
 * own workers — so the tree renders arbitrary depth from `parent_id`, never a
 * flat list. Each level gets a guide rail, chevrons for parents, and a status
 * dot; the root (the coordinator the run started with) is the tree's first
 * node and the default selection.
 */

interface TreeNode {
  agent: Agent;
  children: TreeNode[];
}

const LIVE = new Set(["starting", "running", "waiting", "budget_paused"]);

interface StatusSpec {
  icon: LucideIcon;
  tone: string;
  spin?: boolean;
  label: string;
}

/** Shape *and* colour per state: completed reads at a glance next to running. */
const STATUS: Record<string, StatusSpec> = {
  running: { icon: LoaderCircle, tone: "text-emerald-400", spin: true, label: "running" },
  starting: { icon: LoaderCircle, tone: "text-sky-300", spin: true, label: "starting" },
  waiting: { icon: Clock, tone: "text-amber-300", label: "waiting" },
  budget_paused: { icon: CirclePause, tone: "text-orange-300", label: "paused" },
  completed: { icon: CircleCheck, tone: "text-emerald-500/80", label: "completed" },
  stopped: { icon: CircleSlash, tone: "text-zinc-500", label: "stopped" },
  failed: { icon: CircleX, tone: "text-red-400", label: "failed" },
  crashed: { icon: CircleX, tone: "text-red-400", label: "crashed" },
};

function statusOf(agent: Agent): StatusSpec {
  return (
    STATUS[agent.status ?? ""] ?? {
      icon: CircleSlash,
      tone: "text-[var(--color-faint)]",
      label: agent.status ?? "pending",
    }
  );
}

/** Lifetime of an agent: live for running ones, final for everyone else. */
function span(agent: Agent, now: number): string {
  const started = Date.parse(agent.created_at ?? "");
  if (Number.isNaN(started)) return "";
  const ended = LIVE.has(agent.status ?? "")
    ? now
    : Date.parse(agent.updated_at ?? "") || now;
  const seconds = Math.max(0, Math.round((ended - started) / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  return `${Math.floor(minutes / 60)}h ${String(minutes % 60).padStart(2, "0")}m`;
}

function byAge(a: Agent, b: Agent): number {
  return (
    (a.created_at ?? "").localeCompare(b.created_at ?? "") ||
    (a.name ?? a.id).localeCompare(b.name ?? b.id)
  );
}

/** Parent links that point at a missing agent (or form a cycle) become roots. */
function parentOf(agent: Agent, byId: Map<string, Agent>): string | null {
  const parent = agent.parent_id ?? null;
  if (!parent || parent === agent.id || !byId.has(parent)) return null;
  let cursor: string | null = parent;
  for (let hops = 0; cursor && hops < 64; hops += 1) {
    if (cursor === agent.id) return null;
    cursor = byId.get(cursor)?.parent_id ?? null;
  }
  return parent;
}

function buildTree(agents: Agent[]): TreeNode[] {
  const byId = new Map(agents.map((agent) => [agent.id, agent]));
  const nodes = new Map<string, TreeNode>(
    agents.map((agent) => [agent.id, { agent, children: [] }])
  );
  const roots: TreeNode[] = [];
  for (const agent of agents) {
    const parent = parentOf(agent, byId);
    const node = nodes.get(agent.id)!;
    if (parent) nodes.get(parent)!.children.push(node);
    else roots.push(node);
  }
  const sort = (list: TreeNode[]) => {
    list.sort((a, b) => byAge(a.agent, b.agent));
    for (const node of list) sort(node.children);
  };
  sort(roots);
  return roots;
}

interface Row {
  id: string;
  parent: string | null;
  hasChildren: boolean;
}

function visibleRows(roots: TreeNode[], collapsed: Set<string>): Row[] {
  const rows: Row[] = [];
  const walk = (node: TreeNode, parent: string | null) => {
    const hasChildren = node.children.length > 0;
    rows.push({ id: node.agent.id, parent, hasChildren });
    if (hasChildren && !collapsed.has(node.agent.id)) {
      for (const child of node.children) walk(child, node.agent.id);
    }
  };
  for (const root of roots) walk(root, null);
  return rows;
}

function pathOf(agentId: string, byId: Map<string, Agent>): Agent[] {
  const path: Agent[] = [];
  let cursor: Agent | undefined = byId.get(agentId);
  for (let hops = 0; cursor && hops < 64; hops += 1) {
    path.unshift(cursor);
    const parent = cursor.parent_id ? byId.get(cursor.parent_id) : undefined;
    if (!parent || parent.id === cursor.id) break;
    cursor = parent;
  }
  return path;
}

export function AgentTree({
  agents,
  selected,
  onSelect,
  onStop,
  counts,
  now,
  label = "Agents",
}: {
  agents: Agent[];
  selected: string;
  onSelect: (id: string) => void;
  onStop?: (id: string) => void;
  counts?: Map<string, number>;
  /** Ticking clock from the page; live agents show a growing lifetime. */
  now: number;
  label?: string;
}) {
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [focused, setFocused] = useState<string>(selected);
  const container = useRef<HTMLDivElement>(null);
  const typed = useRef({ text: "", at: 0 });

  const byId = useMemo(() => new Map(agents.map((agent) => [agent.id, agent])), [agents]);
  const roots = useMemo(() => buildTree(agents), [agents]);
  const rows = useMemo(() => visibleRows(roots, collapsed), [roots, collapsed]);

  useEffect(() => {
    if (!rows.some((row) => row.id === focused)) {
      setFocused(rows.some((row) => row.id === selected) ? selected : (rows[0]?.id ?? ""));
    }
  }, [rows, focused, selected]);

  const focusRow = useCallback((id: string) => {
    setFocused(id);
    const node = container.current?.querySelector<HTMLElement>(`[data-agent-row="${id}"]`);
    node?.focus();
  }, []);

  const toggle = useCallback(
    (id: string) => {
      const willCollapse = !collapsed.has(id);
      setCollapsed((previous) => {
        const next = new Set(previous);
        if (willCollapse) next.add(id);
        else next.delete(id);
        return next;
      });
      if (!willCollapse) return;
      // Collapsing a branch hides its descendants; move a selection that lives
      // inside it up to the collapsed node. Re-selecting the collapsed node
      // itself would be a no-op — and would close the mobile sheet for nothing.
      if (!selected || selected === id) return;
      let cursor = byId.get(selected)?.parent_id ?? "";
      for (let hops = 0; cursor && hops < 64; hops += 1) {
        if (cursor === id) {
          onSelect(id);
          setFocused(id);
          return;
        }
        cursor = byId.get(cursor)?.parent_id ?? "";
      }
    },
    [byId, collapsed, onSelect, selected]
  );

  const onKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    const index = rows.findIndex((row) => row.id === focused);
    const row = rows[index];
    if (!row) return;
    const move = (to: number) => {
      const next = rows[Math.max(0, Math.min(rows.length - 1, to))];
      if (next) focusRow(next.id);
    };
    switch (event.key) {
      case "ArrowDown":
        event.preventDefault();
        move(index + 1);
        return;
      case "ArrowUp":
        event.preventDefault();
        move(index - 1);
        return;
      case "Home":
        event.preventDefault();
        move(0);
        return;
      case "End":
        event.preventDefault();
        move(rows.length - 1);
        return;
      case "ArrowRight":
        event.preventDefault();
        if (row.hasChildren && collapsed.has(row.id)) toggle(row.id);
        else if (row.hasChildren) {
          const child = rows[index + 1];
          if (child) focusRow(child.id);
        }
        return;
      case "ArrowLeft":
        event.preventDefault();
        if (row.hasChildren && !collapsed.has(row.id)) toggle(row.id);
        else if (row.parent) focusRow(row.parent);
        return;
      case "Enter":
      case " ":
        event.preventDefault();
        onSelect(row.id);
        return;
      default:
        break;
    }
    // Type-ahead: jump to the next node whose name starts with the typed text.
    if (event.key.length === 1 && !event.metaKey && !event.ctrlKey && !event.altKey) {
      const stamp = Date.now();
      const buffer =
        stamp - typed.current.at < 600 ? typed.current.text + event.key : event.key;
      typed.current = { text: buffer, at: stamp };
      const needle = buffer.toLowerCase();
      const order = [...rows.slice(index + 1), ...rows.slice(0, index + 1)];
      const hit = order.find((candidate) =>
        (byId.get(candidate.id)?.name ?? candidate.id).toLowerCase().startsWith(needle)
      );
      if (hit) {
        event.preventDefault();
        focusRow(hit.id);
      }
    }
  };

  if (rows.length === 0) {
    return (
      <p className="px-3 py-4 text-[12px] text-[var(--color-faint)]">No agents recorded.</p>
    );
  }

  const renderNode = (node: TreeNode, depth: number, posinset: number, setsize: number) => {
    const agent = node.agent;
    const status = statusOf(agent);
    const Glyph = status.icon;
    const expanded = !collapsed.has(agent.id);
    const current = selected === agent.id;
    const count = counts?.get(agent.id) ?? 0;
    const lifetime = span(agent, now);
    const kids = node.children;
    const title = [agent.name ?? agent.id, status.label, agent.error_message]
      .filter(Boolean)
      .join(" · ");

    return (
      <div
        key={agent.id}
        role="treeitem"
        aria-level={depth + 1}
        aria-posinset={posinset}
        aria-setsize={setsize}
        aria-selected={current}
        aria-expanded={kids.length > 0 ? expanded : undefined}
        data-agent-row={agent.id}
        data-status={agent.status ?? "unknown"}
        tabIndex={focused === agent.id ? 0 : -1}
        onFocus={(event) => {
          // focusin bubbles: a descendant taking focus must not re-select its
          // ancestors, which would silently reset the roving focus to the root.
          if (event.target === event.currentTarget) setFocused(agent.id);
        }}
        onClick={(event) => {
          event.stopPropagation();
          setFocused(agent.id);
          onSelect(agent.id);
        }}
        className="relative outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-[var(--color-line-strong)]"
      >
        <div
          className={`group/row flex h-7 items-center gap-1 rounded-[5px] pr-1 transition-colors duration-120 ${
            current
              ? "bg-[var(--color-raised)] text-[var(--color-ink)] shadow-[inset_2px_0_0_var(--color-accent-solid)]"
              : "text-[var(--color-muted)] hover:bg-white/[0.04] hover:text-[var(--color-ink)]"
          }`}
          style={{ paddingLeft: depth === 0 ? 4 : 2 }}
        >
          {kids.length > 0 ? (
            <button
              type="button"
              tabIndex={-1}
              aria-label={`${expanded ? "Collapse" : "Expand"} ${agent.name ?? agent.id}`}
              onClick={(event) => {
                event.stopPropagation();
                toggle(agent.id);
              }}
              className="grid h-4 w-4 shrink-0 place-items-center rounded text-[var(--color-faint)] hover:text-[var(--color-ink)]"
            >
              {expanded ? <ChevronDown size={11} /> : <ChevronRight size={11} />}
            </button>
          ) : (
            <span className="h-4 w-4 shrink-0" aria-hidden />
          )}

          <span
            aria-hidden
            className={`grid h-4 w-4 shrink-0 place-items-center ${status.tone}`}
            title={status.label}
          >
            <Glyph
              size={11}
              className={status.spin ? "animate-spin motion-reduce:animate-none" : undefined}
            />
          </span>

          <span
            className={`min-w-0 flex-1 truncate text-[12px] ${
              depth === 0 ? "font-medium" : ""
            }`}
            title={title}
          >
            {agent.name ?? agent.id}
          </span>

          {depth === 0 && (
            <span className="shrink-0 rounded border border-[var(--color-line)] px-1 text-[9px] uppercase tracking-[0.08em] text-[var(--color-faint)]">
              root
            </span>
          )}

          {count > 0 && (
            <span
              className="tabular shrink-0 font-mono text-[9.5px] text-[var(--color-faint)]"
              title={`${count} transcript ${count === 1 ? "entry" : "entries"}`}
            >
              {count}
            </span>
          )}

          {lifetime && (
            <span className="tabular shrink-0 font-mono text-[9.5px] text-[var(--color-faint)]">
              {lifetime}
            </span>
          )}

          {onStop && LIVE.has(agent.status ?? "") && (
            <button
              type="button"
              tabIndex={-1}
              aria-label={`Stop ${agent.name ?? agent.id}`}
              title={`Stop ${agent.name ?? agent.id}`}
              onClick={(event) => {
                event.stopPropagation();
                onStop(agent.id);
              }}
              className="grid h-5 w-5 shrink-0 place-items-center rounded text-[var(--color-faint)] opacity-0 transition-opacity duration-120 hover:bg-red-500/10 hover:text-red-300 focus-visible:opacity-100 group-hover/row:opacity-100"
            >
              <Square size={9} />
            </button>
          )}
        </div>

        {kids.length > 0 && expanded && (
          <div
            role="group"
            className="relative ml-[9px] border-l border-[var(--color-line)] pl-[9px]"
          >
            {kids.map((child, index) =>
              renderNode(child, depth + 1, index + 1, kids.length)
            )}
          </div>
        )}
      </div>
    );
  };

  return (
    <div
      ref={container}
      role="tree"
      aria-label={label}
      aria-multiselectable={false}
      onKeyDown={onKeyDown}
      className="px-1.5"
    >
      {roots.map((root, index) => renderNode(root, 0, index + 1, roots.length))}
    </div>
  );
}

/** "coordinator / web-app / sqlmap" — the selection's path from the root. */
export function agentPath(agents: Agent[], selected: string): string[] {
  const byId = new Map(agents.map((agent) => [agent.id, agent]));
  return pathOf(selected, byId).map((agent) => agent.name ?? agent.id);
}
