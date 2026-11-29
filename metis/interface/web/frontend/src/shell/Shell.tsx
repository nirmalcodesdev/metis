import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  ChevronLeft,
  ChevronRight,
  LogOut,
  Menu,
  Radar,
  Settings2,
  ShieldCheck,
  Users,
  X,
} from "lucide-react";
import { fetchEngagements, fetchHealth, signOut, type Engagement, type Me } from "../api";

const OPEN_WIDTH = 248;
const RAIL_WIDTH = 56;

export type Section = "dashboard" | "scan" | "settings" | "team";

const NAV: { key: Section; label: string; href: string }[] = [
  { key: "dashboard", label: "Dashboard", href: "/" },
  { key: "scan", label: "Scan", href: "/scan" },
];

function Brand() {
  return (
    <a href="/" className="flex items-center gap-2.5 pr-2" aria-label="Metis — dashboard">
      <span className="grid h-7 w-7 place-items-center rounded-md border border-[var(--color-line-strong)] bg-[var(--color-raised)]">
        <svg viewBox="0 0 24 24" width="14" height="14" aria-hidden>
          <path
            d="M4 20V6.5L12 3l8 3.5V20h-4v-7l-4-1.6-4 1.6v7z"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.7"
            strokeLinejoin="round"
          />
        </svg>
      </span>
      <span className="text-[13px] font-medium tracking-[-0.01em]">Metis</span>
    </a>
  );
}

function NavTabs({ active }: { active: Section }) {
  return (
    <nav aria-label="Sections" className="flex items-center gap-1">
      {NAV.map((item) => {
        const current = item.key === active;
        return (
          <a
            key={item.key}
            href={item.href}
            aria-current={current ? "page" : undefined}
            className={`relative flex h-8 items-center rounded-md px-3 text-[12.5px] font-medium transition-colors duration-120 ${
              current
                ? "bg-[var(--color-raised)] text-[var(--color-ink)]"
                : "text-[var(--color-muted)] hover:bg-[var(--color-raised)]/60 hover:text-[var(--color-ink)]"
            }`}
          >
            {item.label}
          </a>
        );
      })}
    </nav>
  );
}

function AccountMenu({ me }: { me: Me }) {
  const [open, setOpen] = useState(false);
  const [schema, setSchema] = useState<number | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const initials = (me.email ?? "?").slice(0, 1).toUpperCase();

  useEffect(() => {
    fetchHealth()
      .then((health) => setSchema(health.schema))
      .catch(() => setSchema(null));
  }, []);

  useEffect(() => {
    if (!open) return;
    const onPointer = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onPointer);
    return () => document.removeEventListener("pointerdown", onPointer);
  }, [open]);

  return (
    <div ref={root} className="relative">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-haspopup="menu"
        aria-expanded={open}
        className="flex h-8 items-center gap-2 rounded-md border border-[var(--color-line)] px-1.5 text-[12px] text-[var(--color-muted)] hover:border-[var(--color-line-strong)] hover:text-[var(--color-ink)]"
      >
        <span className="grid h-5 w-5 place-items-center rounded bg-[var(--color-raised)] text-[10.5px] font-medium text-[var(--color-ink)]">
          {initials}
        </span>
        <span className="max-w-[9rem] truncate">{me.email}</span>
      </button>
      {open && (
        <div role="menu" className="menu !left-auto !right-0 !w-60">
          <div className="px-2 py-1.5 text-[11px] text-[var(--color-faint)]">
            {me.role ?? "member"} · schema {schema === null ? "…" : `v${schema}`}
          </div>
          <a role="menuitem" href="/settings" className="menu-item">
            <Settings2 size={13} aria-hidden /> Settings
          </a>
          {(me.role === "owner" || me.role === "admin") && (
            <a role="menuitem" href="/admin" className="menu-item">
              <Users size={13} aria-hidden /> Team
            </a>
          )}
          <div className="my-1 h-px bg-[var(--color-line)]" />
          <button
            role="menuitem"
            type="button"
            className="menu-item"
            onClick={async () => {
              await signOut(me.csrf).catch(() => undefined);
              window.location.href = "/";
            }}
          >
            <LogOut size={13} aria-hidden /> Sign out
          </button>
        </div>
      )}
    </div>
  );
}

function EngagementLinks({ engagements, collapsed }: { engagements: Engagement[]; collapsed: boolean }) {
  const activeId = new URLSearchParams(window.location.search).get("engagement") ?? "";
  const active = engagements.filter((engagement) => engagement.status === "active");

  if (collapsed) {
    return (
      <div className="flex flex-col items-center gap-1 px-2 py-2">
        <a
          href="/"
          title="All runs — expand the sidebar for engagements"
          aria-label="All runs"
          className={`grid h-9 w-9 place-items-center rounded-md ${
            activeId === ""
              ? "bg-[var(--color-raised)] text-[var(--color-ink)]"
              : "text-[var(--color-faint)] hover:bg-[var(--color-raised)]/70 hover:text-[var(--color-ink)]"
          }`}
        >
          <Radar size={15} aria-hidden />
        </a>
      </div>
    );
  }

  return (
    <div className="px-2">
      <div className="flex items-center justify-between px-2 pb-1.5 pt-2">
        <span className="label">Engagements</span>
        <a
          href="/scan"
          className="text-[11px] text-[var(--color-faint)] hover:text-[var(--color-ink)]"
          title="Manage engagements and start a scan"
        >
          manage
        </a>
      </div>
      <a
        href="/"
        className={`flex h-8 items-center gap-2 rounded-md px-2 text-[12.5px] transition-colors duration-120 ${
          activeId === ""
            ? "bg-[var(--color-raised)] text-[var(--color-ink)]"
            : "text-[var(--color-muted)] hover:bg-[var(--color-raised)]/60 hover:text-[var(--color-ink)]"
        }`}
      >
        <Radar size={14} aria-hidden className="text-[var(--color-faint)]" />
        All runs
      </a>
      {active.length === 0 && (
        <p className="mt- Intl px-2 py-2 text-[11.5px] leading-relaxed text-[var(--color-faint)]">
          Group scans by client. A run belongs to one engagement and its findings roll up here.
        </p>
      )}
      {active.map((engagement) => (
        <a
          key={engagement.id}
          href={`/?engagement=${engagement.id}`}
          className={`flex h-8 items-center gap-2 rounded-md px-2 text-[12.5px] transition-colors duration-120 ${
            activeId === engagement.id
              ? "bg-[var(--color-raised)] text-[var(--color-ink)]"
              : "text-[var(--color-muted)] hover:bg-[var(--color-raised)]/60 hover:text-[var(--color-ink)]"
          }`}
        >
          <span aria-hidden className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--color-faint)]" />
          <span className="min-w-0 flex-1 truncate">{engagement.name}</span>
          {engagement.client && (
            <span className="shrink-0 text-[10.5px] text-[var(--color-faint)]">
              {engagement.client.slice(0, 10)}
            </span>
          )}
        </a>
      ))}
    </div>
  );
}

function SidebarFooter({ me, collapsed }: { me: Me; collapsed: boolean }) {
  const items = [
    ...(me.role === "owner" || me.role === "admin"
      ? [{ href: "/admin", label: "Team", icon: Users }]
      : []),
    { href: "/settings", label: "Settings", icon: Settings2 },
  ];
  return (
    <div className="border-t border-[var(--color-line)] p-2">
      {items.map((item) => (
        <a
          key={item.href}
          href={item.href}
          title={collapsed ? item.label : undefined}
          className={`flex h-8 items-center gap-2 rounded-md text-[12.5px] text-[var(--color-muted)] hover:bg-[var(--color-raised)]/60 hover:text-[var(--color-ink)] ${
            collapsed ? "justify-center px-0" : "px-2"
          }`}
        >
          <item.icon size={14} aria-hidden className="text-[var(--color-faint)]" />
          {!collapsed && item.label}
        </a>
      ))}
    </div>
  );
}

export function Shell({
  me,
  active,
  title,
  subtitle,
  actions,
  children,
}: {
  me: Me;
  active: Section;
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}) {
  const [collapsed, setCollapsed] = useState(() => {
    const saved = localStorage.getItem("metis.sidebar");
    if (saved === "rail") return true;
    if (saved === "open") return false;
    return window.innerWidth < 1280;
  });
  const [drawer, setDrawer] = useState(false);
  const [engagements, setEngagements] = useState<Engagement[]>([]);

  useEffect(() => {
    localStorage.setItem("metis.sidebar", collapsed ? "rail" : "open");
  }, [collapsed]);

  useEffect(() => {
    fetchEngagements()
      .then(setEngagements)
      .catch(() => setEngagements([]));
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "[" && !event.metaKey && !event.ctrlKey && !event.altKey) {
        event.preventDefault();
        setCollapsed((value) => !value);
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, []);

  return (
    <div className="flex h-screen flex-col">
      <header className="flex h-14 shrink-0 items-center gap-3 border-b border-[var(--color-line)] px-3 sm:px-4">
        <button
          type="button"
          onClick={() => setDrawer(true)}
          aria-label="Open engagements"
          className="grid h-8 w-8 place-items-center rounded-md text-[var(--color-muted)] hover:bg-[var(--color-raised)] hover:text-[var(--color-ink)] md:hidden"
        >
          <Menu size={16} />
        </button>
        <Brand />
        <div className="ml-1 hidden sm:block">
          <NavTabs active={active} />
        </div>
        <div className="ml-auto flex items-center gap-2">
          <span className="hidden items-center gap-1.5 text-[11px] text-[var(--color-faint)] sm:flex">
            <ShieldCheck size={12} aria-hidden className="text-emerald-400" />
            owner-hosted
          </span>
          <AccountMenu me={me} />
        </div>
      </header>

      <div className="flex min-h-0 flex-1">
        <nav
          id="app-sidebar"
          aria-label="Engagements"
          className="flex shrink-0 flex-col overflow-clip border-r border-[var(--color-line)] bg-[var(--color-panel)]/40 transition-[width] duration-[190ms] ease-[cubic-bezier(.2,0,0,1)] max-md:!hidden"
          style={{ width: collapsed ? RAIL_WIDTH : OPEN_WIDTH }}
        >
          <div className={`flex items-center ${collapsed ? "justify-center" : "justify-between"} px-2 py-2`}>
            {!collapsed && <span className="label pl-1.5">Workspace</span>}
            <button
              type="button"
              onClick={() => setCollapsed((value) => !value)}
              aria-expanded={!collapsed}
              aria-controls="app-sidebar"
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              title={`${collapsed ? "Expand" : "Collapse"} sidebar · [ ]`}
              className="grid h-6 w-6 place-items-center rounded text-[var(--color-faint)] hover:bg-[var(--color-raised)] hover:text-[var(--color-ink)]"
            >
              {collapsed ? <ChevronRight size={14} /> : <ChevronLeft size={14} />}
            </button>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto">
            <EngagementLinks engagements={engagements} collapsed={collapsed} />
          </div>
          <SidebarFooter me={me} collapsed={collapsed} />
        </nav>

        <main className="flex min-w-0 flex-1 flex-col overflow-y-auto">
          <div className="flex min-h-14 shrink-0 items-center justify-between gap-3 border-b border-[var(--color-line)] px-4 sm:px-6">
            <div className="min-w-0">
              <h1 className="text-[14px] font-medium tracking-[-0.01em]">{title}</h1>
              {subtitle && (
                <p className="mt-0.5 truncate text-[11.5px] text-[var(--color-faint)]">{subtitle}</p>
              )}
            </div>
            {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
          </div>
          <div className="min-h-0 flex-1">{children}</div>
        </main>
      </div>

      {drawer && (
        <div className="fixed inset-0 z-40 md:hidden">
          <button
            type="button"
            aria-label="Close navigation"
            onClick={() => setDrawer(false)}
            className="absolute inset-0 bg-black/50"
          />
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Engagements"
            className="absolute inset-y-0 left-0 flex w-[min(18rem,85vw)] flex-col border-r border-[var(--color-line-strong)] bg-[var(--color-panel)] shadow-2xl"
          >
            <div className="flex h-14 items-center justify-between border-b border-[var(--color-line)] px-4">
              <Brand />
              <button
                type="button"
                onClick={() => setDrawer(false)}
                aria-label="Close"
                className="grid h-8 w-8 place-items-center rounded text-[var(--color-muted)] hover:bg-[var(--color-raised)]"
              >
                <X size={15} />
              </button>
            </div>
            <div className="border-b border-[var(--color-line)] px-2 py-2">
              <NavTabs active={active} />
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto">
              <EngagementLinks engagements={engagements} collapsed={false} />
            </div>
            <SidebarFooter me={me} collapsed={false} />
          </div>
        </div>
      )}
    </div>
  );
}
