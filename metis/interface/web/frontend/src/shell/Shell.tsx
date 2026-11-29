import { useEffect, useRef, useState, type ReactNode } from "react";
import { LogOut, Settings as SettingsIcon, Settings2, ShieldCheck, Users } from "lucide-react";
import { fetchHealth, signOut, type Me } from "../api";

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
        <span className="hidden max-w-[9rem] truncate sm:block">{me.email}</span>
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

/**
 * The console has two surfaces: the dashboard and the scan list. A scan is
 * started directly — there is no folder layer to file it into.
 */
export function Shell({
  me,
  active,
  title,
  subtitle,
  actions,
  children,
}: {
  me: Me;
  active: "dashboard" | "scan";
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="flex h-screen flex-col">
      <header className="flex h-14 shrink-0 items-center gap-3 border-b border-[var(--color-line)] px-3 sm:px-5">
        <Brand />
        <nav aria-label="Sections" className="hidden items-center gap-1 sm:flex">
          <a
            href="/"
            aria-current={active === "dashboard" ? "page" : undefined}
            className={`flex h-8 items-center rounded-md px-3 text-[12.5px] transition-colors duration-120 ${
              active === "dashboard"
                ? "bg-[var(--color-raised)] font-medium text-[var(--color-ink)]"
                : "text-[var(--color-muted)] hover:text-[var(--color-ink)]"
            }`}
          >
            Dashboard
          </a>
          <a
            href="/scan"
            aria-current={active === "scan" ? "page" : undefined}
            className={`flex h-8 items-center rounded-md px-3 text-[12.5px] transition-colors duration-120 ${
              active === "scan"
                ? "bg-[var(--color-raised)] font-medium text-[var(--color-ink)]"
                : "text-[var(--color-muted)] hover:text-[var(--color-ink)]"
            }`}
          >
            Scans
          </a>
        </nav>
        <div className="ml-auto flex items-center gap-2">
          <span className="hidden items-center gap-1.5 text-[11px] text-[var(--color-faint)] sm:flex">
            <ShieldCheck size={12} aria-hidden className="text-emerald-400" />
            owner-hosted
          </span>
          <a
            href="/settings"
            aria-label="Settings"
            title="Settings"
            className="hidden h-8 w-8 place-items-center rounded-md border border-[var(--color-line)] text-[var(--color-muted)] transition-colors duration-120 hover:border-[var(--color-line-strong)] hover:text-[var(--color-ink)] sm:grid"
          >
            <SettingsIcon size={14} aria-hidden />
          </a>
          <AccountMenu me={me} />
        </div>
      </header>

      <main className="flex min-h-0 flex-1 flex-col overflow-y-auto">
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
  );
}
