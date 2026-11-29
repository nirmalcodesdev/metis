import { useEffect, useState } from "react";
import { ArrowLeft, KeyRound, ShieldCheck, UserPlus } from "lucide-react";
import {
  createAccount,
  fetchAccounts,
  fetchAudit,
  fetchEngagements,
  resetAccountPassword,
  setEngagementMember,
  updateAccount,
  type Account,
  type AuditEntry,
  type Engagement,
  type Me,
} from "../api";

const ROLES = ["owner", "admin", "operator", "viewer"] as const;

export default function Admin({ me }: { me: Me }) {
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<string>("operator");
  const [issued, setIssued] = useState<{ email: string; password: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    try {
      const [loadedAccounts, loadedAudit, loadedEngagements] = await Promise.all([
        fetchAccounts(),
        fetchAudit(60),
        fetchEngagements(),
      ]);
      setAccounts(loadedAccounts);
      setAudit(loadedAudit);
      setEngagements(loadedEngagements);
      setError(null);
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not load accounts.");
    }
  };

  useEffect(() => {
    void refresh();
  }, []);

  const add = async () => {
    setBusy(true);
    try {
      const created = await createAccount(me.csrf, { email, role, display_name: "" });
      setIssued({ email: created.email, password: created.password });
      setEmail("");
      await refresh();
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not create the account.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen">
      <header className="flex h-14 items-center gap-3 border-b border-[var(--color-line)] bg-[var(--color-canvas)]/90 px-4 backdrop-blur sm:px-6">
        <a
          href="/"
          className="grid h-8 w-8 place-items-center rounded-md text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
          aria-label="Back to runs"
        >
          <ArrowLeft size={16} />
        </a>
        <h1 className="text-sm font-medium">Team</h1>
        <span className="ml-auto text-[11px] text-[var(--color-faint)]">{me.email}</span>
      </header>

      <div className="mx-auto w-full max-w-3xl px-4 py-6 sm:px-6">
        {error && (
          <p role="alert" className="mb-4 rounded-md border border-red-500/20 bg-red-500/5 px-3 py-2 text-[13px] text-red-300">
            {error}
          </p>
        )}

        {issued && (
          <div className="mb-4 rounded-md border border-emerald-500/25 bg-emerald-500/5 px-3 py-2.5">
            <p className="text-[12.5px] text-emerald-200">
              Account created for <span className="font-mono">{issued.email}</span>. This password
              is shown once and cannot be retrieved later:
            </p>
            <code className="mt-1 block font-mono text-[12.5px] break-all text-emerald-100">
              {issued.password}
            </code>
            <button
              type="button"
              className="mt-2 text-[11.5px] text-emerald-300 underline underline-offset-2"
              onClick={() => setIssued(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        <section className="panel mb-4 overflow-hidden" aria-label="Accounts">
          <div className="border-b border-[var(--color-line)] px-4 py-3">
            <h2 className="flex items-center gap-2 text-sm font-medium">
              <ShieldCheck size={14} className="text-[var(--color-muted)]" /> Accounts
            </h2>
            <p className="mt-0.5 text-[11.5px] text-[var(--color-faint)]">
              Accounts are created here; there is no self-signup.
            </p>
          </div>

          <form
            className="flex flex-wrap items-end gap-2 border-b border-[var(--color-line)] p-3"
            onSubmit={(event) => {
              event.preventDefault();
              void add();
            }}
          >
            <div className="min-w-0 flex-1">
              <label className="field-label" htmlFor="new-email">
                Email
              </label>
              <input
                id="new-email"
                type="email"
                required
                className="field text-[13px]"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
              />
            </div>
            <div>
              <label className="field-label" htmlFor="new-role">
                Role
              </label>
              <select
                id="new-role"
                className="field text-[13px]"
                value={role}
                onChange={(event) => setRole(event.target.value)}
              >
                {ROLES.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>
            </div>
            <button className="btn !py-2 text-[12.5px]" disabled={busy || !email.trim()}>
              <UserPlus size={13} /> Create
            </button>
          </form>

          <ul className="divide-y divide-[var(--color-line)]">
            {accounts.map((account) => (
              <li key={account.id} className="flex flex-wrap items-center gap-2 px-4 py-2.5">
                <span className="min-w-0 flex-1 truncate text-[13px]">{account.email}</span>
                <select
                  aria-label={`Role for ${account.email}`}
                  className="rounded border border-[var(--color-line)] bg-transparent px-1.5 py-0.5 text-[11.5px] text-[var(--color-muted)]"
                  value={account.role}
                  onChange={async (event) => {
                    try {
                      await updateAccount(me.csrf, account.id, { role: event.target.value });
                      await refresh();
                    } catch (exception) {
                      setError(exception instanceof Error ? exception.message : "Update failed.");
                    }
                  }}
                >
                  {ROLES.map((item) => (
                    <option key={item} value={item}>
                      {item}
                    </option>
                  ))}
                </select>
                <span
                  className={`rounded border px-1.5 py-0.5 text-[10px] ${
                    account.is_active
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border-[var(--color-line)] text-[var(--color-faint)]"
                  }`}
                >
                  {account.is_active ? "active" : "disabled"}
                </span>
                <button
                  type="button"
                  className="rounded px-2 py-1 text-[11px] text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
                  aria-label={`Reset password for ${account.email}`}
                  onClick={async () => {
                    try {
                      const result = await resetAccountPassword(me.csrf, account.id);
                      setIssued({ email: account.email, password: result.password });
                    } catch (exception) {
                      setError(
                        exception instanceof Error ? exception.message : "Reset failed."
                      );
                    }
                  }}
                >
                  <KeyRound size={12} />
                </button>
                <button
                  type="button"
                  className="rounded px-2 py-1 text-[11px] text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
                  onClick={async () => {
                    try {
                      await updateAccount(me.csrf, account.id, {
                        is_active: !account.is_active,
                      });
                      await refresh();
                    } catch (exception) {
                      setError(exception instanceof Error ? exception.message : "Update failed.");
                    }
                  }}
                >
                  {account.is_active ? "Disable" : "Enable"}
                </button>
              </li>
            ))}
          </ul>
        </section>

        <section className="panel mb-4 overflow-hidden" aria-label="Engagement access">
          <div className="border-b border-[var(--color-line)] px-4 py-3">
            <h2 className="text-sm font-medium">Engagement access</h2>
            <p className="mt-0.5 text-[11.5px] text-[var(--color-faint)]">
              Operators and viewers see only engagements they are members of. Owners and admins
              see everything.
            </p>
          </div>
          {engagements.length === 0 ? (
            <p className="px-4 py-5 text-[12.5px] text-[var(--color-faint)]">
              Create an engagement to grant access to it.
            </p>
          ) : (
            <ul className="divide-y divide-[var(--color-line)]">
              {engagements.map((engagement) => {
                const memberIds = engagement.members ?? [];
                return (
                  <li key={engagement.id} className="px-4 py-3" aria-label={engagement.name}>
                    <div className="mb-1.5 flex items-center gap-2">
                      <span className="truncate text-[13px]">{engagement.name}</span>
                      <span className="shrink-0 font-mono text-[10.5px] text-[var(--color-faint)]">
                        {engagement.run_count} runs
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {memberIds.map((userId) => {
                        const account = accounts.find((item) => item.id === userId);
                        const label = account?.email ?? userId;
                        return (
                          <span
                            key={userId}
                            className="flex items-center gap-1 rounded border border-[var(--color-line)] bg-white/[0.04] px-1.5 py-0.5 text-[11px]"
                          >
                            {label}
                            <button
                              type="button"
                              aria-label={`Remove ${label} from ${engagement.name}`}
                              className="text-[var(--color-faint)] hover:text-red-300"
                              onClick={async () => {
                                await setEngagementMember(me.csrf, engagement.id, userId, false);
                                await refresh();
                              }}
                            >
                              ×
                            </button>
                          </span>
                        );
                      })}
                      <select
                        aria-label={`Add a member to ${engagement.name}`}
                        className="rounded border border-[var(--color-line)] bg-transparent px-1.5 py-0.5 text-[11.5px] text-[var(--color-muted)]"
                        value=""
                        onChange={async (event) => {
                          if (!event.target.value) return;
                          await setEngagementMember(
                            me.csrf,
                            engagement.id,
                            event.target.value,
                            true
                          );
                          await refresh();
                        }}
                      >
                        <option value="">Add member…</option>
                        {accounts
                          .filter((account) => !memberIds.includes(account.id))
                          .map((account) => (
                            <option key={account.id} value={account.id}>
                              {account.email}
                            </option>
                          ))}
                      </select>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <section className="panel overflow-hidden" aria-label="Audit log">
          <div className="border-b border-[var(--color-line)] px-4 py-3">
            <h2 className="text-sm font-medium">Audit log</h2>
            <p className="mt-0.5 text-[11.5px] text-[var(--color-faint)]">
              Every mutation, with the account that made it.
            </p>
          </div>
          <ul className="divide-y divide-[var(--color-line)]">
            {audit.map((entry, index) => (
              <li
                key={`${entry.at}-${entry.action}-${index}`}
                className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 px-4 py-2 text-[11.5px]"
              >
                <span className="font-mono text-[var(--color-faint)]">
                  {entry.at.replace("T", " ").replace("Z", "")}
                </span>
                <span className="font-mono text-[var(--color-muted)]">{entry.action}</span>
                <span className="min-w-0 flex-1 truncate text-[var(--color-faint)]">
                  {entry.actor ?? "—"}
                  {entry.detail ? ` · ${entry.detail}` : ""}
                </span>
                <span
                  className={
                    entry.outcome === "ok" ? "text-emerald-400/80" : "text-red-300"
                  }
                >
                  {entry.outcome}
                </span>
              </li>
            ))}
            {audit.length === 0 && (
              <li className="px-4 py-5 text-[12.5px] text-[var(--color-faint)]">No entries yet.</li>
            )}
          </ul>
        </section>
      </div>
    </div>
  );
}
