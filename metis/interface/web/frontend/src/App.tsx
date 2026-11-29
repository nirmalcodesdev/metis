import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { fetchMe, signIn, type Me } from "./api";
import Dashboard from "./pages/Dashboard";
import Scan from "./pages/Scan";
import RunPage from "./pages/Run";
import Settings from "./pages/Settings";
import Admin from "./pages/Admin";

function Splash() {
  return (
    <div className="grid min-h-screen place-items-center">
      <span aria-hidden className="h-1.5 w-1.5 animate-pulse rounded-full bg-[var(--color-faint)]" />
    </div>
  );
}

function Login({ onSignedIn }: { onSignedIn: () => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signIn(email, password);
      onSignedIn();
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Sign-in failed.");
      setBusy(false);
    }
  };

  return (
    <div className="grid min-h-screen place-items-center px-5 py-10">
      <form onSubmit={submit} className="w-full max-w-[352px]">
        <div className="mb-9 flex items-center gap-2.5">
          <span className="grid h-8 w-8 place-items-center rounded-md border border-[var(--color-line-strong)] bg-[var(--color-raised)]">
            <svg viewBox="0 0 24 24" width="15" height="15" aria-hidden>
              <path
                d="M4 20V6.5L12 3l8 3.5V20h-4v-7l-4-1.6-4 1.6v7z"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.7"
                strokeLinejoin="round"
              />
            </svg>
          </span>
          <span className="text-[12px] font-medium tracking-[0.16em] uppercase">Metis</span>
        </div>

        <h1 className="text-[20px] font-medium tracking-[-0.02em]">Sign in to the console</h1>
        <p className="mb-8 mt-1 text-[12.5px] text-[var(--color-muted)]">
          Accounts are created by the instance owner.
        </p>

        {error && (
          <p
            role="alert"
            className="mb-4 rounded-md border border-red-500/25 bg-red-500/[0.06] px-3 py-2 text-[12px] text-red-200"
          >
            {error}
          </p>
        )}

        <label className="field-label" htmlFor="email">
          Email
        </label>
        <input
          id="email"
          type="email"
          autoComplete="username"
          required
          autoFocus
          className="field mb-4"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
        />

        <label className="field-label" htmlFor="password">
          Password
        </label>
        <input
          id="password"
          type="password"
          autoComplete="current-password"
          required
          className="field mb-5"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
        />

        <button className="btn w-full" disabled={busy || !email || !password}>
          <ShieldCheck size={13} /> {busy ? "Signing in…" : "Sign in"}
        </button>

        <p className="mt-6 text-[11px] leading-relaxed text-[var(--color-faint)]">
          Self-hosted. Scans, findings and credentials stay on this instance.
        </p>
      </form>
    </div>
  );
}

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [ready, setReady] = useState(false);

  const load = () => {
    fetchMe()
      .then(setMe)
      .catch(() => setMe(null))
      .finally(() => setReady(true));
  };

  useEffect(() => {
    load();
  }, []);

  if (!ready) return <Splash />;
  if (!me) return <Login onSignedIn={load} />;

  const path = window.location.pathname;
  if (path === "/settings") return <Settings me={me} />;
  if (path === "/admin") return <Admin me={me} />;
  if (path === "/scan") return <Scan me={me} />;
  const match = /^\/runs\/([A-Za-z0-9]+)/.exec(path);
  if (match) return <RunPage me={me} runId={match[1]} />;
  return <Dashboard me={me} />;
}
