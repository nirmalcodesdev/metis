import { useEffect, useState } from "react";
import { ArrowLeft, Play, ShieldCheck } from "lucide-react";
import {
  fetchEngagements,
  fetchProfiles,
  startRun,
  type Engagement,
  type Me,
  type Profile,
} from "../api";

/**
 * Starting a scan is a decision, not a sidebar widget: it gets its own page so
 * the target, scope and budget are read before anything is launched.
 */
export default function Scan({ me }: { me: Me }) {
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState("deep");
  const [budget, setBudget] = useState("");
  const [instruction, setInstruction] = useState("");
  const [engagementId, setEngagementId] = useState("");
  const [profileId, setProfileId] = useState("");
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const requested = new URLSearchParams(window.location.search).get("engagement");
    if (requested) setEngagementId(requested);
    fetchEngagements()
      .then(setEngagements)
      .catch(() => setEngagements([]));
    fetchProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
  }, []);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const run = await startRun(me.csrf, {
        target: target.trim(),
        instruction,
        mode,
        budget,
        engagementId: engagementId || undefined,
        llmProfileId: profileId || undefined,
      });
      window.location.href = `/runs/${run.id}`;
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not start the scan.");
      setBusy(false);
    }
  };

  const llmProfiles = profiles.filter((profile) => profile.kind === "llm");

  return (
    <div className="min-h-screen">
      <header className="flex h-12 items-center gap-2.5 border-b border-[var(--color-line)] bg-[var(--color-panel)]/50 px-3 sm:px-4">
        <a
          href="/"
          className="grid h-7 w-7 place-items-center rounded-md text-[var(--color-muted)] hover:bg-white/5 hover:text-white"
          aria-label="Back to dashboard"
        >
          <ArrowLeft size={15} />
        </a>
        <h1 className="text-[13px] font-medium">New scan</h1>
      </header>

      <div className="mx-auto w-full max-w-[640px] px-4 py-8 sm:px-6">
        <p className="mb-6 flex items-start gap-2 text-[12.5px] leading-relaxed text-[var(--color-muted)]">
          <ShieldCheck size={14} className="mt-0.5 shrink-0 text-emerald-400" />
          Only scan targets you are authorised to test. One scan runs one worker and one sandbox.
        </p>

        <form onSubmit={submit} className="space-y-5">
          {error && (
            <p
              role="alert"
              className="rounded-md border border-red-500/20 bg-red-500/5 px-3 py-2 text-[12.5px] text-red-300"
            >
              {error}
            </p>
          )}

          <div>
            <label className="field-label" htmlFor="target">
              Target
            </label>
            <input
              id="target"
              className="field font-mono text-[13px]"
              placeholder="https://example.com or ./path"
              required
              autoFocus
              value={target}
              onChange={(event) => setTarget(event.target.value)}
            />
            <p className="mt-1 text-[11px] text-[var(--color-faint)]">
              A URL, a domain, an IP, or a local path for a code review.
            </p>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="field-label" htmlFor="mode">
                Mode
              </label>
              <select
                id="mode"
                className="field text-[13px]"
                value={mode}
                onChange={(event) => setMode(event.target.value)}
              >
                <option value="quick">Quick — surface checks</option>
                <option value="standard">Standard</option>
                <option value="deep">Deep — full agent graph</option>
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="budget">
                Budget (USD)
              </label>
              <input
                id="budget"
                className="field font-mono text-[13px]"
                inputMode="decimal"
                placeholder="10"
                value={budget}
                onChange={(event) => setBudget(event.target.value)}
              />
              <p className="mt-1 text-[11px] text-[var(--color-faint)]">Hard ceiling.</p>
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="field-label" htmlFor="engagement">
                Engagement
              </label>
              <select
                id="engagement"
                className="field text-[13px]"
                value={engagementId}
                onChange={(event) => setEngagementId(event.target.value)}
              >
                <option value="">Unassigned</option>
                {engagements
                  .filter((engagement) => engagement.status === "active")
                  .map((engagement) => (
                    <option key={engagement.id} value={engagement.id}>
                      {engagement.name}
                    </option>
                  ))}
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="profile">
                LLM profile
              </label>
              <select
                id="profile"
                className="field text-[13px]"
                value={profileId}
                onChange={(event) => setProfileId(event.target.value)}
                disabled={llmProfiles.length === 0}
              >
                <option value="">
                  {llmProfiles.length === 0 ? "Using the instance environment" : "Default profile"}
                </option>
                {llmProfiles.map((profile) => (
                  <option key={profile.id} value={profile.id}>
                    {profile.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label className="field-label" htmlFor="instruction">
              Instructions <span className="text-[var(--color-faint)]">optional</span>
            </label>
            <textarea
              id="instruction"
              className="field min-h-[96px] resize-y text-[13px]"
              placeholder="Scope, credentials, or focus areas."
              value={instruction}
              onChange={(event) => setInstruction(event.target.value)}
            />
          </div>

          <div className="flex items-center gap-3 pt-1">
            <button className="btn !px-4" disabled={busy || !target.trim()}>
              <Play size={13} /> {busy ? "Starting…" : "Start scan"}
            </button>
            <a href="/" className="text-[12px] text-[var(--color-muted)] hover:text-white">
              Cancel
            </a>
          </div>
        </form>
      </div>
    </div>
  );
}
