import { useState } from "react";
import { Activity } from "lucide-react";
import { startRun, type Me, type Profile } from "../api";
import { Dialog } from "../ui/Dialog";
import { Select } from "../ui/Select";

const DURATIONS = [
  { value: "", label: "No fixed window" },
  { value: "30m", label: "30 minutes" },
  { value: "1h", label: "1 hour" },
  { value: "2h", label: "2 hours" },
  { value: "4h", label: "4 hours" },
  { value: "8h", label: "8 hours" },
];

const MODES = [
  { value: "quick", label: "Quick", hint: "surface checks" },
  { value: "standard", label: "Standard", hint: "balanced" },
  { value: "deep", label: "Deep", hint: "full agent graph" },
];

function lines(value: string): string[] {
  return value
    .split("\n")
    .map((item) => item.trim())
    .filter(Boolean);
}

/**
 * One dialog, one action: start a scan. Scope, exclusions and the window are
 * composed server-side into the prompt the agent reads.
 */
export function LaunchDialog({
  open,
  onClose,
  me,
  profiles,
}: {
  open: boolean;
  onClose: () => void;
  me: Me;
  profiles: Profile[];
}) {
  const [targets, setTargets] = useState("");
  const [outOfScope, setOutOfScope] = useState("");
  const [duration, setDuration] = useState("2h");
  const [mode, setMode] = useState("deep");
  const [instructions, setInstructions] = useState("");
  const [profileId, setProfileId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const llmProfiles = profiles.filter((profile) => profile.kind === "llm");
  const parsed = lines(targets);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (parsed.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      const run = await startRun(me.csrf, {
        targets: parsed,
        outOfScope: lines(outOfScope),
        duration: duration || null,
        instruction: instructions,
        mode,
        llmProfileId: profileId || undefined,
      });
      window.location.href = `/runs/${run.id}`;
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "The scan did not start.");
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Start a scan"
      description="Only test targets you are authorised to test. One scan runs one worker and one sandbox."
      width="wide"
      footer={
        <>
          <button type="button" className="btn btn-quiet" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="launch-scan" className="btn" disabled={busy || parsed.length === 0}>
            <Activity size={13} /> {busy ? "Starting…" : "Start scan"}
          </button>
        </>
      }
    >
      <form id="launch-scan" onSubmit={submit} className="space-y-4">
        {error && (
          <p
            role="alert"
            className="rounded-md border border-red-500/25 bg-red-500/[0.06] px-3 py-2 text-[12px] text-red-200"
          >
            {error}
          </p>
        )}

        <div>
          <label className="field-label" htmlFor="launch-targets">
            Targets in scope{" "}
            <span className="ml-1.5 normal-case tracking-normal text-[10.5px] text-[var(--color-faint)]">
              one per line
            </span>
          </label>
          <textarea
            id="launch-targets"
            className="field min-h-[76px] resize-y font-mono text-[12px]"
            placeholder={"https://staging.example.com\napi.example.com\n./path/to/repo"}
            autoFocus
            value={targets}
            onChange={(event) => setTargets(event.target.value)}
            required
          />
          <p className="field-hint">URLs, domains, IPs, or local paths for a code review.</p>
        </div>

        <div>
          <label className="field-label" htmlFor="launch-out">
            Out of scope{" "}
            <span className="ml-1.5 normal-case tracking-normal text-[10.5px] text-[var(--color-faint)]">
              optional, one per line
            </span>
          </label>
          <textarea
            id="launch-out"
            className="field min-h-[56px] resize-y font-mono text-[12px]"
            placeholder={"/admin\n203.0.113.0/24\nthird-party.example.com"}
            value={outOfScope}
            onChange={(event) => setOutOfScope(event.target.value)}
          />
          <p className="field-hint">The agent is told explicitly not to test, touch or enumerate these.</p>
        </div>

        <div className="grid gap-4 sm:grid-cols-3">
          <div>
            <span className="field-label">Duration</span>
            <Select label="Duration" value={duration} onChange={setDuration} options={DURATIONS} />
          </div>
          <div>
            <span className="field-label">Depth</span>
            <Select label="Depth" value={mode} onChange={setMode} options={MODES} />
          </div>
          <div>
            <span className="field-label">LLM profile</span>
            <Select
              label="LLM profile"
              value={profileId}
              onChange={setProfileId}
              options={[
                { value: "", label: llmProfiles.length === 0 ? "Instance default" : "Profile default" },
                ...llmProfiles.map((profile) => ({
                  value: profile.id,
                  label: profile.name,
                  hint: profile.is_default ? "default" : undefined,
                })),
              ]}
            />
          </div>
        </div>

        <div>
          <label className="field-label" htmlFor="launch-notes">
            Instructions{" "}
            <span className="ml-1.5 normal-case tracking-normal text-[10.5px] text-[var(--color-faint)]">
              optional
            </span>
          </label>
          <textarea
            id="launch-notes"
            className="field min-h-[64px] resize-y text-[12.5px]"
            placeholder="Credentials handling, focus areas, anything the agent must know."
            value={instructions}
            onChange={(event) => setInstructions(event.target.value)}
          />
          <p className="field-hint">
            Scope, exclusions and duration are composed into the agent's opening prompt.
          </p>
        </div>
      </form>
    </Dialog>
  );
}
