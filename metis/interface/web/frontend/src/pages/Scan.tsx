import { useEffect, useMemo, useState } from "react";
import { Activity, Archive, ArchiveRestore, ChevronDown, FolderPlus, Plus, ShieldAlert } from "lucide-react";
import {
  createEngagement,
  fetchEngagements,
  fetchFindings,
  fetchProfiles,
  fetchRuns,
  startRun,
  updateEngagement,
  type Engagement,
  type FindingsPayload,
  type Me,
  type Profile,
  type Run,
} from "../api";
import { Shell } from "../shell/Shell";
import { Dialog } from "../ui/Dialog";
import { Select } from "../ui/Select";
import { EmptyState, SEVERITIES, SectionHeader, SeverityChip, StatusChip } from "../ui/kit";
import { ago, plural } from "../lib/format";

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

/** One textarea, one target per line — the format the engine's --target-list uses. */
function lines(value: string): string[] {
  return value
    .split("\n")
    .map((item) => item.trim())
    .filter(Boolean);
}

function LaunchDialog({
  open,
  onClose,
  me,
  engagements,
  profiles,
  initialEngagement,
}: {
  open: boolean;
  onClose: () => void;
  me: Me;
  engagements: Engagement[];
  profiles: Profile[];
  initialEngagement: string;
}) {
  const [engagementId, setEngagementId] = useState(initialEngagement);
  const [targets, setTargets] = useState("");
  const [outOfScope, setOutOfScope] = useState("");
  const [duration, setDuration] = useState("2h");
  const [mode, setMode] = useState("deep");
  const [instructions, setInstructions] = useState("");
  const [profileId, setProfileId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) setEngagementId(initialEngagement);
  }, [open, initialEngagement]);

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
        engagementId: engagementId || undefined,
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
          <button
            type="submit"
            form="launch-scan"
            className="btn"
            disabled={busy || parsed.length === 0}
          >
            <Activity size={13} /> {busy ? "Starting…" : "Start scan"}
          </button>
        </>
      }
    >
      <form id="launch-scan" onSubmit={submit} className="space-y-4">
        {error && (
          <p role="alert" className="rounded-md border border-red-500/25 bg-red-500/[0.06] px-3 py-2 text-[12px] text-red-200">
            {error}
          </p>
        )}

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="field-label" htmlFor="launch-engagement">
              Engagement
            </label>
            <Select
              label="Engagement"
              value={engagementId}
              onChange={setEngagementId}
              options={[
                { value: "", label: "No engagement" },
                ...engagements
                  .filter((engagement) => engagement.status === "active")
                  .map((engagement) => ({
                    value: engagement.id,
                    label: engagement.name,
                    hint: engagement.client || undefined,
                  })),
              ]}
            />
          </div>
          <div>
            <span className="field-label">Duration</span>
            <Select
              label="Duration"
              value={duration}
              onChange={setDuration}
              options={DURATIONS}
            />
            <p className="field-hint">The agent keeps working until this window closes.</p>
          </div>
        </div>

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
          <p className="field-hint">
            The agent is told explicitly not to test, touch or enumerate these.
          </p>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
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
                {
                  value: "",
                  label: llmProfiles.length === 0 ? "Instance default" : "Profile default",
                },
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

function NewEngagementDialog({
  open,
  onClose,
  me,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  me: Me;
  onCreated: () => void;
}) {
  const [name, setName] = useState("");
  const [client, setClient] = useState("");
  const [scope, setScope] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await createEngagement(me.csrf, { name, client, scope });
      setName("");
      setClient("");
      setScope("");
      onCreated();
      onClose();
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not create the engagement.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="New engagement"
      description="An engagement groups scans for one client or target. Findings roll up per engagement."
      footer={
        <>
          <button type="button" className="btn btn-quiet" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="new-engagement" className="btn" disabled={busy || !name.trim()}>
            {busy ? "Creating…" : "Create"}
          </button>
        </>
      }
    >
      <form id="new-engagement" onSubmit={submit} className="space-y-4">
        {error && (
          <p role="alert" className="rounded-md border border-red-500/25 bg-red-500/[0.06] px-3 py-2 text-[12px] text-red-200">
            {error}
          </p>
        )}
        <div>
          <label className="field-label" htmlFor="engagement-name">
            Engagement name
          </label>
          <input
            id="engagement-name"
            className="field"
            value={name}
            onChange={(event) => setName(event.target.value)}
            required
            autoFocus
          />
        </div>
        <div>
          <label className="field-label" htmlFor="engagement-client">
            Client
          </label>
          <input
            id="engagement-client"
            className="field"
            value={client}
            onChange={(event) => setClient(event.target.value)}
          />
        </div>
        <div>
          <label className="field-label" htmlFor="engagement-scope">
            Scope notes
          </label>
          <textarea
            id="engagement-scope"
            className="field min-h-[64px] resize-y text-[12.5px]"
            value={scope}
            onChange={(event) => setScope(event.target.value)}
            placeholder="What is authorised, what is not."
          />
        </div>
      </form>
    </Dialog>
  );
}

export default function Scan({ me }: { me: Me }) {
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [runs, setRuns] = useState<Run[]>([]);
  const [findings, setFindings] = useState<FindingsPayload | null>(null);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [launch, setLaunch] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [archived, setArchived] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = async () => {
    try {
      const [loadedEngagements, loadedRuns, loadedFindings, loadedProfiles] = await Promise.all([
        fetchEngagements(),
        fetchRuns(),
        fetchFindings(null),
        fetchProfiles(),
      ]);
      setEngagements(loadedEngagements);
      setRuns(loadedRuns);
      setFindings(loadedFindings);
      setProfiles(loadedProfiles);
      setError(null);
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not load engagements.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void refresh();
  }, []);

  const findingsByEngagement = useMemo(() => {
    const runToEngagement = new Map(runs.map((run) => [run.id, run.engagement_id ?? ""]));
    const counts = new Map<string, Record<string, number>>();
    for (const finding of findings?.findings ?? []) {
      const engagementId = runToEngagement.get(finding.run_id) ?? "";
      const bucket = counts.get(engagementId) ?? {};
      bucket[finding.severity] = (bucket[finding.severity] ?? 0) + 1;
      counts.set(engagementId, bucket);
    }
    return counts;
  }, [runs, findings]);

  const latestRun = useMemo(() => {
    const map = new Map<string, Run>();
    for (const run of runs) {
      const key = run.engagement_id ?? "";
      const current = map.get(key);
      if (!current || run.created_at > current.created_at) map.set(key, run);
    }
    return map;
  }, [runs]);

  const visible = engagements.filter((engagement) =>
    archived ? engagement.status === "archived" : engagement.status === "active"
  );

  const toggleStatus = async (engagement: Engagement) => {
    try {
      await updateEngagement(me.csrf, engagement.id, {
        status: engagement.status === "active" ? "archived" : "active",
      });
      await refresh();
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : "Could not update the engagement.");
    }
  };
  const initial = new URLSearchParams(window.location.search).get("engagement") ?? "";

  return (
    <Shell
      me={me}
      active="scan"
      title="Scan"
      subtitle="Engagements, their findings, and the launch dialog."
      actions={
        <>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => setCreating(true)}
            aria-label="New engagement"
          >
            <FolderPlus size={13} />
            <span className="hidden sm:inline">New engagement</span>
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => setLaunch(initial)}
            aria-label="Start scan"
          >
            <Activity size={13} />
            <span className="hidden sm:inline">Start scan</span>
          </button>
        </>
      }
    >
      <div className="mx-auto w-full max-w-[1180px] space-y-5 px-4 py-5 sm:px-6">
        {error && (
          <p role="alert" className="rounded-lg border border-red-500/25 bg-red-500/[0.06] px-3 py-2 text-[12.5px] text-red-200">
            {error}
          </p>
        )}

        <SectionHeader
          title={archived ? "Archived engagements" : "Active engagements"}
          hint="Each card rolls up its own runs and validated findings."
          actions={
            <button
              type="button"
              onClick={() => setArchived((value) => !value)}
              className="flex items-center gap-1 text-[11.5px] text-[var(--color-muted)] hover:text-[var(--color-ink)]"
            >
              {archived ? "Active" : "Archived"}
              <ChevronDown
                size={12}
                aria-hidden
                className={`transition-transform duration-150 ${archived ? "rotate-180" : ""}`}
              />
            </button>
          }
        />

        {loading && engagements.length === 0 ? (
          <div className="panel">
            <EmptyState title="Loading engagements…" />
          </div>
        ) : visible.length === 0 ? (
          <div className="panel">
            <EmptyState
              icon={<FolderPlus size={18} />}
              title={archived ? "Nothing archived" : "No engagements yet"}
              hint="Create one to group scans by client, then launch a scan against it."
              action={
                <button type="button" className="btn btn-ghost !min-h-8 text-[12px]" onClick={() => setCreating(true)}>
                  <Plus size={12} /> New engagement
                </button>
              }
            />
          </div>
        ) : (
          <div className="grid gap-3 xl:grid-cols-2">
            {visible.map((engagement) => {
              const counts = findingsByEngagement.get(engagement.id) ?? {};
              const latest = latestRun.get(engagement.id);
              const total = SEVERITIES.reduce((sum, severity) => sum + (counts[severity] ?? 0), 0);
              return (
                <article key={engagement.id} className="panel flex flex-col gap-3 p-4">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <h3 className="truncate text-[13.5px] font-medium tracking-[-0.01em]">
                        {engagement.name}
                      </h3>
                      <p className="mt-0.5 truncate text-[11.5px] text-[var(--color-faint)]">
                        {engagement.client || "No client"} · {plural(engagement.run_count, "run")}
                        {latest ? ` · last ${ago(latest.created_at)} ago` : ""}
                      </p>
                    </div>
                    <StatusChip status={engagement.status} />
                  </div>

                  {engagement.scope && (
                    <p className="line-clamp-2 text-[12px] leading-relaxed text-[var(--color-muted)]">
                      {engagement.scope}
                    </p>
                  )}

                  <div className="flex flex-wrap items-center gap-1.5">
                    {total === 0 ? (
                      <span className="inline-flex items-center gap-1 text-[11px] text-[var(--color-faint)]">
                        <ShieldAlert size={11} aria-hidden /> no findings yet
                      </span>
                    ) : (
                      SEVERITIES.filter((severity) => counts[severity]).map((severity) => (
                        <SeverityChip key={severity} severity={severity} count={counts[severity]} />
                      ))
                    )}
                  </div>

                  <div className="mt-auto flex items-center justify-between gap-2 border-t border-[var(--color-line)] pt-3">
                    <a
                      href={`/?engagement=${engagement.id}`}
                      className="text-[11.5px] text-[var(--color-muted)] hover:text-[var(--color-ink)]"
                    >
                      Open runs →
                    </a>
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        className="grid h-7 w-7 place-items-center rounded-md text-[var(--color-faint)] transition-colors duration-120 hover:bg-[var(--color-raised)] hover:text-[var(--color-ink)]"
                        aria-label={
                          engagement.status === "active"
                            ? `Archive ${engagement.name}`
                            : `Restore ${engagement.name}`
                        }
                        title={
                          engagement.status === "active"
                            ? "Archive this engagement"
                            : "Restore to active"
                        }
                        onClick={() => void toggleStatus(engagement)}
                      >
                        {engagement.status === "active" ? (
                          <Archive size={13} />
                        ) : (
                          <ArchiveRestore size={13} />
                        )}
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost !min-h-7 !px-2.5 text-[12px]"
                        onClick={() => setLaunch(engagement.id)}
                      >
                        <Activity size={12} /> Start scan
                      </button>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </div>

      <LaunchDialog
        open={launch !== null}
        onClose={() => setLaunch(null)}
        me={me}
        engagements={engagements}
        profiles={profiles}
        initialEngagement={launch ?? ""}
      />
      <NewEngagementDialog
        open={creating}
        onClose={() => setCreating(false)}
        me={me}
        onCreated={() => void refresh()}
      />
    </Shell>
  );
}
