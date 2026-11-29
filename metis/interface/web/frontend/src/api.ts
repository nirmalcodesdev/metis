export interface Me {
  id: string;
  email: string;
  display_name: string;
  role: string;
  csrf: string;
}

export interface Agent {
  id: string;
  name?: string;
  parent_id?: string | null;
  status?: string;
}

export interface RunEvent {
  id: string;
  type?: string;
  agent_id?: string;
  content?: string;
  message?: string;
  text?: string;
  data?: unknown;
}

export interface Engagement {
  id: string;
  name: string;
  client: string;
  scope: string;
  status: "active" | "archived";
  created_at: string;
  updated_at: string;
  run_count: number;
  members?: string[];
}

export interface Finding {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  endpoint: string;
  agent_id: string | null;
  run_id: string;
  run_target: string;
}

export interface FindingsPayload {
  findings: Finding[];
  counts: Record<Finding["severity"], number>;
  runs: { id: string; target: string; status: string; count: number }[];
}

export type ProfileKind = "llm" | "proxy" | "mailbox";

export interface Profile {
  id: string;
  kind: ProfileKind;
  name: string;
  is_default: boolean;
  created_at: string;
  updated_at: string;
  fields: Record<string, string>;
}

export interface Run {
  id: string;
  target: string;
  status: string;
  mode: string;
  budget: number | null;
  created_at: string;
  scan_state?: string | null;
  usage?: { cost?: number };
  error?: string | null;
  agents?: Agent[];
  vulnerabilities?: { id: string; agent_id?: string; severity?: string; title?: string }[];
  engagement_id?: string | null;
  duration?: string | null;
  targets?: string[];
  instruction?: string;
  state?: Record<string, unknown>;
}

export type RawEvent = RunEvent;

async function json<T>(response: Response): Promise<T> {
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`;
    try {
      const body = (await response.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      /* keep the status line */
    }
    throw new Error(message);
  }
  return (await response.json()) as T;
}

export async function fetchMe(): Promise<Me | null> {
  const response = await fetch("/api/me", { credentials: "include" });
  if (response.status === 401) return null;
  return json<Me>(response);
}

export async function signIn(email: string, password: string): Promise<void> {
  const csrfResponse = await fetch("/api/csrf", { credentials: "include" });
  const { csrf } = await json<{ csrf: string }>(csrfResponse);
  const body = new URLSearchParams({ email, password, csrf });
  const response = await fetch("/login", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!response.ok) throw new Error("Email or password is incorrect.");
}

export async function signOut(csrf: string): Promise<void> {
  await fetch("/logout", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ csrf }),
  });
}

export async function fetchRuns(): Promise<Run[]> {
  const payload = await json<{ runs: Run[] }>(
    await fetch("/api/runs", { credentials: "include" })
  );
  return payload.runs;
}

export async function fetchRun(id: string): Promise<Run> {
  return json<Run>(await fetch(`/api/runs/${id}`, { credentials: "include" }));
}

export interface RunEventsPage {
  events: RawEvent[];
  before: number;
  total: number;
}

/** Older transcript events for one run; ``before`` is the oldest loaded seq. */
export async function fetchRunEvents(
  id: string,
  before: number,
  limit = 200
): Promise<RunEventsPage> {
  return json<RunEventsPage>(
    await fetch(`/api/runs/${id}/events?before=${before}&limit=${limit}`, {
      credentials: "include",
    })
  );
}

export async function sendCommand(
  csrf: string,
  id: string,
  type: string,
  payload: Record<string, unknown>
): Promise<void> {
  await json(
    await fetch(`/api/runs/${id}/command`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({ type, payload }),
    })
  );
}

export async function stopRun(csrf: string, id: string): Promise<void> {
  await json(
    await fetch(`/api/runs/${id}/stop`, {
      method: "POST",
      credentials: "include",
      headers: { "X-CSRF-Token": csrf },
    })
  );
}

export async function fetchBrowserUrl(
  runId: string
): Promise<{ url: string | null; error?: string }> {
  const response = await fetch(`/api/runs/${runId}/browser`, { credentials: "include" });
  if (response.ok) return (await response.json()) as { url: string | null };
  if (response.status === 409) return { url: null, error: "no desktop yet" };
  throw new Error(`browser handoff failed (${response.status})`);
}

export async function deleteRun(csrf: string, id: string): Promise<void> {
  await json(
    await fetch(`/api/runs/${id}/delete`, {
      method: "POST",
      credentials: "include",
      headers: { "X-CSRF-Token": csrf },
    })
  );
}

export interface Account {
  id: string;
  email: string;
  display_name: string;
  role: string;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface AuditEntry {
  at: string;
  actor: string | null;
  action: string;
  object_type: string | null;
  object_id: string | null;
  ip: string | null;
  outcome: string;
  detail: string | null;
}

export async function fetchAccounts(): Promise<Account[]> {
  const payload = await json<{ users: Account[] }>(
    await fetch("/api/users", { credentials: "include" })
  );
  return payload.users;
}

export async function createAccount(
  csrf: string,
  input: { email: string; role: string; display_name: string }
): Promise<{ id: string; email: string; role: string; password: string }> {
  return json(
    await fetch("/api/users", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(input),
    })
  );
}

export async function updateAccount(
  csrf: string,
  id: string,
  input: { role?: string; is_active?: boolean }
): Promise<void> {
  await json(
    await fetch(`/api/users/${id}/update`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(input),
    })
  );
}

export async function resetAccountPassword(
  csrf: string,
  id: string
): Promise<{ password: string }> {
  return json(
    await fetch(`/api/users/${id}/password`, {
      method: "POST",
      credentials: "include",
      headers: { "X-CSRF-Token": csrf },
    })
  );
}

export async function fetchAudit(limit = 100): Promise<AuditEntry[]> {
  const payload = await json<{ entries: AuditEntry[] }>(
    await fetch(`/api/audit?limit=${limit}`, { credentials: "include" })
  );
  return payload.entries;
}

export interface SettingsPayload {
  retention_days: number | null;
}

export async function fetchSettings(): Promise<SettingsPayload> {
  return json<SettingsPayload>(await fetch("/api/settings", { credentials: "include" }));
}

export async function saveSettings(
  csrf: string,
  retentionDays: number | null
): Promise<SettingsPayload> {
  return json<SettingsPayload>(
    await fetch("/api/settings", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({ retention_days: retentionDays }),
    })
  );
}

export async function purgeRuns(
  csrf: string
): Promise<{ removed: string[]; days?: number; message?: string }> {
  return json(
    await fetch("/api/maintenance/purge", {
      method: "POST",
      credentials: "include",
      headers: { "X-CSRF-Token": csrf },
    })
  );
}

export interface BuildInfo {
  version: string;
  commit: string | null;
  code_mtime: number | null;
  started_at: number;
  uptime_seconds: number;
  stale_seconds?: number;
}

export async function fetchHealth(): Promise<{
  status: string;
  schema: number;
  build: BuildInfo;
}> {
  return json(
    await fetch("/api/health", { credentials: "include" })
  );
}

export async function fetchProfiles(): Promise<Profile[]> {
  const payload = await json<{ profiles: Profile[]; kinds: ProfileKind[] }>(
    await fetch("/api/profiles", { credentials: "include" })
  );
  return payload.profiles;
}

export async function createProfile(
  csrf: string,
  input: { kind: ProfileKind; name: string; fields: Record<string, string>; is_default: boolean }
): Promise<Profile> {
  return json<Profile>(
    await fetch("/api/profiles", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(input),
    })
  );
}

export async function updateProfile(
  csrf: string,
  id: string,
  input: { name?: string; fields?: Record<string, string>; is_default?: boolean }
): Promise<Profile> {
  return json<Profile>(
    await fetch(`/api/profiles/${id}/update`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(input),
    })
  );
}

export interface EnvEntry {
  name: string;
  source: "profile" | "gateway" | "unset";
  secret: boolean;
  preview: string;
}

export async function fetchEnv(): Promise<EnvEntry[]> {
  const payload = await json<{ entries: EnvEntry[] }>(
    await fetch("/api/env", { credentials: "include" })
  );
  return payload.entries;
}

export async function testProfile(
  csrf: string,
  id: string
): Promise<{ ok: boolean; detail: string }> {
  return json<{ ok: boolean; detail: string }>(
    await fetch(`/api/profiles/${id}/test`, {
      method: "POST",
      credentials: "include",
      headers: { "X-CSRF-Token": csrf },
    })
  );
}

export async function deleteProfile(csrf: string, id: string): Promise<void> {
  await json(
    await fetch(`/api/profiles/${id}/delete`, {
      method: "POST",
      credentials: "include",
      headers: { "X-CSRF-Token": csrf },
    })
  );
}

export async function fetchFindings(engagementId?: string | null): Promise<FindingsPayload> {
  const query = engagementId ? `?engagement_id=${encodeURIComponent(engagementId)}` : "";
  return json<FindingsPayload>(
    await fetch(`/api/findings${query}`, { credentials: "include" })
  );
}

export async function fetchEngagements(): Promise<Engagement[]> {
  const payload = await json<{ engagements: Engagement[] }>(
    await fetch("/api/engagements", { credentials: "include" })
  );
  return payload.engagements;
}

export async function createEngagement(
  csrf: string,
  input: { name: string; client: string; scope: string }
): Promise<Engagement> {
  return json<Engagement>(
    await fetch("/api/engagements", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(input),
    })
  );
}

export async function updateEngagement(
  csrf: string,
  id: string,
  input: Partial<Pick<Engagement, "name" | "client" | "scope" | "status">>
): Promise<Engagement> {
  return json<Engagement>(
    await fetch(`/api/engagements/${id}/update`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(input),
    })
  );
}

export async function setEngagementMember(
  csrf: string,
  engagementId: string,
  userId: string,
  add: boolean
): Promise<string[]> {
  const payload = await json<{ members: string[] }>(
    await fetch(`/api/engagements/${engagementId}/${add ? "add_member" : "remove_member"}`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({ user_id: userId }),
    })
  );
  return payload.members;
}

export async function deleteEngagement(csrf: string, id: string): Promise<void> {
  await json(
    await fetch(`/api/engagements/${id}/delete`, {
      method: "POST",
      credentials: "include",
      headers: { "X-CSRF-Token": csrf },
    })
  );
}

export async function startRun(
  csrf: string,
  input: {
    targets: string[];
    outOfScope: string[];
    duration: string | null;
    instruction: string;
    mode: string;
    engagementId?: string;
    llmProfileId?: string;
  }
): Promise<Run> {
  return json<Run>(
    await fetch("/api/runs", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({
        targets: input.targets,
        out_of_scope: input.outOfScope,
        duration: input.duration,
        instruction: input.instruction,
        mode: input.mode,
        engagement_id: input.engagementId || null,
        llm_profile_id: input.llmProfileId || null,
      }),
    })
  );
}
