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

export async function startRun(
  csrf: string,
  input: { target: string; instruction: string; mode: string; budget: string }
): Promise<Run> {
  return json<Run>(
    await fetch("/api/runs", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({
        target: input.target,
        instruction: input.instruction,
        mode: input.mode,
        budget: input.budget === "" ? null : Number(input.budget),
      }),
    })
  );
}
