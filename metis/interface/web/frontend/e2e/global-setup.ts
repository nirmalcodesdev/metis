import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createConnection } from "node:net";
import { mkdirSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..", "..", "..", "..", "..");
const DATA_DIR = join(ROOT, ".zwork", "e2e");
const PORT = Number(process.env.METIS_E2E_PORT ?? 8899);
const BASE = process.env.METIS_E2E_URL ?? `http://127.0.0.1:${PORT}`;
const PY = process.env.METIS_E2E_PY ?? "uv";

/** Stub worker: keeps runs "running" without spawning a real scan per spec. */
const STUB_WORKER = join(HERE, "stub-worker.py");
const WORKER_COMMAND =
  PY === "uv" ? `uv run --no-sync python "${STUB_WORKER}"` : `"${PY}" "${STUB_WORKER}"`;
const EMAIL = "owner@e2e.local";
const PASSWORD = "metis-e2e-console-2026";

export const credentials = { email: EMAIL, password: PASSWORD };

function metis(args: string[]) {
  // --no-sync: the gate must not reinstall the package, which fails while a
  // console is running and holds metis.exe open on Windows.
  return [PY, "run", "--no-sync", "metis", ...args];
}

async function assertPortFree(port: number) {
  const taken = await new Promise<boolean>((done) => {
    const socket = createConnection({ host: "127.0.0.1", port });
    socket.once("connect", () => {
      socket.destroy();
      done(true);
    });
    socket.once("error", () => done(false));
    socket.setTimeout(1000, () => {
      socket.destroy();
      done(false);
    });
  });
  if (taken) {
    throw new Error(
      `port ${port} is already in use — a console from an earlier run is still bound. ` +
        `Kill it (netstat -ano | findstr :${port}) or set METIS_E2E_PORT.`
    );
  }
}

async function waitForHealth(timeoutMs: number) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`${BASE}/api/health`);
      if (response.ok) return;
    } catch {
      /* not up yet */
    }
    await new Promise((done) => setTimeout(done, 250));
  }
  throw new Error(`console did not become healthy at ${BASE}`);
}

export default async function globalSetup() {
  rmSync(DATA_DIR, { recursive: true, force: true });
  mkdirSync(DATA_DIR, { recursive: true });
  if (!process.env.METIS_E2E_URL) await assertPortFree(PORT);

  const [initCmd, ...initArgs] = metis([
    "web",
    "init",
    "--data-dir",
    DATA_DIR,
    "--email",
    EMAIL,
    "--password-stdin",
  ]);
  const init = spawnSync(initCmd, initArgs, {
    cwd: ROOT,
    input: `${PASSWORD}\n`,
    encoding: "utf8",
  });
  if (init.status !== 0) {
    throw new Error(`metis web init failed (${init.status}): ${init.stderr || init.stdout}`);
  }

  const [serveCmd, ...serveArgs] = metis([
    "web",
    "--data-dir",
    DATA_DIR,
    "--host",
    "127.0.0.1",
    "--port",
    String(PORT),
    "--max-concurrent",
    // Every spec starts its own run, and without Docker a worker stays in its
    // 60 s ready window before failing. Capacity is not under test here.
    "16",
  ]);
  const server: ChildProcess = spawn(serveCmd, serveArgs, {
    cwd: ROOT,
    stdio: "ignore",
    env: {
      ...process.env,
      PYTHONUNBUFFERED: "1",
      METIS_MUTATION_LIMIT: "2000",
      METIS_WEB_WORKER_COMMAND: WORKER_COMMAND,
    },
  });
  server.unref();

  await waitForHealth(90_000);

  return async () => {
    if (process.platform === "win32" && server.pid) {
      spawnSync("taskkill", ["/pid", String(server.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      server.kill("SIGTERM");
    }
    await new Promise((done) => setTimeout(done, 500));
  };
}
