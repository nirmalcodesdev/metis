import { expect, test, type Page } from "@playwright/test";

import { signIn } from "./helpers";

/**
 * The agent rail is a real tree, not a flat list: the worker reports a parent
 * for every agent, and a subagent may spawn workers of its own. These specs
 * stub the run endpoints so the hierarchy (root → child → grandchild) is
 * deterministic and testable without a live LLM scan.
 */

const now = Date.now();
const at = (secondsAgo: number) => new Date(now - secondsAgo * 1000).toISOString();

function fixture(id: string) {
  return {
    id,
    target: "https://nested.example.com",
    status: "running",
    mode: "deep",
    budget: null,
    created_at: at(120),
    duration: "2h",
    usage: {
      cost: 0.42,
      requests: 218,
      input_tokens: 23921983,
      output_tokens: 107871,
      total_tokens: 24029854,
    },
    vulnerabilities: [],
    agents: [
      { id: "root", name: "coordinator", parent_id: null, status: "running", created_at: at(118), updated_at: at(2) },
      { id: "web", name: "web-app", parent_id: "root", status: "running", created_at: at(100), updated_at: at(4) },
      { id: "sqli", name: "sqlmap-worker", parent_id: "web", status: "waiting", created_at: at(70), updated_at: at(6) },
      { id: "api", name: "api-tester", parent_id: "root", status: "completed", created_at: at(90), updated_at: at(30) },
    ],
  };
}

async function stubRun(page: Page, id: string, delayMs = 0) {
  await page.route(new RegExp(`/api/runs/${id}(/.*)?$`), async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/command") || path.endsWith("/stop")) {
      return route.fulfill({ json: { ok: true } });
    }
    if (path.endsWith("/stream")) {
      return route.fulfill({ status: 200, contentType: "text/event-stream", body: "" });
    }
    if (path.endsWith("/events")) {
      return route.fulfill({ json: { events: [], before: 0, total: 0 } });
    }
    if (path.endsWith(`/api/runs/${id}`)) {
      if (delayMs) await new Promise((resolve) => setTimeout(resolve, delayMs));
      return route.fulfill({ json: fixture(id) });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
}

/** A run whose worker reports root as `waiting` once a message is sent. */
async function stubResume(page: Page, id: string) {
  let resumed = false;
  const base = fixture(id);
  const withRoot = (status: string) => ({
    ...base,
    agents: base.agents.map((agent) => (agent.id === "root" ? { ...agent, status } : agent)),
  });
  await page.route(new RegExp(`/api/runs/${id}(/.*)?$`), async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/command") || path.endsWith("/stop")) {
      resumed = true;
      return route.fulfill({ json: { ok: true } });
    }
    if (path.endsWith("/stream")) {
      // EventSource reconnects when the body ends, so every tick re-reads the
      // mutable fixture: after the command the worker reports the agent awake.
      const payload = withRoot(resumed ? "waiting" : "running");
      return route.fulfill({
        status: 200,
        contentType: "text/event-stream",
        body: `event: state\ndata: ${JSON.stringify(payload)}\n\n`,
      });
    }
    if (path.endsWith("/events")) {
      return route.fulfill({ json: { events: [], before: 0, total: 0 } });
    }
    return route.fulfill({ json: withRoot(resumed ? "waiting" : "running") });
  });
}

test("nested agents render as an indented tree rooted at the initial agent", async ({ page }) => {
  await signIn(page);
  await stubRun(page, "demonested");
  await page.goto("/runs/demonested", { waitUntil: "domcontentloaded" });

  // Narrow viewports keep the same tree inside a sheet.
  const narrow = (page.viewportSize()?.width ?? 0) < 768;
  if (narrow) await page.getByRole("button", { name: "Browse agents" }).click();
  const scope = narrow ? page.getByRole("dialog", { name: "Agents" }) : page;
  const tree = scope.getByRole("tree", { name: "Agents" });
  const row = (id: string) => scope.locator(`[data-agent-row="${id}"]`);

  await expect(tree).toBeVisible();
  await expect(scope.getByRole("treeitem")).toHaveCount(4);

  // The requested window is shown and counts down as HH:MM:SS.
  const header = page.locator("header").first();
  await expect(header).toContainText("window 2h");
  await expect(header).toContainText("24M tokens");
  await expect(header).toContainText(/\d{2}:\d{2}:\d{2} left/);

  // The block counter that used to sit beside the agent path is gone.
  await expect(page.getByRole("navigation", { name: "Agent path" })).not.toContainText(
    /\d+ of \d+/
  );

  // The hierarchy is real: root at level 1, a child at 2, a grandchild at 3.
  await expect(row("root")).toHaveAttribute("aria-level", "1");
  await expect(row("web")).toHaveAttribute("aria-level", "2");
  await expect(row("sqli")).toHaveAttribute("aria-level", "3");
  await expect(row("api")).toHaveAttribute("aria-level", "2");

  // Each state carries its own badge: running, waiting and completed differ.
  await expect(row("web")).toHaveAttribute("data-status", "running");
  await expect(row("sqli")).toHaveAttribute("data-status", "waiting");
  await expect(row("api")).toHaveAttribute("data-status", "completed");

  // The root is the default selection; there is no "All agents" pseudo-row.
  await expect(row("root")).toHaveAttribute("aria-selected", "true");
  await expect(row("sqli")).toHaveAttribute("aria-selected", "false");
  await expect(scope.getByText("All agents")).toHaveCount(0);

  // Collapsing the root hides the whole subtree, then restores it.
  await scope.getByRole("button", { name: "Collapse coordinator" }).click();
  await expect(scope.getByRole("treeitem")).toHaveCount(1);
  await scope.getByRole("button", { name: "Expand coordinator" }).click();
  await expect(scope.getByRole("treeitem")).toHaveCount(4);

  // Keyboard: roving focus with arrows, Left collapses the focused parent.
  await row("root").focus();
  await page.keyboard.press("ArrowDown");
  await expect(row("web")).toBeFocused();
  await page.keyboard.press("ArrowRight");
  await expect(row("sqli")).toBeFocused();
  await page.keyboard.press("ArrowLeft");
  await expect(row("web")).toBeFocused();
  // A second Left on the open parent closes it, hiding the grandchild.
  await page.keyboard.press("ArrowLeft");
  await expect(scope.getByRole("treeitem")).toHaveCount(3);

  // Selecting the grandchild updates the breadcrumb path (the sheet closes on
  // narrow viewports, which is why the path — not the row — is asserted after).
  await scope.getByRole("button", { name: "Expand web-app" }).click();
  await row("sqli").click();
  if (!narrow) await expect(row("sqli")).toHaveAttribute("aria-selected", "true");
  const path = page.getByRole("navigation", { name: "Agent path" });
  await expect(path).toContainText("coordinator");
  await expect(path).toContainText("web-app");
  await expect(path).toContainText("sqlmap-worker");
});

test("the composer's red stop is the only stop while an agent works", async ({ page }) => {
  await signIn(page);
  await stubRun(page, "democommand");
  await page.goto("/runs/democommand", { waitUntil: "domcontentloaded" });

  const narrow = (page.viewportSize()?.width ?? 0) < 768;
  const composer = page.locator("footer").filter({ has: page.getByRole("textbox") });
  // While the selected agent works, the primary action is Stop — not a
  // disabled send button plus a second "Stop agent" control.
  await expect(composer.getByRole("button", { name: "Stop coordinator" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Send message" })).toHaveCount(0);
  await expect(page.getByText("Stop agent", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("textbox")).toBeDisabled();

  await composer.getByRole("button", { name: "Stop coordinator" }).click();

  // The stop is reflected immediately: the rail says stopped (wide viewports)
  // and the composer returns to an enabled send button — a stopped agent can
  // still be woken by a message.
  if (!narrow) {
    await expect(
      page.locator('[data-agent-row="root"]').getByTitle("coordinator · stopped")
    ).toBeVisible();
  }
  await expect(page.getByRole("button", { name: "Send message" })).toBeVisible();
  await expect(page.getByRole("textbox")).toBeEnabled();
  await expect(page.getByText(/wakes it again/)).toBeVisible();

  // And the message actually goes out: the stub answers, the draft clears.
  await page.getByRole("textbox").fill("keep going with the API");
  await page.getByRole("textbox").press("Enter");
  await expect(page.getByRole("textbox")).toHaveValue("");
});

test("stopping the run from the header stops every agent", async ({ page }) => {
  await signIn(page);
  await stubRun(page, "demostop");
  await page.goto("/runs/demostop", { waitUntil: "domcontentloaded" });

  const narrow = (page.viewportSize()?.width ?? 0) < 768;
  const treeScope = async () => {
    if (!narrow) return page;
    await page.getByRole("button", { name: "Browse agents" }).click();
    return page.getByRole("dialog", { name: "Agents" });
  };

  const scope = await treeScope();
  await expect(scope.locator('[data-status="running"]')).toHaveCount(2);
  if (narrow) await page.keyboard.press("Escape");

  page.on("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Stop run" }).click();

  // Every *live* agent flips to stopped immediately; the one that already
  // completed keeps its outcome.
  const stopped = await treeScope();
  await expect(stopped.locator('[data-status="stopped"]')).toHaveCount(3);
  await expect(stopped.locator('[data-status="completed"]')).toHaveCount(1);
  await expect(stopped.locator('[data-status="running"]')).toHaveCount(0);
  await expect(stopped.locator('[data-status="waiting"]')).toHaveCount(0);
});

test("stopping the root agent stops its whole subtree", async ({ page }) => {
  await signIn(page);
  await stubRun(page, "demoroot");
  await page.goto("/runs/demoroot", { waitUntil: "domcontentloaded" });

  const narrow = (page.viewportSize()?.width ?? 0) < 768;
  const composer = page.locator("footer").filter({ has: page.getByRole("textbox") });
  await composer.getByRole("button", { name: "Stop coordinator" }).click();

  // cancel_descendants_graceful stops the live subtree; the already-finished
  // sibling keeps its completed badge.
  if (narrow) {
    await page.getByRole("button", { name: "Browse agents" }).click();
    const sheet = page.getByRole("dialog", { name: "Agents" });
    await expect(sheet.locator('[data-status="stopped"]')).toHaveCount(3);
    await expect(sheet.locator('[data-status="completed"]')).toHaveCount(1);
  } else {
    await expect(page.locator('[data-status="stopped"]')).toHaveCount(3);
    await expect(page.locator('[data-status="completed"]')).toHaveCount(1);
  }
});

test("a message resumes a stopped agent in the rail", async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 0) < 768, "rail assertion is desktop-only");
  await signIn(page);
  await stubResume(page, "demoresume");
  await page.goto("/runs/demoresume", { waitUntil: "domcontentloaded" });

  const composer = page.locator("footer").filter({ has: page.getByRole("textbox") });
  await composer.getByRole("button", { name: "Stop coordinator" }).click();
  await expect(page.locator('[data-agent-row="root"]')).toHaveAttribute("data-status", "stopped");

  await page.getByRole("textbox").fill("continue");
  await page.getByRole("textbox").press("Enter");

  // The worker reports the agent awake on the next stream tick. The optimistic
  // stop must yield to the server, or the rail stays frozen on "stopped" and
  // the operator thinks the resume never happened.
  await expect(page.locator('[data-agent-row="root"]')).toHaveAttribute("data-status", "waiting", {
    timeout: 15_000,
  });
  await expect(
    page.locator('[data-agent-row="root"]').getByTitle("coordinator · waiting")
  ).toBeVisible();
});

test("the rail and transcript show a loading state until the run arrives", async ({ page }) => {
  await signIn(page);
  await stubRun(page, "demoloading", 1500);
  await page.goto("/runs/demoloading", { waitUntil: "domcontentloaded" });

  await expect(page.getByRole("status", { name: "Loading transcript" })).toBeVisible();
  await expect(page.getByRole("tree")).toHaveCount(0);
  // Nothing agent-shaped is rendered while the run record is in flight.
  await expect(page.getByText("Agents", { exact: true })).toHaveCount(0);

  const narrow = (page.viewportSize()?.width ?? 0) < 768;
  if (narrow) {
    await expect(page.getByRole("button", { name: "Browse agents" })).toBeVisible({
      timeout: 8000,
    });
  } else {
    await expect(page.getByRole("tree", { name: "Agents" })).toBeVisible({ timeout: 8000 });
  }
  await expect(page.getByRole("status", { name: "Loading transcript" })).toHaveCount(0);
});
