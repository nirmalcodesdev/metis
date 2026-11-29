import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

/**
 * WCAG 2.2 AA is a stated bar, so it gets a gate rather than a review note.
 * Only serious and critical violations fail: a contrast nit on a decorative
 * border should not block a deploy, but a missing label or a duplicate id must.
 */
async function audit(page: Page) {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  return results.violations.filter(
    (violation) => violation.impact === "serious" || violation.impact === "critical"
  );
}

function describeViolations(violations: { id: string; help: string; nodes: unknown[] }[]) {
  return violations
    .map((violation) => `${violation.id}: ${violation.help} (${violation.nodes.length} nodes)`)
    .join("\n");
}

test("login page has no serious accessibility violations", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  const violations = await audit(page);
  expect(describeViolations(violations)).toBe("");
});

test("runs dashboard has no serious accessibility violations", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Email").fill("owner@e2e.local");
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Runs" })).toBeVisible();

  const violations = await audit(page);
  expect(describeViolations(violations)).toBe("");
});

test("the chat console has no serious accessibility violations", async ({ page }) => {
  const target = `https://a11y-${Date.now()}.example.com`;
  await page.goto("/");
  await page.getByLabel("Email").fill("owner@e2e.local");
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByLabel("Target").fill(target);
  await page.getByRole("button", { name: "Start scan" }).click();
  await page.getByRole("link", { name: target }).click();

  const violations = await audit(page);
  expect(describeViolations(violations)).toBe("");
});

test("settings and team pages have no serious accessibility violations", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Email").fill("owner@e2e.local");
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  // Navigating away before the login POST lands cancels it and leaves us on
  // the sign-in page, which is what happened the first time this was written.
  await expect(page.getByRole("heading", { name: "Runs" })).toBeVisible();

  await page.goto("/settings");
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  expect(describeViolations(await audit(page))).toBe("");

  await page.goto("/admin");
  await expect(page.getByRole("heading", { name: "Team" })).toBeVisible();
  expect(describeViolations(await audit(page))).toBe("");
});
