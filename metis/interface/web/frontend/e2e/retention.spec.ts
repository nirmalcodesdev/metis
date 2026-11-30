import { expect, test, type Page } from "@playwright/test";

async function openSettings(page: Page) {
  await page.goto("/");
  await page.getByLabel("Email").fill("owner@e2e.local");
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await page.goto("/settings");
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
}

test("retention saves, survives a reload, and can be cleared", async ({ page }) => {
  await openSettings(page);
  const panel = page.getByRole("region", { name: "Retention" });
  await expect(panel).toBeVisible();

  const input = page.getByLabel("Keep finished runs (days)");
  await expect(input).toBeEnabled();
  await input.fill("30");
  // A controlled input: asserting the value proves React saw the change, so the
  // click cannot race the state update and save the previous value.
  await expect(page.getByLabel("Keep finished runs (days)")).toHaveValue("30");
  await panel.getByRole("button", { name: "Save" }).click();
  await expect(panel.getByRole("status")).toContainText("30 days");

  await page.reload();
  await expect(page.getByLabel("Keep finished runs (days)")).toHaveValue("30");

  // Clearing the field means "keep everything", and disables the purge button.
  await page.getByLabel("Keep finished runs (days)").fill("");
  await panel.getByRole("button", { name: "Save" }).click();
  await expect(panel.getByRole("status")).toContainText("indefinitely");
  await expect(panel.getByRole("button", { name: "Purge now" })).toBeDisabled();
});

test("purge with a live window removes nothing and says so", async ({ page }) => {
  await openSettings(page);
  const panel = page.getByRole("region", { name: "Retention" });

  const input = page.getByLabel("Keep finished runs (days)");
  await expect(input).toBeEnabled();
  await input.fill("365");
  await expect(page.getByLabel("Keep finished runs (days)")).toHaveValue("365");
  await panel.getByRole("button", { name: "Save" }).click();
  await expect(panel.getByRole("status")).toContainText("365 days");

  await panel.getByRole("button", { name: "Purge now" }).click();
  await expect(panel.getByRole("status")).toContainText("Deleted 0 finished runs");
});
