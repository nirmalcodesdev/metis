import { expect, test, type Page } from "@playwright/test";

async function signIn(page: Page) {
  await page.goto("/");
  await page.getByLabel("Email").fill("owner@e2e.local");
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

test("owner creates an account and sees the one-time password once", async ({ page }) => {
  const email = `op-${Date.now()}@e2e.local`;
  await signIn(page);
  await page.goto("/admin");
  await expect(page.getByRole("heading", { name: "Team" })).toBeVisible();

  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Role", { exact: true }).selectOption("operator");
  await page.getByRole("button", { name: "Create" }).click();

  await expect(page.getByText(`Account created for`)).toBeVisible();
  const shown = await page.getByText(/^metis-/).first().innerText();
  expect(shown.startsWith("metis-")).toBe(true);

  // The password is issued once; a reload must not reveal it again.
  await page.reload();
  await expect(page.getByRole("heading", { name: "Team" })).toBeVisible();
  await expect(page.getByText(shown)).toHaveCount(0);

  const accounts = page.getByRole("region", { name: "Accounts" });
  const row = accounts.getByRole("listitem").filter({ hasText: email });
  await expect(row).toBeVisible();
  await expect(row.getByRole("combobox")).toHaveValue("operator");
});

test("audit log records the account creation", async ({ page }) => {
  const email = `audit-${Date.now()}@e2e.local`;
  await signIn(page);
  await page.goto("/admin");
  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Create" }).click();
  await expect(page.getByText("Account created for")).toBeVisible();

  const audit = page.getByRole("region", { name: "Audit log" });
  await expect(audit.getByText("user.create").first()).toBeVisible();
  await expect(audit.getByText("owner@e2e.local").first()).toBeVisible();
});
