import { expect, test, type Page } from "@playwright/test";

async function signIn(page: Page) {
  await page.goto("/");
  await page.getByLabel("Email").fill("owner@e2e.local");
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

test("the findings board reports its real empty state", async ({ page }) => {
  await signIn(page);
  const board = page.getByRole("region", { name: "Findings" });
  await expect(board).toBeVisible();
  await expect(board.getByText("No findings yet")).toBeVisible();

  // Severity filters exist and are honest about zero counts.
  await expect(board.getByRole("button", { name: "all" })).toHaveAttribute("aria-pressed", "true");
  const critical = board.getByRole("button", { name: /^critical/ });
  await expect(critical).toBeVisible();
  await critical.click();
  await expect(critical).toHaveAttribute("aria-pressed", "true");
  await expect(board.getByText("No findings yet")).toBeVisible();
});
