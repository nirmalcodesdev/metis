import { expect, test, type Page } from "@playwright/test";

async function signIn(page: Page, email = "owner@e2e.local") {
  await page.goto("/");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

test("granting engagement access shows the member, removing it clears them", async ({ page }) => {
  const stamp = Date.now();
  const engagementName = `Access ${stamp}`;
  const accountEmail = `member-${stamp}@e2e.local`;

  await signIn(page);

  // Create an account to grant access to.
  await page.goto("/admin");
  await page.getByLabel("Email").fill(accountEmail);
  await page.getByRole("button", { name: "Create" }).click();
  await expect(page.getByText("Account created for")).toBeVisible();

  // Create an engagement (the rail is inline on desktop and a drawer below md).
  await page.goto("/");
  if ((page.viewportSize()?.width ?? 0) < 768) {
    await page.getByRole("button", { name: "Open engagements" }).click();
    await expect(page.getByRole("dialog", { name: "Engagements" })).toBeVisible();
  }
  await page.getByRole("button", { name: "New engagement" }).click();
  await page.getByLabel("Engagement name").fill(engagementName);
  await page.getByRole("button", { name: "Create" }).click();
  await expect(page.getByRole("button", { name: new RegExp(`^${engagementName}`) })).toBeVisible();

  await page.goto("/admin");
  const panel = page.getByRole("region", { name: "Engagement access" });
  const row = panel.locator("li").filter({ hasText: engagementName });
  await expect(row).toBeVisible();

  await row.getByLabel(`Add a member to ${engagementName}`).selectOption({ label: accountEmail });
  const removeButton = row.getByRole("button", {
    name: `Remove ${accountEmail} from ${engagementName}`,
  });
  await expect(removeButton).toBeVisible();

  // The removal control is real, not decorative. Assert on the chip's own
  // control: the email also lives on as an option in the add dropdown.
  await removeButton.click();
  await expect(removeButton).toHaveCount(0);
});
