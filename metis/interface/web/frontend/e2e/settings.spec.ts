import { expect, test, type Page } from "@playwright/test";

async function signIn(page: Page) {
  await page.goto("/");
  await page.getByLabel("Email").fill("owner@e2e.local");
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

async function openSettings(page: Page) {
  const inline = page.getByRole("link", { name: "Settings" });
  if ((page.viewportSize()?.width ?? 0) >= 768) {
    await inline.first().click();
  } else {
    await page.goto("/settings");
  }
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
}

test("stores an LLM profile and never shows the key back", async ({ page }) => {
  const name = `OpenRouter ${Date.now()}`;
  await signIn(page);
  await openSettings(page);

  const llm = page.getByRole("region", { name: "LLM provider" });
  await llm.getByRole("button", { name: "Add LLM provider" }).click();
  await page.getByLabel("Profile name").fill(name);
  await page.getByLabel("Model").fill("openrouter/z-ai/glm-5.3");
  await page.getByLabel("API key").fill("sk-e2e-secret-987654");
  await page.getByLabel("Use by default for new scans").check();
  await page.getByRole("button", { name: "Save profile" }).click();

  await expect(llm.getByText(name)).toBeVisible();
  await expect(llm.getByText("default")).toBeVisible();

  // The masked preview may show the last four characters, never the secret.
  const row = llm.locator("li").filter({ hasText: name });
  const body = await page.content();
  expect(body).not.toContain("sk-e2e-secret-987654");
  await expect(row.getByText(/••••7654/)).toBeVisible();

  // Reload: the profile persists and stays masked.
  await page.reload();
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  const reloaded = page
    .getByRole("region", { name: "LLM provider" })
    .locator("li")
    .filter({ hasText: name });
  await expect(reloaded.getByText(/••••7654/)).toBeVisible();
  expect(await page.content()).not.toContain("sk-e2e-secret-987654");
});

test("deletes a profile", async ({ page }) => {
  const name = `Temp ${Date.now()}`;
  await signIn(page);
  await openSettings(page);

  const proxy = page.getByRole("region", { name: "Proxy" });
  await proxy.getByRole("button", { name: "Add Proxy" }).click();
  await page.getByLabel("Profile name").fill(name);
  await page.getByLabel("Server").fill("http://127.0.0.1:8080");
  await page.getByRole("button", { name: "Save profile" }).click();
  await expect(proxy.getByText(name)).toBeVisible();

  await proxy.getByRole("button", { name: `Delete ${name}` }).click();
  await expect(proxy.getByText(name)).toHaveCount(0);
});

test("edits a profile and keeps the saved key", async ({ page }) => {
  const name = `Editable ${Date.now()}`;
  await signIn(page);
  await openSettings(page);

  const llm = page.getByRole("region", { name: "LLM provider" });
  await llm.getByRole("button", { name: "Add LLM provider" }).click();
  await page.getByLabel("Profile name").fill(name);
  await page.getByLabel("Model").fill("openrouter/z-ai/glm-5.3");
  await page.getByLabel("API key").fill("sk-e2e-secret-987654");
  await page.getByRole("button", { name: "Save profile" }).click();

  const row = llm.locator("li").filter({ hasText: name });
  await expect(row).toBeVisible();

  await row.getByRole("button", { name: `Edit ${name}` }).click();
  const dialog = page.getByRole("dialog", { name: `Edit LLM provider: ${name}` });
  await expect(dialog).toBeVisible();
  // The stored secret is described, never printed, and the field starts empty.
  await expect(dialog.getByText(/Saved: .*7654/)).toBeVisible();
  await expect(dialog.getByLabel("API key")).toHaveValue("");
  await expect(dialog.getByText(/Changes apply to scans started afterwards/).first()).toBeVisible();

  await dialog.getByLabel("Model").fill("openrouter/z-ai/glm-5.3-edited");
  await dialog.getByRole("button", { name: "Save changes" }).click();
  await expect(dialog).toHaveCount(0);

  await expect(row).toContainText("openrouter/z-ai/glm-5.3-edited");
  await expect(row).toContainText("7654");
  expect(await page.content()).not.toContain("sk-e2e-secret-987654");
});
