import { expect, test, type Page } from "@playwright/test";

import { signIn } from "./helpers";

/**
 * The report dialog is the finding's document view: every field the TUI's
 * report shows, long sections clamped behind Show more, and a copy button that
 * writes the Markdown report to the clipboard.
 */

const now = Date.now();
const at = (secondsAgo: number) => new Date(now - secondsAgo * 1000).toISOString();

const LONG = Array.from(
  { length: 18 },
  (_, index) => `Paragraph ${index + 1}: the tenant identifier is taken from the request body, so tenant B can read tenant A's invoices.`
).join("\n\n");

const FINDING = {
  id: "VULN-0042",
  title: "Tenant boundary not enforced on /api/v1/invoices",
  severity: "high",
  cvss: "8.1",
  cve: "CVE-2026-12345",
  cwe: "CWE-639",
  method: "GET",
  endpoint: "https://demo.example.com/api/v1/invoices?id=91",
  target: "https://demo.example.com",
  agent_id: "recon",
  agent_name: "Recon",
  timestamp: at(90),
  fix_effort: "medium",
  description: LONG,
  impact: "A member of one tenant can read every other tenant's invoices.",
  technical_analysis: "The handler trusts the tenant_id query parameter instead of the session claim.",
  evidence: "GET /api/v1/invoices?id=91 with tenant B token returned tenant A's invoice.",
  poc_description: "Requests an invoice that belongs to another tenant.",
  poc_script_code: "```python\nrequests.get(url, headers={\"Authorization\": token}, params={\"id\": 91})\n```",
  code_locations: [
    {
      file: "app/api/invoices.py",
      start_line: 42,
      end_line: 48,
      label: "tenant id comes from the query",
      snippet: "tenant = request.args.get('tenant_id')\nrows = db.invoices.for_tenant(tenant)",
      fix_before: "tenant = request.args.get('tenant_id')",
      fix_after: "tenant = session.tenant_id",
    },
  ],
  remediation_steps: "Derive the tenant from the authenticated session, never from the request.",
  assumptions: "The attacker holds a valid member token for another tenant.",
};

const RUN = {
  id: "reportdemo",
  target: "https://demo.example.com",
  status: "running",
  mode: "deep",
  budget: null,
  created_at: at(600),
  duration: "2h",
  usage: { cost: 0.42, total_tokens: 24029854, input_tokens: 23921983, output_tokens: 107871 },
  agents: [
    { id: "root", name: "coordinator", parent_id: null, status: "running", created_at: at(590), updated_at: at(3) },
  ],
  vulnerabilities: [FINDING],
};

async function stubReportRun(page: Page) {
  await page.route(/\/api\/runs\/reportdemo(\/.*)?$/, async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/stream")) {
      return route.fulfill({ status: 200, contentType: "text/event-stream", body: "" });
    }
    if (path.endsWith("/events")) {
      return route.fulfill({ json: { events: [], before: 0, total: 0 } });
    }
    return route.fulfill({ json: RUN });
  });
}

test("the report dialog shows every finding field", async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 0) < 1024, "findings rail is desktop-only");
  await signIn(page);
  await stubReportRun(page);
  await page.goto("/runs/reportdemo", { waitUntil: "domcontentloaded" });

  await page.getByRole("button", { name: /Tenant boundary/ }).click();
  const dialog = page.getByRole("dialog", { name: "Tenant boundary not enforced on /api/v1/invoices" });
  await expect(dialog).toBeVisible();

  // Classification chips and identity rows.
  await expect(dialog.getByText("high", { exact: true })).toBeVisible();
  await expect(dialog.getByText("CVSS 8.1")).toBeVisible();
  await expect(dialog.getByText("CVE-2026-12345")).toBeVisible();
  await expect(dialog.getByText("CWE-639")).toBeVisible();
  await expect(dialog.getByText("GET", { exact: true })).toBeVisible();
  await expect(dialog.getByText("VULN-0042")).toBeVisible();
  await expect(dialog.getByText("Recon", { exact: true })).toBeVisible();
  await expect(dialog.getByText("app/api/invoices.py:42-48")).toBeVisible();

  // Sections the TUI renders, including PoC code and code analysis.
  for (const label of ["Description", "Impact", "Technical Analysis", "Evidence", "Proof of Concept", "Code Analysis", "Remediation", "Assumptions"]) {
    await expect(dialog.getByRole("heading", { name: label })).toBeVisible();
  }
  await expect(dialog.getByText("Derive the tenant from the authenticated session")).toBeVisible();

  // A long description is clamped until the reader asks for the rest.
  const more = dialog.getByRole("button", { name: /Show more \(\d+ lines\)/ });
  await expect(more).toBeVisible();
  await more.click();
  await expect(dialog.getByRole("button", { name: "Show less" })).toBeVisible();

  // No horizontal overflow inside the dialog.
  const overflow = await dialog.evaluate((node) => node.scrollWidth - node.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);
});

test("copy report writes the markdown to the clipboard", async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 0) < 1024, "findings rail is desktop-only");
  await signIn(page);
  await stubReportRun(page);
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/runs/reportdemo", { waitUntil: "domcontentloaded" });

  await page.getByRole("button", { name: /Tenant boundary/ }).click();
  const dialog = page.getByRole("dialog", { name: "Tenant boundary not enforced on /api/v1/invoices" });
  await dialog.getByRole("button", { name: "Copy report" }).click();
  await expect(dialog.getByRole("button", { name: "Copied" })).toBeVisible();

  const clipboard = await page.evaluate(() => navigator.clipboard.readText());
  expect(clipboard).toContain("# Tenant boundary not enforced on /api/v1/invoices");
  expect(clipboard).toContain("**Severity:** HIGH");
  expect(clipboard).toContain("**CVSS:** 8.1");
  expect(clipboard).toContain("## Remediation");
  expect(clipboard).toContain("```python");
});
