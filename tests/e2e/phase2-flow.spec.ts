import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import {
  createConfirmedUser,
  getDomainAuthConfigCiphertextFromDb,
  injectSession,
  markDomainVerifiedInTestDb,
  mintSession,
  seedCompletedScanAndFindingsInTestDb,
  seedDiffScenarioInTestDb,
} from "./helpers";

/**
 * Deterministic Phase 2 end-to-end tests:
 * - Centered Sign-In layout + axe check
 * - Domain onboarding (with mid-flow reload), verification failure + alternative method,
 *   mocked DNS TXT verification synced with test DB, consent gate, write-only auth-config
 * - Production Deep Mode lock + Scan launch with Idempotency-Key + Cancel
 * - CoverageReceipt visibility (scanned, skipped with reasons, capped, failed)
 * - Findings workspace: Confirmed vs Suspected, drawer + detail page, sanitized evidence,
 *   fingerprint, PATCH triage persistence, typed-confirmation domain delete, and 375px responsiveness.
 */

test("Phase 2 onboarding, verification, consent, auth-config, scan launch, receipt, and findings flow", async ({
  page,
}) => {
  // 1. Centered Sign-In card check
  await page.goto("/sign-in");
  await expect(page.getByTestId("signin-brand-mark")).toBeVisible();
  await expect(page.getByTestId("oauth-github")).toBeVisible();
  const signInAxe = await new AxeBuilder({ page }).analyze();
  expect(
    signInAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
  ).toEqual([]);

  // Authenticate as fresh owner
  const suffix = Math.random().toString(36).slice(2, 10);
  const email = await createConfirmedUser(`e2e-p2-${suffix}`);
  const session = await mintSession(email);
  await injectSession(page, session);

  // 2. Add staging domain & verify mid-flow reload persistence
  const stagingDomain = `staging-${suffix}.example.com`;
  await page.goto("/domains/new");
  await page.getByTestId("domain-name-input").fill(`https://${stagingDomain.toUpperCase()}/login`);
  await page.getByTestId("env-staging").check();
  await page.getByTestId("submit-add-domain").click();

  await expect(page).toHaveURL(/\/domains\/new\?domainId=/);
  const domainId = new URL(page.url()).searchParams.get("domainId") ?? "";
  expect(domainId).toBeTruthy();
  await expect(page.getByTestId("dns-record-name")).toContainText(
    `_mirsad-challenge.${stagingDomain}`,
  );
  await expect(page.getByTestId("dns-record-value")).toContainText("mirsad-verify=");

  // Reload mid-flow and confirm step 2 resumes
  await page.reload();
  await expect(page.getByTestId("verify-domain")).toBeVisible();
  await expect(page.getByTestId("consent-checkbox")).toBeVisible();

  // 3. Real FastAPI verification failure -> specific failure reason + switch to well-known
  await page.getByTestId("verify-domain").click();
  await expect(page.getByTestId("verification-failure")).toBeVisible();
  await expect(page.getByTestId("verification-failure")).toContainText(
    /DNS TXT record not found|DNS lookup timed out/i,
  );
  await page.getByTestId("verify-alternative").click();
  await expect(page.getByTestId("well-known-url")).toContainText(
    `https://${stagingDomain}/.well-known/verify.txt`,
  );

  // 4. Mocked DNS verification success (synced to local test Postgres)
  await page.getByTestId("verify-method-dns").click();
  await page.route(`**/api/v1/domains/${domainId}/verify`, async (route) => {
    await markDomainVerifiedInTestDb(domainId, "dns_txt");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        domain_id: domainId,
        method: "dns_txt",
        verification_status: "verified",
        verified: true,
        verified_at: new Date().toISOString(),
        failure_reason: null,
        checked_at: new Date().toISOString(),
      }),
    });
  });
  await page.getByTestId("verify-domain").click();
  await expect(page.getByText("Ownership verified")).toBeVisible();
  await page.unroute(`**/api/v1/domains/${domainId}/verify`);

  // 5. Record explicit legal consent through FastAPI
  await page.getByTestId("consent-checkbox").check();
  await page.getByTestId("consent-submit").click();
  await expect(page.getByTestId("onboarding-ready")).toBeVisible();
  await expect(page.getByTestId("run-scan")).toBeEnabled();

  // 6. Write-only staging auth-config (never echoed back to browser)
  const testSecret = `staging-secret-${suffix}`;
  await page.goto(`/domains/${domainId}?tab=auth-config`);
  await page.getByTestId("auth-config-input").fill(testSecret);
  await page.getByTestId("auth-config-save").click();
  await expect(page.getByTestId("auth-config-status")).toContainText("Configured (Bearer)");
  await expect(page.getByTestId("auth-config-input")).toHaveValue("");
  const htmlAfterSave = await page.content();
  expect(htmlAfterSave).not.toContain(testSecret);

  const ciphertext = await getDomainAuthConfigCiphertextFromDb(domainId);
  expect(ciphertext).toMatch(/^v1:/);
  expect(ciphertext).not.toContain(testSecret);

  // Reload auth-config and ensure stored secret is still never echoed
  await page.reload();
  await expect(page.getByTestId("auth-config-status")).toContainText("Configured (Bearer)");
  expect(await page.content()).not.toContain(testSecret);

  // 7. Production domain enforces Deep Mode lock + Safe scan launch with Idempotency-Key
  const prodDomain = `prod-${suffix}.example.com`;
  await page.goto("/domains/new");
  await page.getByTestId("domain-name-input").fill(prodDomain);
  await page.getByTestId("env-production").check();
  await page.getByTestId("submit-add-domain").click();
  await expect(page).toHaveURL(/\/domains\/new\?domainId=/);
  const prodDomainId = new URL(page.url()).searchParams.get("domainId") ?? "";

  await markDomainVerifiedInTestDb(prodDomainId, "well_known_file");
  await page.reload();
  await page.getByTestId("consent-checkbox").check();
  await page.getByTestId("consent-submit").click();

  await expect(page.getByTestId("deep-mode-locked")).toBeVisible();
  await expect(page.getByTestId("policy-deep")).toBeDisabled();

  const scanRequestPromise = page.waitForRequest(
    (req) =>
      req.url().includes(`/api/v1/domains/${prodDomainId}/scans`) &&
      req.method() === "POST",
  );
  await page.getByTestId("run-scan").click();
  const scanReq = await scanRequestPromise;
  expect(scanReq.headers()["idempotency-key"]).toBeTruthy();

  await expect(page).toHaveURL(/\/pentests\/[0-9a-f-]+$/);
  await expect(page.getByTestId("scan-status")).toHaveText("Queued");
  await expect(page.getByTestId("phase-timeline")).toBeVisible();

  // Cancel queued scan via FastAPI
  await page.getByTestId("cancel-scan").click();
  await expect(page.getByTestId("scan-status")).toHaveText("Cancelled");

  // 8. Seed completed/partial scan with full CoverageReceipt + Confirmed/Suspected findings
  const seeded = await seedCompletedScanAndFindingsInTestDb({
    domainId,
    domainName: stagingDomain,
  });

  await page.goto(`/pentests/${seeded.scanId}`);
  await expect(page.getByTestId("scan-status")).toHaveText("Partial coverage");
  const receipt = page.getByTestId("coverage-receipt");
  await expect(receipt).toBeVisible();
  await expect(page.getByTestId("coverage-scanned-count")).toHaveText("1");
  await expect(page.getByTestId("coverage-skipped-count")).toHaveText("1");
  await expect(page.getByTestId("coverage-capped-count")).toHaveText("1");
  await expect(page.getByTestId("coverage-failed-count")).toHaveText("1");
  await expect(receipt).toContainText("auth_required");
  await expect(receipt).toContainText("request_budget_exhausted");
  await expect(receipt).toContainText("destructive_payload_refused");
  await expect(receipt).toContainText("/api/upstream-health");

  // 8b. Scan Diff summary + PDF & SARIF downloads via hardened BFF proxy
  const diffSection = page.getByTestId("scan-diff");
  await expect(diffSection).toBeVisible();
  await expect(page.getByTestId("diff-new-count")).toHaveText("1");
  await expect(page.getByTestId("diff-persistent-count")).toHaveText("1");

  const [pdfResp, pdfDownload] = await Promise.all([
    page.waitForResponse(
      (res) =>
        res.url().includes(`/api/v1/scans/${seeded.scanId}/report/pdf`) &&
        res.request().method() === "GET",
    ),
    page.waitForEvent("download"),
    page.getByTestId("report-download").click(),
  ]);
  expect(pdfResp.status()).toBe(200);
  expect(pdfResp.headers()["content-type"]).toContain("application/pdf");
  expect(pdfResp.headers()["cache-control"]).toBe("no-store");
  expect(pdfResp.headers()["content-disposition"]).toMatch(/^attachment;\s*filename="mirsad-scan-/);
  const pdfPath = await pdfDownload.path();
  expect(pdfPath).toBeTruthy();
  const pdfBytes = readFileSync(pdfPath!);
  expect(pdfBytes.subarray(0, 5).toString("ascii")).toBe("%PDF-");

  const [sarifResp, sarifDownload] = await Promise.all([
    page.waitForResponse(
      (res) =>
        res.url().includes(`/api/v1/scans/${seeded.scanId}/report/sarif`) &&
        res.request().method() === "GET",
    ),
    page.waitForEvent("download"),
    page.getByTestId("report-download-sarif").click(),
  ]);
  expect(sarifResp.status()).toBe(200);
  expect(sarifResp.headers()["content-type"]).toContain("application/sarif+json");
  expect(sarifResp.headers()["cache-control"]).toBe("no-store");
  expect(sarifResp.headers()["content-disposition"]).toMatch(/\.sarif\.json"$/);
  const sarifPath = await sarifDownload.path();
  expect(sarifPath).toBeTruthy();
  const sarifJson = JSON.parse(readFileSync(sarifPath!, "utf8")) as {
    version: string;
    runs: { results: unknown[] }[];
  };
  expect(sarifJson.version).toBe("2.1.0");
  expect(sarifJson.runs[0].results.length).toBe(2);

  const scanAxe = await new AxeBuilder({ page }).analyze();
  expect(
    scanAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
  ).toEqual([]);

  // 8c. Retest action sends Idempotency-Key and queues a child scan, then cancel it
  const [retestReq] = await Promise.all([
    page.waitForRequest(
      (req) =>
        req.url().includes(`/api/v1/scans/${seeded.scanId}/retest`) &&
        req.method() === "POST",
    ),
    page.getByTestId("retest-scan").click(),
  ]);
  expect(retestReq.headers()["idempotency-key"]).toBeTruthy();
  await expect(page).toHaveURL(/\/pentests\/[0-9a-f-]+$/);
  await expect(page.getByTestId("scan-status")).toHaveText("Queued");
  await page.getByTestId("cancel-scan").click();
  await expect(page.getByTestId("scan-status")).toHaveText("Cancelled");

  // 9. Findings workspace: Confirmed vs Suspected, drawer, detail page, PATCH triage
  await page.goto("/issues");
  await expect(page.getByRole("heading", { name: "Confirmed issues (1)" })).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Suspected · Informational signals (1)" }),
  ).toBeVisible();
  await expect(
    page
      .getByRole("table", { name: "Confirmed issues (1)" })
      .getByTestId("confidence-confirmed"),
  ).toBeVisible();
  await expect(
    page
      .getByRole("table", { name: "Suspected · Informational signals (1)" })
      .getByTestId("confidence-suspected"),
  ).toBeVisible();

  // Open detail drawer from table
  await page.getByTestId("inspect-finding-drawer").first().click();
  const drawer = page.getByTestId("finding-detail-drawer");
  await expect(drawer).toBeVisible();
  await expect(drawer.getByTestId("finding-fingerprint")).toContainText("fp-sqli-");
  await expect(drawer.getByTestId("finding-evidence")).toContainText("sqlite3.OperationalError");
  await page.keyboard.press("Escape");
  await expect(drawer).toHaveCount(0);

  const issuesAxe = await new AxeBuilder({ page }).analyze();
  expect(
    issuesAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
  ).toEqual([]);

  // Navigate to finding detail page and triage status via PATCH /api/v1/findings/{id}
  await page.goto(`/issues/${seeded.confirmedFindingId}`);
  await expect(page.getByTestId("finding-fingerprint")).toContainText("fp-sqli-");
  await expect(page.getByTestId("issue-stepper")).toBeVisible();

  await page.getByTestId("triage-false-positive").click();
  await page.getByTestId("confirm-triage-submit").click();
  await expect(page.getByText("False positive", { exact: true })).toBeVisible();

  // Persist across reload
  await page.reload();
  await expect(page.getByText("False positive", { exact: true })).toBeVisible();

  const issueDetailAxe = await new AxeBuilder({ page }).analyze();
  expect(
    issueDetailAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
  ).toEqual([]);

  // Dashboard reflects honest state (no fake score or "100% secure")
  await page.goto("/dashboard");
  await expect(page.getByText("Unscored")).toBeVisible();
  await expect(page.getByText(/100%\s*secure|hacker-proof/i)).toHaveCount(0);
  const dashboardAxe = await new AxeBuilder({ page }).analyze();
  expect(
    dashboardAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
  ).toEqual([]);

  // 10. Responsive 375px check across Phase 2 pages
  await page.setViewportSize({ width: 375, height: 812 });
  for (const route of [
    "/domains",
    `/pentests/${seeded.scanId}`,
    "/issues",
    `/issues/${seeded.confirmedFindingId}`,
  ]) {
    await page.goto(route);
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(overflow, `horizontal overflow on ${route} at 375px`).toBeLessThanOrEqual(0);
  }

  // 11. Typed-confirmation domain deletion
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/domains");
  await page.getByTestId(`delete-domain-${prodDomainId}`).click();
  await page.getByTestId("confirm-typing").fill(prodDomain);
  await page.getByRole("button", { name: "Delete domain" }).click();
  await expect(page.getByText(prodDomain)).toHaveCount(0);
});

test("Phase 2 scan diff classifies new, persistent, verified_fixed, and regression", async ({
  page,
}) => {
  const suffix = Math.random().toString(36).slice(2, 10);
  const email = await createConfirmedUser(`e2e-diff-${suffix}`);
  const session = await mintSession(email);
  await injectSession(page, session);

  const seeded = await seedDiffScenarioInTestDb({
    email,
    domainName: `diff-e2e-${suffix}.example.com`,
  });

  await page.goto(`/pentests/${seeded.scan2Id}`);
  const diffSection = page.getByTestId("scan-diff");
  await expect(diffSection).toBeVisible();
  await expect(page.getByTestId("diff-new-count")).toHaveText("1");
  await expect(page.getByTestId("diff-persistent-count")).toHaveText("1");
  await expect(page.getByTestId("diff-verified-fixed-count")).toHaveText("1");
  await expect(page.getByTestId("diff-regression-count")).toHaveText("1");
  await expect(diffSection).toContainText("New XSS reflection");
  await expect(diffSection).toContainText("Persistent header issue");
  await expect(diffSection).toContainText("Fixed SQL injection");
  await expect(diffSection).toContainText("Regressed auth bypass");

  const diffAxe = await new AxeBuilder({ page }).analyze();
  expect(
    diffAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
  ).toEqual([]);

  await page.setViewportSize({ width: 375, height: 812 });
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  expect(overflow).toBeLessThanOrEqual(0);
});
