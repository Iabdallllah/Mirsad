import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import {
  createConfirmedUser,
  injectSession,
  markDomainVerifiedInTestDb,
  mintSession,
  seedGitHubInstallationInTestDb,
} from "./helpers";

/**
 * Deterministic Phase 3 Part 1 E2E tests:
 * - BFF proxy rejects /api/v1/webhooks/github even for authenticated callers
 * - /settings tabs (Profile, GitHub disconnected state, Workspace rename, Danger zone)
 * - Domain verification + GitHub installation sync + Domain repo linking/unlinking
 * - Grey Box scan launch unlocked only when verified + repo connected
 * - Disconnecting GitHub via typed confirmation clears domain links cleanly
 * - Zero serious/critical axe violations and zero horizontal scroll at 375px
 */

test("Phase 3 Part 1 Settings, BFF webhook isolation, GitHub disconnect, and domain repo linking", async ({
  page,
}) => {
  const suffix = Math.random().toString(36).slice(2, 10);
  const email = await createConfirmedUser(`e2e-p3-${suffix}`);
  const session = await mintSession(email);
  await injectSession(page, session);

  // 1. BFF proxy MUST strictly block /api/v1/webhooks/github even when authenticated
  const bffWebhookResp = await page.request.post("/api/v1/webhooks/github", {
    headers: { "Content-Type": "application/json" },
    data: { zen: "blocked-by-bff" },
  });
  expect(bffWebhookResp.status()).toBe(400);
  const bffBody = (await bffWebhookResp.json()) as { error?: { code?: string } };
  expect(bffBody.error?.code).toBe("BAD_REQUEST");

  // 2. /settings Profile, Disconnected GitHub state, Workspace rename, and Danger Zone
  await page.goto("/settings");
  await expect(page.getByTestId("settings-panel-profile")).toBeVisible();
  await expect(page.locator('input[type="password"]')).toHaveCount(0);

  await page.getByTestId("settings-tab-github").click();
  await expect(page.getByTestId("github-disconnected-state")).toBeVisible();
  await expect(page.getByText("Least-privilege GitHub App permissions")).toBeVisible();

  const githubDisconnectedAxe = await new AxeBuilder({ page }).analyze();
  expect(
    githubDisconnectedAxe.violations.filter(
      (v) => v.impact === "serious" || v.impact === "critical",
    ),
  ).toEqual([]);

  await page.getByTestId("settings-tab-workspace").click();
  await expect(page.getByTestId("settings-panel-workspace")).toBeVisible();
  const nextWsName = `Mirsad Team ${suffix}`;
  await page.getByTestId("workspace-name-input").fill(nextWsName);
  await page.getByTestId("save-workspace-name").click();
  await expect(page.getByText("Workspace name updated.")).toBeVisible();

  await page.reload();
  await expect(page.getByTestId("workspace-name-input")).toHaveValue(nextWsName);

  const workspaceAxe = await new AxeBuilder({ page }).analyze();
  expect(
    workspaceAxe.violations.filter(
      (v) => v.impact === "serious" || v.impact === "critical",
    ),
  ).toEqual([]);

  // 3. Create + verify + consent staging domain; verify Repo tab gates on verification first
  const stagingDomain = `p3-${suffix}.example.com`;
  await page.goto("/domains/new");
  await page.getByTestId("domain-name-input").fill(stagingDomain);
  await page.getByTestId("env-staging").check();
  await page.getByTestId("submit-add-domain").click();
  await expect(page).toHaveURL(/\/domains\/new\?domainId=/);
  const domainId = new URL(page.url()).searchParams.get("domainId") ?? "";
  expect(domainId).toBeTruthy();

  await page.goto(`/domains/${domainId}?tab=repo`);
  await expect(page.getByTestId("domain-repo-panel")).toBeVisible();
  await expect(page.getByText("Domain verification required")).toBeVisible();

  // Verify + consent domain
  await markDomainVerifiedInTestDb(domainId, "dns_txt");
  await page.goto(`/domains/${domainId}?tab=verification`);
  await page.getByTestId("consent-checkbox").check();
  await page.getByTestId("consent-submit").click();
  await expect(page.getByText("Consent recorded", { exact: true }).first()).toBeVisible();

  // Empty repo state before GitHub installation
  await page.goto(`/domains/${domainId}?tab=repo`);
  await expect(page.getByTestId("domain-repo-empty")).toBeVisible();

  // 4. Seed connected GitHub App installation + repo in test Postgres
  const seededGh = await seedGitHubInstallationInTestDb({
    email,
    accountLogin: `acme-p3-${suffix}`,
    repoFullName: `acme-p3-${suffix}/web-app`,
  });

  await page.goto("/settings?tab=github");
  await expect(
    page.getByTestId(`github-installation-${seededGh.installationId}`),
  ).toBeVisible();
  await expect(page.getByText(seededGh.repoFullName)).toBeVisible();

  const githubConnectedAxe = await new AxeBuilder({ page }).analyze();
  expect(
    githubConnectedAxe.violations.filter(
      (v) => v.impact === "serious" || v.impact === "critical",
    ),
  ).toEqual([]);

  // 5. Link repository to verified domain via BFF -> FastAPI -> Postgres
  await page.goto(`/domains/${domainId}?tab=repo`);
  await expect(page.getByTestId("domain-repo-select")).toBeVisible();
  await page.getByTestId("link-repo-submit").click();
  await expect(page.getByTestId("linked-repo-card")).toBeVisible();
  await expect(page.getByTestId("linked-repo-card")).toContainText(seededGh.repoFullName);

  const repoAxe = await new AxeBuilder({ page }).analyze();
  expect(
    repoAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
  ).toEqual([]);

  // Reload and verify repo link persists + Grey Box mode is unlocked in Overview
  await page.goto(`/domains/${domainId}`);
  await expect(page.getByTestId("scan-mode-grey-box")).toBeVisible();
  await page.getByTestId("scan-mode-grey-box").check();
  await page.getByTestId("run-scan").click();
  await expect(page).toHaveURL(/\/pentests\/[0-9a-f-]+$/);
  await expect(page.getByTestId("scan-status")).toHaveText("Queued");
  await page.getByTestId("cancel-scan").click();
  await expect(page.getByTestId("scan-status")).toHaveText("Cancelled");

  // 6. Disconnect repository from domain cleanly
  await page.goto(`/domains/${domainId}?tab=repo`);
  await page.getByTestId("unlink-repo-submit").click();
  await expect(page.getByTestId("domain-repo-select")).toBeVisible();

  // Re-link, then disconnect entire GitHub installation in Settings with typed confirmation
  await page.getByTestId("link-repo-submit").click();
  await expect(page.getByTestId("linked-repo-card")).toBeVisible();

  await page.goto("/settings?tab=github");
  await page.getByTestId(`disconnect-installation-${seededGh.installationRecordId}`).click();
  await page.getByTestId("confirm-typing").fill(seededGh.accountLogin);
  await page.getByRole("button", { name: "Disconnect installation" }).click();
  await expect(page.getByTestId("github-disconnected-state")).toBeVisible();

  // Verify domain link was cleared when GitHub installation disconnected
  await page.goto(`/domains/${domainId}?tab=repo`);
  await expect(page.getByTestId("domain-repo-empty")).toBeVisible();

  // 7. Danger zone axe + 375px responsive checks
  await page.goto("/settings?tab=danger");
  const dangerAxe = await new AxeBuilder({ page }).analyze();
  expect(
    dangerAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
  ).toEqual([]);

  await page.setViewportSize({ width: 375, height: 812 });
  for (const route of [
    "/settings?tab=profile",
    "/settings?tab=github",
    "/settings?tab=workspace",
    "/settings?tab=danger",
    `/domains/${domainId}?tab=repo`,
  ]) {
    await page.goto(route);
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(overflow, `horizontal overflow on ${route} at 375px`).toBeLessThanOrEqual(0);
  }
});
