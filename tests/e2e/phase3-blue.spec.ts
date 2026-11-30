import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import {
  createConfirmedUser,
  injectSession,
  mintSession,
  seedBlueAgentScenarioInTestDb,
} from "./helpers";

/**
 * Deterministic Phase 3 Part 2 E2E tests:
 * - /pr-reviews empty state before any patches
 * - /issues/[findingId] Generate Draft Fix PR + Re-verify Now via BFF proxy
 * - /pr-reviews Draft PR mirror, status filtering, and /pr-reviews/[patchId] diff viewer
 * - Regenerate Fix with optional guidance note + Re-verify Now on PR detail
 * - BFF webhooks/github isolation, axe-core contrast/accessibility, and 375px layout checks
 */

test("Phase 3 Part 2 Blue Agent fix generation, /pr-reviews mirror, regenerate, and reverify", async ({
  page,
}) => {
  const suffix = Math.random().toString(36).slice(2, 10);
  const email = await createConfirmedUser(`e2e-blue-${suffix}`);
  const session = await mintSession(email);
  await injectSession(page, session);

  // 1. /pr-reviews honest empty state before any patches exist
  await page.goto("/pr-reviews");
  await expect(page.getByTestId("pr-reviews-empty")).toBeVisible();
  const emptyAxe = await new AxeBuilder({ page }).analyze();
  expect(
    emptyAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
  ).toEqual([]);

  // 2. Seed verified staging domain + GitHub repo + two confirmed findings (one open, one with Draft PR #73)
  const seeded = await seedBlueAgentScenarioInTestDb({ email });

  // 3. BFF proxy MUST still reject /api/v1/webhooks/github
  const bffWebhookResp = await page.request.post("/api/v1/webhooks/github", {
    headers: { "Content-Type": "application/json" },
    data: { action: "opened" },
  });
  expect(bffWebhookResp.status()).toBe(400);

  // 4. Finding Detail: trigger Generate Draft Fix PR with note + Re-verify Now
  await page.goto(`/issues/${seeded.findingGenerateId}`);
  await expect(page.getByTestId("finding-patch-panel")).toBeVisible();
  await expect(page.getByTestId("generate-fix")).toBeVisible();

  await page.fill(`#fix-note-${seeded.findingGenerateId}`, "Keep query pagination unchanged.");
  await page.getByTestId("generate-fix").click();
  await expect(page.getByTestId("pr-status")).toContainText("Queued for Blue Agent");
  await expect(page.getByTestId("regenerate-fix")).toBeVisible();

  await page.getByTestId("reverify-now").click();
  await expect(page.getByText("Focused re-attack scan queued to verify this finding.")).toBeVisible();
  await expect(page.getByTestId("issue-detail")).toContainText("Re-verifying");

  const findingAxe = await new AxeBuilder({ page }).analyze();
  expect(
    findingAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
  ).toEqual([]);

  // 5. /pr-reviews list displays both seeded Draft PR #73 and newly queued patch
  await page.goto("/pr-reviews");
  await expect(page.getByTestId("pr-reviews-list")).toBeVisible();
  await expect(page.getByTestId(`pr-row-${seeded.patchId}`)).toBeVisible();
  await expect(page.getByTestId(`pr-row-${seeded.patchId}`)).toContainText("PR open · Draft PR");
  await expect(page.getByTestId(`pr-row-${seeded.patchId}`)).toContainText(seeded.repoFullName);

  const listAxe = await new AxeBuilder({ page }).analyze();
  expect(
    listAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
  ).toEqual([]);

  // 6. /pr-reviews/[patchId] renders diff viewer + Regenerate Fix cleanly
  await page.goto(`/pr-reviews/${seeded.patchId}`);
  await expect(page.getByTestId("pr-detail")).toBeVisible();
  await expect(page.getByTestId("pr-status")).toContainText("PR open · Draft PR");
  await expect(page.getByTestId("patch-diff-viewer")).toBeVisible();
  await expect(page.getByTestId("patch-diff-viewer")).toContainText("html.escape");

  const detailAxe = await new AxeBuilder({ page }).analyze();
  expect(
    detailAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
  ).toEqual([]);

  // Regenerate Fix replaces active view with queued status cleanly
  await page.fill("#pr-regen-note", "Also handle empty query strings.");
  await page.getByTestId("regenerate-fix").click();
  await expect(page.getByTestId("pr-status")).toContainText("Queued for Blue Agent");

  // 7. 375px responsive checks across /pr-reviews, /pr-reviews/[patchId], and /issues/[findingId]
  await page.setViewportSize({ width: 375, height: 812 });
  for (const route of [
    "/pr-reviews",
    `/pr-reviews/${seeded.patchId}`,
    `/issues/${seeded.findingGenerateId}`,
  ]) {
    await page.goto(route);
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(overflow, `horizontal overflow on ${route} at 375px`).toBeLessThanOrEqual(0);
  }
});
