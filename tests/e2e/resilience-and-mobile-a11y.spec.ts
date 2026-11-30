import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import {
  createConfirmedUser,
  injectSession,
  mintSession,
  seedBlueAgentScenarioInTestDb,
  seedCompletedScanAndFindingsInTestDb,
} from "./helpers";

/**
 * Network resilience (500, 502 non-JSON, aborted requests) across all key views,
 * plus 375px mobile navigation drawer, horizontal-overflow checks, and axe-core
 * accessibility verification.
 */

const FORBIDDEN_LEAK_RE =
  /Traceback|SyntaxError|TypeError|ReferenceError|node_modules|at Object\.|ECONNREFUSED|<html>/i;

test("key views recover gracefully from BFF 500, 502 HTML, and aborted network requests", async ({
  page,
}) => {
  const pageErrors: Error[] = [];
  page.on("pageerror", (err) => pageErrors.push(err));

  const suffix = Math.random().toString(36).slice(2, 10);
  const email = await createConfirmedUser(`e2e-resil-${suffix}`);
  const session = await mintSession(email);
  await injectSession(page, session);

  const blue = await seedBlueAgentScenarioInTestDb({ email });
  const scanFixture = await seedCompletedScanAndFindingsInTestDb({
    domainId: blue.domainId,
    domainName: blue.domainName,
  });

  // 1. /domains/new -> 502 Bad Gateway HTML on POST /api/v1/domains, then recover
  await page.goto("/domains/new");
  const createDomainPattern = "**/api/v1/domains";
  await page.route(createDomainPattern, async (route) => {
    if (route.request().method() === "POST") {
      await route.fulfill({
        status: 502,
        contentType: "text/html",
        headers: { "x-request-id": "req-502-domain" },
        body: "<html><body><h1>502 Bad Gateway</h1></body></html>",
      });
      return;
    }
    await route.continue();
  });

  await page.getByTestId("domain-name-input").fill(`recover-${suffix}.example.com`);
  await page.getByTestId("submit-add-domain").click();
  const domainAlert = page.getByRole("alert").filter({ hasText: "Could not add domain" });
  await expect(domainAlert).toBeVisible();
  await expect(domainAlert).toContainText("req-502-domain");
  expect(await page.locator("main").innerText()).not.toMatch(FORBIDDEN_LEAK_RE);
  await page.unroute(createDomainPattern);

  // Retry succeeds cleanly after unrouting
  await page.getByTestId("submit-add-domain").click();
  await expect(page).toHaveURL(/\/domains\/new\?domainId=/);
  const createdDomainId = new URL(page.url()).searchParams.get("domainId") ?? "";
  expect(createdDomainId).toBeTruthy();

  // 2. /domains -> 500 JSON on DELETE domain keeps modal open with Request ID, then clean delete
  await page.goto("/domains");
  const deletePattern = `**/api/v1/domains/${createdDomainId}`;
  await page.route(deletePattern, async (route) => {
    if (route.request().method() === "DELETE") {
      await route.fulfill({
        status: 500,
        contentType: "application/json",
        body: JSON.stringify({
          error: {
            code: "INTERNAL",
            message: "Simulated database failure during domain deletion.",
            request_id: "req-500-delete",
          },
        }),
      });
      return;
    }
    await route.continue();
  });

  await page.getByTestId(`delete-domain-${createdDomainId}`).click();
  await page.getByTestId("confirm-typing").fill(`recover-${suffix}.example.com`);
  await page.getByRole("button", { name: "Delete domain" }).click();
  await expect(page.getByRole("alert")).toContainText("req-500-delete");
  expect(await page.locator("body").innerText()).not.toMatch(FORBIDDEN_LEAK_RE);
  await page.unroute(deletePattern);

  await page.getByRole("button", { name: "Delete domain" }).click();
  await expect(page.getByText(`recover-${suffix}.example.com`)).toHaveCount(0);

  // 3. /pentests -> aborted network request on launch scan shows error, unroute recovers
  await page.goto("/pentests");
  await page.getByTestId("toggle-scan-launcher").click();
  const launchScanPattern = `**/api/v1/domains/${blue.domainId}/scans`;
  await page.route(launchScanPattern, async (route) => {
    await route.abort("failed");
  });
  await page.getByTestId("run-scan").click();
  await expect(page.getByRole("alert").filter({ hasText: "Could not queue scan" })).toContainText(
    "Could not launch scan. Please retry.",
  );
  expect(await page.locator("main").innerText()).not.toMatch(FORBIDDEN_LEAK_RE);
  await page.unroute(launchScanPattern);

  await page.getByTestId("run-scan").click();
  await expect(page).toHaveURL(/\/pentests\/[0-9a-f-]+$/);
  await page.getByTestId("cancel-scan").click();
  await expect(page.getByTestId("scan-status")).toHaveText("Cancelled");

  // 4. /pentests/[scanId] -> aborted Refresh and 502 PDF download both display Action failed alerts
  await page.goto(`/pentests/${scanFixture.scanId}`);
  const scanRefreshPattern = `**/api/v1/scans/${scanFixture.scanId}`;
  await page.route(scanRefreshPattern, async (route) => {
    await route.abort("failed");
  });
  await page.getByRole("button", { name: "Refresh" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Action failed" })).toContainText(
    "Could not refresh scan status. Please retry.",
  );
  await page.unroute(scanRefreshPattern);
  await page.getByRole("button", { name: "Refresh" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Action failed" })).toHaveCount(0);

  // 5. /issues/[findingId] -> 500 JSON on PATCH triage & aborted network on Generate Fix, then recover
  await page.goto(`/issues/${blue.findingGenerateId}`);
  const triagePattern = `**/api/v1/findings/${blue.findingGenerateId}`;
  await page.route(triagePattern, async (route) => {
    if (route.request().method() === "PATCH") {
      await route.fulfill({
        status: 500,
        contentType: "application/json",
        body: JSON.stringify({
          error: {
            code: "INTERNAL",
            message: "Simulated triage persistence failure.",
            request_id: "req-500-triage",
          },
        }),
      });
      return;
    }
    await route.continue();
  });
  await page.getByTestId("triage-false-positive").click();
  await page.getByTestId("confirm-triage-submit").click();
  await expect(
    page.getByRole("alert").filter({ hasText: "Could not update finding status" }),
  ).toContainText("req-500-triage");
  await page.unroute(triagePattern);
  await page.getByRole("button", { name: "Cancel" }).click();

  const fixPattern = `**/api/v1/findings/${blue.findingGenerateId}/fix`;
  await page.route(fixPattern, async (route) => {
    await route.abort("failed");
  });
  await page.getByTestId("generate-fix").click();
  await expect(page.getByRole("alert").filter({ hasText: "Request blocked" })).toContainText(
    "Could not enqueue Blue Agent fix generation.",
  );
  await page.unroute(fixPattern);

  // 6. /pr-reviews/[patchId] -> 502 HTML on Regenerate Fix, then recover
  await page.goto(`/pr-reviews/${blue.patchId}`);
  const regenPattern = `**/api/v1/findings/${blue.findingPrId}/regenerate-fix`;
  await page.route(regenPattern, async (route) => {
    await route.fulfill({
      status: 502,
      contentType: "text/html",
      headers: { "x-request-id": "req-502-regen" },
      body: "<html><body>Bad Gateway</body></html>",
    });
  });
  await page.getByTestId("regenerate-fix").click();
  await expect(page.getByRole("alert").filter({ hasText: "Action failed" })).toContainText(
    "req-502-regen",
  );
  expect(await page.locator("main").innerText()).not.toMatch(FORBIDDEN_LEAK_RE);
  await page.unroute(regenPattern);

  // 7. /settings -> 500 JSON and aborted network on Workspace rename, then recover
  await page.goto("/settings?tab=workspace");
  const wsPattern = "**/api/v1/workspace";
  await page.route(wsPattern, async (route) => {
    await route.fulfill({
      status: 500,
      contentType: "application/json",
      body: JSON.stringify({
        error: {
          code: "INTERNAL",
          message: "Workspace rename service unavailable.",
          request_id: "req-500-ws",
        },
      }),
    });
  });
  await page.getByTestId("workspace-name-input").fill(`Resilient Team ${suffix}`);
  await page.getByTestId("save-workspace-name").click();
  await expect(
    page.getByRole("alert").filter({ hasText: "Could not rename workspace" }),
  ).toContainText("req-500-ws");
  await page.unroute(wsPattern);

  await page.route(wsPattern, async (route) => {
    await route.abort("failed");
  });
  await page.getByTestId("save-workspace-name").click();
  await expect(
    page.getByRole("alert").filter({ hasText: "Could not rename workspace" }),
  ).toContainText("Could not update workspace name.");
  await page.unroute(wsPattern);

  await page.getByTestId("save-workspace-name").click();
  await expect(page.getByText("Workspace name updated.")).toBeVisible();

  expect(pageErrors).toEqual([]);
});

test("RSC client navigation recovers cleanly when 500, 502, or aborted network occurs on key views", async ({
  page,
}) => {
  const pageErrors: Error[] = [];
  page.on("pageerror", (err) => pageErrors.push(err));

  const suffix = Math.random().toString(36).slice(2, 10);
  const email = await createConfirmedUser(`e2e-rsc-${suffix}`);
  const session = await mintSession(email);
  await injectSession(page, session);

  await page.goto("/dashboard");
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();

  const navTargets: Array<{
    label: string;
    path: string;
    heading: string;
    mode: "500" | "502" | "abort";
  }> = [
    { label: "Domains", path: "/domains", heading: "Domains", mode: "500" },
    { label: "Pentests", path: "/pentests", heading: "Pentests", mode: "502" },
    { label: "Issues", path: "/issues", heading: "Issues", mode: "abort" },
    { label: "PR Reviews", path: "/pr-reviews", heading: "PR Reviews", mode: "500" },
    { label: "Settings", path: "/settings", heading: "Settings", mode: "502" },
    { label: "Dashboard", path: "/dashboard", heading: "Dashboard", mode: "abort" },
  ];

  const nav = page.locator("aside nav[aria-label='Primary']");

  for (const item of navTargets) {
    const rscMatcher = (url: URL) =>
      url.pathname === item.path && url.searchParams.has("_rsc");

    await page.route(rscMatcher, async (route) => {
      if (item.mode === "abort") {
        await route.abort("failed");
        return;
      }
      await route.fulfill({
        status: item.mode === "500" ? 500 : 502,
        contentType: "text/html",
        body: item.mode === "500" ? "Internal Server Error" : "Bad Gateway",
      });
    });

    await nav.getByRole("link", { name: item.label }).click();
    // Next.js App Router falls back to full document navigation without crashing
    await expect(page).toHaveURL(new RegExp(`${item.path}$`));
    await expect(page.getByRole("heading", { name: item.heading, exact: true })).toBeVisible();
    expect(await page.locator("body").innerText()).not.toMatch(FORBIDDEN_LEAK_RE);
    await page.unroute(rscMatcher);
  }

  expect(pageErrors).toEqual([]);
});

test("375px mobile navigation drawer, keyboard focus restoration, responsive layout, and axe-core", async ({
  page,
}) => {
  const pageErrors: Error[] = [];
  page.on("pageerror", (err) => pageErrors.push(err));

  const suffix = Math.random().toString(36).slice(2, 10);
  const email = await createConfirmedUser(`e2e-mob-${suffix}`);
  const session = await mintSession(email);
  await injectSession(page, session);

  const blue = await seedBlueAgentScenarioInTestDb({ email });
  const scanFixture = await seedCompletedScanAndFindingsInTestDb({
    domainId: blue.domainId,
    domainName: blue.domainName,
  });

  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto("/dashboard");

  // 1. Mobile drawer trigger meets >=44x44px touch target requirement (design.md §9.1)
  const openMenuBtn = page.getByRole("button", { name: "Open navigation menu" });
  await expect(openMenuBtn).toBeVisible();
  const box = await openMenuBtn.boundingBox();
  expect(box).toBeTruthy();
  expect(box!.width).toBeGreaterThanOrEqual(44);
  expect(box!.height).toBeGreaterThanOrEqual(44);

  // Open drawer and run axe-core while drawer dialog is open
  await openMenuBtn.click();
  const closeMenuBtn = page.getByRole("button", { name: "Close navigation menu" });
  await expect(closeMenuBtn).toBeVisible();

  const drawerAxe = await new AxeBuilder({ page }).analyze();
  expect(
    drawerAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
    "axe violations with mobile drawer open",
  ).toEqual([]);

  // Esc closes drawer and restores focus to trigger button (design.md §10)
  await page.keyboard.press("Escape");
  await expect(closeMenuBtn).toHaveCount(0);
  await expect(openMenuBtn).toBeFocused();

  // Re-open drawer and navigate to Issues -> drawer MUST close automatically on navigation
  await openMenuBtn.click();
  await expect(closeMenuBtn).toBeVisible();
  await page
    .getByRole("dialog")
    .getByRole("link", { name: "Issues" })
    .click();
  await expect(page).toHaveURL(/\/issues$/);
  await expect(closeMenuBtn).toHaveCount(0);

  // 2. Interactive overlays on 375px: Finding drawer + Domain validation error
  await page.getByRole("button", { name: "Inspect drawer" }).first().click();
  const findingDrawer = page.getByTestId("finding-detail-drawer");
  await expect(findingDrawer).toBeVisible();
  const findingDrawerAxe = await new AxeBuilder({ page }).analyze();
  expect(
    findingDrawerAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
    "axe violations inside finding detail drawer at 375px",
  ).toEqual([]);
  await page.keyboard.press("Escape");
  await expect(findingDrawer).toHaveCount(0);

  await page.goto("/domains/new");
  await page.getByTestId("domain-name-input").fill("localhost");
  await page.getByTestId("submit-add-domain").click();
  await expect(page.locator("#domain-name-error")).toBeVisible();
  const validationAxe = await new AxeBuilder({ page }).analyze();
  expect(
    validationAxe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
    "axe violations on /domains/new with validation error at 375px",
  ).toEqual([]);

  // 3. Full responsive 375px + axe-core sweep across populated routes
  const mobileRoutes = [
    "/dashboard",
    "/domains",
    `/domains/${blue.domainId}`,
    "/pentests",
    `/pentests/${scanFixture.scanId}`,
    "/issues",
    `/issues/${scanFixture.confirmedFindingId}`,
    "/pr-reviews",
    `/pr-reviews/${blue.patchId}`,
    "/settings",
    "/onboarding",
  ];

  for (const route of mobileRoutes) {
    await page.goto(route);
    await expect(page.locator("main"), route).toBeVisible();
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(overflow, `horizontal overflow on ${route} at 375px`).toBeLessThanOrEqual(0);

    const axe = await new AxeBuilder({ page }).analyze();
    expect(
      axe.violations.filter((v) => v.impact === "serious" || v.impact === "critical"),
      `axe violations on ${route} at 375px`,
    ).toEqual([]);
  }

  expect(pageErrors).toEqual([]);
});
