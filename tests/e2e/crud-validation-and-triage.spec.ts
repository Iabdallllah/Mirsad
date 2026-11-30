import { expect, test } from "@playwright/test";
import {
  createConfirmedUser,
  injectSession,
  markDomainVerifiedInTestDb,
  mintSession,
  seedBlueAgentScenarioInTestDb,
  seedGitHubInstallationInTestDb,
  setWorkspaceScansUsedInTestDb,
} from "./helpers";

/**
 * Main CRUD, form validation, conflict/quota enforcement, verification failure
 * guidance, production Deep Mode lock, repo link validation, finding triage,
 * and typed-confirmation domain deletion.
 */

test("domain input validation, duplicate/quota conflicts, verification guidance, Deep Mode lock, and typed deletion", async ({
  browser,
}) => {
  const suffix = Math.random().toString(36).slice(2, 10);
  const emailA = await createConfirmedUser(`e2e-crud-a-${suffix}`);
  const emailB = await createConfirmedUser(`e2e-crud-b-${suffix}`);
  const sessionA = await mintSession(emailA);
  const sessionB = await mintSession(emailB);

  const ctxA = await browser.newContext();
  const ctxB = await browser.newContext();

  try {
    const page = await ctxA.newPage();
    const pageB = await ctxB.newPage();
    const pageErrors: Error[] = [];
    page.on("pageerror", (err) => pageErrors.push(err));

    await injectSession(page, sessionA);
    await injectSession(pageB, sessionB);

    // 1. Client-side invalid domain input validation (zero network calls)
    let createCalls = 0;
    page.on("request", (req) => {
      if (req.url().endsWith("/api/v1/domains") && req.method() === "POST") {
        createCalls += 1;
      }
    });

    await page.goto("/domains/new");
    const invalidInputs: Array<[string, RegExp]> = [
      ["", /Enter a domain name/i],
      ["127.0.0.1", /IP addresses are not allowed/i],
      ["localhost", /Local or metadata hostnames are not allowed/i],
      ["metadata.google.internal", /Local or metadata hostnames are not allowed/i],
      ["staging.example.com:8443", /Port numbers and colons are not allowed/i],
      ["intranet", /fully-qualified DNS domain/i],
    ];

    for (const [badValue, expectedMsg] of invalidInputs) {
      await page.getByTestId("domain-name-input").fill(badValue);
      await page.getByTestId("submit-add-domain").click();
      const fieldErr = page.locator("#domain-name-error");
      await expect(fieldErr).toBeVisible();
      await expect(fieldErr).toContainText(expectedMsg);
    }
    expect(createCalls).toBe(0);

    // Server-side validation rejects SSRF / dynamic DNS inputs even when bypassing UI
    for (const badServerHost of ["169.254.169.254", "evil.lvh.me"]) {
      const badResp = await page.request.post("/api/v1/domains", {
        data: { name: badServerHost, environment: "staging" },
      });
      expect(badResp.status()).toBe(422);
      const badBody = (await badResp.json()) as { error?: { code?: string } };
      expect(badBody.error?.code).toBe("INVALID_DOMAIN");
    }

    // 2. Register first staging domain and check duplicate conflict handling
    const stagingDomain = `crud-stg-${suffix}.example.com`;
    await page.getByTestId("domain-name-input").fill(stagingDomain);
    await page.getByTestId("env-staging").check();
    await page.getByTestId("submit-add-domain").click();
    await expect(page).toHaveURL(/\/domains\/new\?domainId=/);
    const stagingDomainId = new URL(page.url()).searchParams.get("domainId") ?? "";
    expect(stagingDomainId).toBeTruthy();

    // Same user duplicate claim on /domains/new -> 409 alert with Request ID
    await page.goto("/domains/new");
    await page.getByTestId("domain-name-input").fill(stagingDomain);
    await page.getByTestId("submit-add-domain").click();
    await expect(page.getByRole("alert").filter({ hasText: "Could not add domain" })).toContainText(
      "This domain is already registered.",
    );

    // Separate user B cannot claim an already-registered domain either
    const crossDupResp = await pageB.request.post("/api/v1/domains", {
      data: { name: stagingDomain, environment: "staging" },
    });
    expect(crossDupResp.status()).toBe(409);
    const crossDupBody = (await crossDupResp.json()) as { error?: { code?: string } };
    expect(crossDupBody.error?.code).toBe("DOMAIN_ALREADY_CLAIMED");

    // 3. Deterministic verification failure guidance across DNS & file methods
    await page.goto(`/domains/${stagingDomainId}?tab=verification`);
    const verifyUrl = `**/api/v1/domains/${stagingDomainId}/verify`;

    await page.route(verifyUrl, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          domain_id: stagingDomainId,
          method: "dns_txt",
          verification_status: "failed",
          verified: false,
          verified_at: null,
          failure_reason: "dns_txt_mismatch",
          checked_at: new Date().toISOString(),
        }),
      });
    });
    await page.getByTestId("verify-domain").click();
    await expect(page.getByTestId("verification-failure")).toContainText(
      "DNS TXT record value mismatch",
    );
    await page.unroute(verifyUrl);

    // Retry switches failure reason deterministically
    await page.route(verifyUrl, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          domain_id: stagingDomainId,
          method: "dns_txt",
          verification_status: "failed",
          verified: false,
          verified_at: null,
          failure_reason: "dns_lookup_failed",
          checked_at: new Date().toISOString(),
        }),
      });
    });
    await page.getByTestId("verify-retry").click();
    await expect(page.getByTestId("verification-failure")).toContainText(
      "DNS lookup timed out or failed",
    );
    await page.unroute(verifyUrl);

    // Alternative method -> /.well-known/verify.txt SSRF and redirect-blocked guidance
    await page.getByTestId("verify-alternative").click();
    await expect(page.getByTestId("well-known-url")).toContainText(
      `https://${stagingDomain}/.well-known/verify.txt`,
    );

    for (const [reason, expectedTitle] of [
      ["file_not_found", "Verification file returned HTTP 404"],
      ["ssrf_blocked", "Verification host resolved to a restricted address"],
      ["redirect_blocked", "Verification redirect blocked"],
    ] as const) {
      await page.route(verifyUrl, async (route) => {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            domain_id: stagingDomainId,
            method: "well_known_file",
            verification_status: "failed",
            verified: false,
            verified_at: null,
            failure_reason: reason,
            checked_at: new Date().toISOString(),
          }),
        });
      });
      await page.getByTestId("verify-domain").click();
      await expect(page.getByTestId("verification-failure")).toContainText(expectedTitle);
      await page.unroute(verifyUrl);
    }

    // 4. Register 2nd domain (production) -> hits 2/2 beta domain limit
    const prodDomain = `crud-prod-${suffix}.example.com`;
    await page.goto("/domains/new");
    await page.getByTestId("domain-name-input").fill(prodDomain);
    await page.getByTestId("env-production").check();
    await page.getByTestId("submit-add-domain").click();
    await expect(page).toHaveURL(/\/domains\/new\?domainId=/);
    const prodDomainId = new URL(page.url()).searchParams.get("domainId") ?? "";
    expect(prodDomainId).toBeTruthy();

    await page.goto("/domains");
    await expect(page.getByText("2 of 2 domains — limit reached")).toBeVisible();
    await expect(page.getByTestId("add-domain")).toHaveAttribute("aria-disabled", "true");

    await page.goto("/domains/new");
    await expect(page.getByText("Workspace domain limit reached")).toBeVisible();
    await expect(page.getByTestId("domain-name-input")).toBeDisabled();

    const thirdDomainResp = await page.request.post("/api/v1/domains", {
      data: { name: `third-${suffix}.example.com`, environment: "staging" },
    });
    expect(thirdDomainResp.status()).toBe(409);
    const thirdBody = (await thirdDomainResp.json()) as { error?: { code?: string } };
    expect(thirdBody.error?.code).toBe("DOMAIN_LIMIT_REACHED");

    // 5. Verify both domains, accept consent via modal on prodDomain, check Production Deep Mode lock
    await markDomainVerifiedInTestDb(stagingDomainId, "dns_txt");
    await markDomainVerifiedInTestDb(prodDomainId, "dns_txt");

    await page.goto(`/domains/${stagingDomainId}?tab=verification`);
    await page.getByTestId("consent-checkbox").check();
    await page.getByTestId("consent-submit").click();
    await expect(page.getByText("Consent recorded", { exact: true }).first()).toBeVisible();

    await page.goto(`/domains/${prodDomainId}`);
    await page.getByTestId("open-consent-modal").first().click();
    const consentDialog = page.getByRole("dialog");
    await consentDialog.getByTestId("consent-checkbox").check();
    await consentDialog.getByTestId("consent-submit").click();
    await page.getByRole("tab", { name: "Overview" }).click();
    await expect(page.getByTestId("deep-mode-locked")).toBeVisible();
    await expect(page.getByTestId("policy-deep")).toBeDisabled();

    // Server-side Production Deep Mode lock must reject direct BFF requests too
    const deepOnProdResp = await page.request.post(`/api/v1/domains/${prodDomainId}/scans`, {
      data: { trigger: "manual", mode: "black_box", policy_mode: "deep" },
    });
    expect(deepOnProdResp.status()).toBe(422);
    const deepOnProdBody = (await deepOnProdResp.json()) as { error?: { code?: string } };
    expect(deepOnProdBody.error?.code).toBe("MODE_NOT_ALLOWED");

    // 6. Launch Safe scan on prodDomain, then verify 409 SCAN_ALREADY_RUNNING on stagingDomain
    await page.getByTestId("run-scan").click();
    await expect(page).toHaveURL(/\/pentests\/[0-9a-f-]+$/);
    const activeScanId = page.url().split("/").pop() ?? "";
    await expect(page.getByTestId("scan-status")).toHaveText("Queued");

    await page.goto(`/domains/${stagingDomainId}`);
    await page.getByTestId("run-scan").click();
    const conflictAlert = page.getByRole("alert").filter({ hasText: "Could not queue scan" });
    await expect(conflictAlert).toContainText(/already queued or running/i);
    await expect(conflictAlert.getByRole("link", { name: "View active scan" })).toHaveAttribute(
      "href",
      `/pentests/${activeScanId}`,
    );

    // 7. Quota exhaustion (5/5) disables run-scan and rejects API requests
    await page.goto(`/pentests/${activeScanId}`);
    await page.getByTestId("cancel-scan").click();
    await expect(page.getByTestId("scan-status")).toHaveText("Cancelled");

    await setWorkspaceScansUsedInTestDb(emailA, 5);
    await page.goto(`/domains/${stagingDomainId}`);
    await expect(page.getByTestId("quota-meter")).toContainText("5/5");
    await expect(page.getByTestId("run-scan")).toBeDisabled();
    await expect(
      page
        .getByTestId("scan-launch-panel")
        .getByText(/Monthly workspace quota \(5\/5\) reached/i),
    ).toBeVisible();

    const quotaExceededResp = await page.request.post(`/api/v1/domains/${stagingDomainId}/scans`, {
      data: { trigger: "manual", mode: "black_box", policy_mode: "safe" },
    });
    expect(quotaExceededResp.status()).toBe(409);
    const quotaBody = (await quotaExceededResp.json()) as { error?: { code?: string } };
    expect(quotaBody.error?.code).toBe("QUOTA_EXCEEDED");

    // 8. Typed-confirmation domain deletion from Danger tab requires exact hostname match
    await page.goto(`/domains/${prodDomainId}?tab=danger`);
    await page.getByTestId("delete-domain-detail").click();
    const confirmDeleteBtn = page.getByRole("button", { name: "Permanently delete domain" });
    await expect(confirmDeleteBtn).toBeDisabled();

    await page.getByTestId("confirm-typing").fill("wrong.example.com");
    await expect(confirmDeleteBtn).toBeDisabled();

    await page.getByTestId("confirm-typing").fill(prodDomain);
    await expect(confirmDeleteBtn).toBeEnabled();
    await confirmDeleteBtn.click();

    await expect(page).toHaveURL(/\/domains$/);
    await expect(page.getByText(prodDomain)).toHaveCount(0);
    await expect(
      page.getByTestId("domain-row").getByRole("link", { name: stagingDomain }),
    ).toBeVisible();
    expect(pageErrors).toEqual([]);
  } finally {
    await ctxA.close();
    await ctxB.close();
  }
});

test("repo link/unlink validation, full finding status triage lifecycle, and valid re-verify scan link", async ({
  page,
}) => {
  const pageErrors: Error[] = [];
  page.on("pageerror", (err) => pageErrors.push(err));

  const suffix = Math.random().toString(36).slice(2, 10);
  const email = await createConfirmedUser(`e2e-triage-${suffix}`);
  const session = await mintSession(email);
  await injectSession(page, session);

  // Seed Blue Agent workspace (1 verified repo-linked domain + open confirmed finding + Draft PR)
  const seeded = await seedBlueAgentScenarioInTestDb({ email });

  // Create a 2nd unverified domain and check Repo tab validation + API 422 gate
  const unverifiedDomain = `unverified-${suffix}.example.com`;
  const createResp = await page.request.post("/api/v1/domains", {
    data: { name: unverifiedDomain, environment: "staging" },
  });
  expect(createResp.status()).toBe(201);
  const unverified = (await createResp.json()) as { id: string };

  await page.goto(`/domains/${unverified.id}?tab=repo`);
  await expect(page.getByText("Domain verification required")).toBeVisible();
  await expect(page.getByTestId("domain-repo-select")).toBeDisabled();
  await expect(page.getByTestId("link-repo-submit")).toBeDisabled();

  const linkUnverifiedResp = await page.request.post(`/api/v1/domains/${unverified.id}/repo`, {
    data: { repo_connection_id: seeded.repoConnectionId },
  });
  expect(linkUnverifiedResp.status()).toBe(422);
  const linkUnverifiedBody = (await linkUnverifiedResp.json()) as { error?: { code?: string } };
  expect(linkUnverifiedBody.error?.code).toBe("DOMAIN_NOT_VERIFIED");

  // Verify unlink + re-link on the verified domain
  await page.goto(`/domains/${seeded.domainId}?tab=repo`);
  await expect(page.getByTestId("linked-repo-card")).toBeVisible();
  await page.getByTestId("unlink-repo-submit").click();
  await expect(page.getByText(/Disconnected repository/i)).toBeVisible();
  await expect(page.getByTestId("domain-repo-select")).toBeVisible();
  await page.getByTestId("link-repo-submit").click();
  await expect(page.getByTestId("linked-repo-card")).toBeVisible();

  // Finding triage in Issues drawer: Open -> Won't Fix -> Reopen
  await page.goto("/issues");
  await page.getByTestId("inspect-finding-drawer").first().click();
  const drawer = page.getByTestId("finding-detail-drawer");
  await expect(drawer).toBeVisible();

  await drawer.getByTestId("triage-wont-fix").click();
  await drawer.getByTestId("confirm-triage-submit").click();
  await expect(drawer.getByText("Won't fix", { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(drawer).toHaveCount(0);

  // Persist across reload
  await page.reload();
  await expect(page.getByText("Won't fix", { exact: true }).first()).toBeVisible();

  // Finding Detail page: Reopen -> False Positive (blocks Generate Fix) -> Reopen -> Re-verify Now
  await page.goto(`/issues/${seeded.findingGenerateId}`);
  await page.getByTestId("triage-reopen").click();
  await expect(page.getByTestId("generate-fix")).toBeVisible();

  await page.getByTestId("triage-false-positive").click();
  await page.getByTestId("confirm-triage-submit").click();
  await expect(page.getByText("False positive", { exact: true })).toBeVisible();
  await expect(page.getByTestId("generate-fix")).toHaveCount(0);

  const fixDismissedResp = await page.request.post(
    `/api/v1/findings/${seeded.findingGenerateId}/fix`,
    { data: {} },
  );
  expect(fixDismissedResp.status()).toBe(409);

  await page.getByTestId("triage-reopen").click();
  await expect(page.getByTestId("generate-fix")).toBeVisible();

  // Re-verify Now produces a valid /pentests/<scanId> link (never broken /scans/<scanId>)
  await page.getByTestId("reverify-now").click();
  const trackLink = page.getByRole("link", { name: "Track re-verify scan" });
  await expect(trackLink).toBeVisible();
  await expect(trackLink).toHaveAttribute("href", /^\/pentests\/[0-9a-f-]+$/);
  await trackLink.click();
  await expect(page).toHaveURL(/\/pentests\/[0-9a-f-]+$/);
  await expect(page.getByTestId("scan-status")).toHaveText("Queued");

  // Deleting domain with an active queued scan stops/cancels the scan cleanly
  await page.goto(`/domains/${seeded.domainId}?tab=danger`);
  await page.getByTestId("delete-domain-detail").click();
  await page.getByTestId("confirm-typing").fill(seeded.domainName);
  await page.getByRole("button", { name: "Permanently delete domain" }).click();
  await expect(page).toHaveURL(/\/domains$/);
  await expect(page.getByText(seeded.domainName)).toHaveCount(0);

  expect(pageErrors).toEqual([]);
});
