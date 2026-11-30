import { expect, test } from "@playwright/test";
import {
  createConfirmedUser,
  injectSession,
  mintSession,
  seedBlueAgentScenarioInTestDb,
  seedCompletedScanAndFindingsInTestDb,
  seedVerifiedConsentedDomainInTestDb,
} from "./helpers";

/**
 * Critical two-user cross-tenant authorization boundaries (AGENTS.md §5, §10):
 * - Provisions isolated User A and User B in separate workspaces.
 * - Verifies via authenticated BFF calls (/api/v1/*) AND browser UI that User B is
 *   denied (404/403 or honest not-found UI) for every view, mutation, scan,
 *   cancel, retest, PDF/SARIF download, finding triage, and PR/patch action
 *   targeting User A's resources.
 */

test("cross-tenant User B cannot view, mutate, scan, export, or patch User A resources", async ({
  browser,
}) => {
  const suffix = Math.random().toString(36).slice(2, 10);
  const emailA = await createConfirmedUser(`e2e-tenant-a-${suffix}`);
  const emailB = await createConfirmedUser(`e2e-tenant-b-${suffix}`);

  const sessionA = await mintSession(emailA);
  const sessionB = await mintSession(emailB);

  // Seed User A with a GitHub installation, linked domain, completed/partial scan, findings, and Draft PR
  const blueA = await seedBlueAgentScenarioInTestDb({ email: emailA });
  const scanFixtureA = await seedCompletedScanAndFindingsInTestDb({
    domainId: blueA.domainId,
    domainName: blueA.domainName,
  });

  // Seed User B with their own distinct verified domain so User B can also test cross-tenant repo-linking
  const domainBName = `tenant-b-${suffix}.example.com`;
  const tenantB = await seedVerifiedConsentedDomainInTestDb({
    email: emailB,
    domainName: domainBName,
    environment: "staging",
  });

  const ctxA = await browser.newContext();
  const ctxB = await browser.newContext();

  try {
    const pageA = await ctxA.newPage();
    const pageB = await ctxB.newPage();
    const pageBErrors: Error[] = [];
    pageB.on("pageerror", (err) => pageBErrors.push(err));

    await injectSession(pageA, sessionA);
    await injectSession(pageB, sessionB);

    // Ensure User A can access their resources via BFF before testing User B
    const meA = await pageA.request.get("/api/v1/me");
    expect(meA.status()).toBe(200);
    const domainACheck = await pageA.request.get(`/api/v1/domains/${blueA.domainId}`);
    expect(domainACheck.status()).toBe(200);

    // Ensure User B is authenticated in their own isolated workspace
    await pageB.goto("/dashboard");
    await expect(pageB.getByRole("heading", { name: "Dashboard" })).toBeVisible();

    // -----------------------------------------------------------------------
    // 1. Authenticated BFF API calls (/api/v1/*) as User B against User A IDs
    // -----------------------------------------------------------------------
    const listDomainsB = await pageB.request.get("/api/v1/domains");
    expect(listDomainsB.status()).toBe(200);
    const domainsBodyB = (await listDomainsB.json()) as { items: { id: string; name: string }[] };
    expect(domainsBodyB.items.map((d) => d.id)).not.toContain(blueA.domainId);
    expect(domainsBodyB.items.map((d) => d.name)).not.toContain(blueA.domainName);

    const listFindingsB = await pageB.request.get(
      `/api/v1/findings?domain_id=${encodeURIComponent(blueA.domainId)}`,
    );
    expect(listFindingsB.status()).toBe(200);
    expect(((await listFindingsB.json()) as { items: unknown[] }).items).toEqual([]);

    const listPatchesB = await pageB.request.get(
      `/api/v1/patches?domain_id=${encodeURIComponent(blueA.domainId)}`,
    );
    expect(listPatchesB.status()).toBe(200);
    expect(((await listPatchesB.json()) as { items: unknown[] }).items).toEqual([]);

    const listReposB = await pageB.request.get("/api/v1/repos");
    expect(listReposB.status()).toBe(200);
    const reposBodyB = (await listReposB.json()) as { items: { id: string }[] };
    expect(reposBodyB.items.map((r) => r.id)).not.toContain(blueA.repoConnectionId);

    const listInstB = await pageB.request.get("/api/v1/github/installations");
    expect(listInstB.status()).toBe(200);
    const instBodyB = (await listInstB.json()) as { items: { id: string }[] };
    expect(instBodyB.items.map((i) => i.id)).not.toContain(blueA.installationRecordId);

    // Client-supplied workspace_id parameter must never switch tenant scope (AGENTS.md §5)
    const spoofedMe = await pageB.request.get(
      `/api/v1/me?workspace_id=${encodeURIComponent(blueA.workspaceId)}`,
    );
    expect(spoofedMe.status()).toBe(200);
    const spoofedMeBody = (await spoofedMe.json()) as { workspace: { id: string } };
    expect(spoofedMeBody.workspace.id).toBe(tenantB.workspaceId);
    expect(spoofedMeBody.workspace.id).not.toBe(blueA.workspaceId);

    // Exhaustive cross-tenant read/mutate/scan/retest/export/patch denials
    const deniedCalls: Array<{
      name: string;
      run: () => Promise<import("@playwright/test").APIResponse>;
    }> = [
      {
        name: "GET domainA",
        run: () => pageB.request.get(`/api/v1/domains/${blueA.domainId}`),
      },
      {
        name: "PATCH domainA",
        run: () =>
          pageB.request.patch(`/api/v1/domains/${blueA.domainId}`, {
            data: { environment: "production" },
          }),
      },
      {
        name: "DELETE domainA",
        run: () => pageB.request.delete(`/api/v1/domains/${blueA.domainId}`),
      },
      {
        name: "GET domainA verification",
        run: () => pageB.request.get(`/api/v1/domains/${blueA.domainId}/verification`),
      },
      {
        name: "POST domainA verify",
        run: () =>
          pageB.request.post(`/api/v1/domains/${blueA.domainId}/verify`, {
            data: { method: "dns_txt" },
          }),
      },
      {
        name: "POST domainA consent",
        run: () =>
          pageB.request.post(`/api/v1/domains/${blueA.domainId}/consent`, {
            data: { accepted: true, consent_version: "2026-11-v1" },
          }),
      },
      {
        name: "PUT domainA auth-config",
        run: () =>
          pageB.request.put(`/api/v1/domains/${blueA.domainId}/auth-config`, {
            data: { type: "bearer", value: "attacker-token" },
          }),
      },
      {
        name: "DELETE domainA auth-config",
        run: () => pageB.request.delete(`/api/v1/domains/${blueA.domainId}/auth-config`),
      },
      {
        name: "POST domainA repo link",
        run: () =>
          pageB.request.post(`/api/v1/domains/${blueA.domainId}/repo`, {
            data: { repo_connection_id: blueA.repoConnectionId },
          }),
      },
      {
        name: "POST domainB linking User A repoA",
        run: () =>
          pageB.request.post(`/api/v1/domains/${tenantB.domainId}/repo`, {
            data: { repo_connection_id: blueA.repoConnectionId },
          }),
      },
      {
        name: "DELETE domainA repo",
        run: () => pageB.request.delete(`/api/v1/domains/${blueA.domainId}/repo`),
      },
      {
        name: "GET domainA scans",
        run: () => pageB.request.get(`/api/v1/domains/${blueA.domainId}/scans`),
      },
      {
        name: "POST domainA create scan",
        run: () =>
          pageB.request.post(`/api/v1/domains/${blueA.domainId}/scans`, {
            data: { trigger: "manual", mode: "black_box", policy_mode: "safe" },
          }),
      },
      {
        name: "GET scanA",
        run: () => pageB.request.get(`/api/v1/scans/${scanFixtureA.scanId}`),
      },
      {
        name: "GET scanA events",
        run: () => pageB.request.get(`/api/v1/scans/${scanFixtureA.scanId}/events`),
      },
      {
        name: "GET scanA diff",
        run: () => pageB.request.get(`/api/v1/scans/${scanFixtureA.scanId}/diff`),
      },
      {
        name: "POST scanA cancel",
        run: () => pageB.request.post(`/api/v1/scans/${scanFixtureA.scanId}/cancel`),
      },
      {
        name: "POST scanA retest",
        run: () =>
          pageB.request.post(`/api/v1/scans/${scanFixtureA.scanId}/retest`, { data: {} }),
      },
      {
        name: "GET scanA PDF report",
        run: () => pageB.request.get(`/api/v1/scans/${scanFixtureA.scanId}/report/pdf`),
      },
      {
        name: "GET scanA SARIF report",
        run: () => pageB.request.get(`/api/v1/scans/${scanFixtureA.scanId}/report/sarif`),
      },
      {
        name: "GET findingA",
        run: () => pageB.request.get(`/api/v1/findings/${scanFixtureA.confirmedFindingId}`),
      },
      {
        name: "PATCH findingA triage",
        run: () =>
          pageB.request.patch(`/api/v1/findings/${scanFixtureA.confirmedFindingId}`, {
            data: { status: "false_positive" },
          }),
      },
      {
        name: "POST findingA generate fix",
        run: () =>
          pageB.request.post(`/api/v1/findings/${blueA.findingGenerateId}/fix`, {
            data: {},
          }),
      },
      {
        name: "POST findingA regenerate fix",
        run: () =>
          pageB.request.post(`/api/v1/findings/${blueA.findingPrId}/regenerate-fix`, {
            data: {},
          }),
      },
      {
        name: "POST findingA reverify",
        run: () =>
          pageB.request.post(`/api/v1/findings/${scanFixtureA.confirmedFindingId}/reverify`),
      },
      {
        name: "GET patchA",
        run: () => pageB.request.get(`/api/v1/patches/${blueA.patchId}`),
      },
      {
        name: "POST installationA sync",
        run: () =>
          pageB.request.post(`/api/v1/github/installations/${blueA.installationRecordId}/sync`),
      },
      {
        name: "GET installationA repos",
        run: () =>
          pageB.request.get(`/api/v1/github/installations/${blueA.installationRecordId}/repos`),
      },
      {
        name: "DELETE installationA",
        run: () =>
          pageB.request.delete(`/api/v1/github/installations/${blueA.installationRecordId}`),
      },
    ];

    for (const check of deniedCalls) {
      const resp = await check.run();
      expect([403, 404], `${check.name} must deny cross-tenant access`).toContain(resp.status());
      const bodyText = await resp.text();
      expect(bodyText).not.toContain(blueA.domainName);
      expect(bodyText).not.toContain(blueA.repoFullName);
      expect(bodyText).not.toContain("sqlite3.OperationalError");
    }

    // -----------------------------------------------------------------------
    // 2. Browser UI checks as User B targeting User A's routes & deep links
    // -----------------------------------------------------------------------
    await pageB.goto(`/domains/${blueA.domainId}`);
    await expect(pageB.getByTestId("domain-not-found")).toBeVisible();
    await expect(pageB.locator("main")).not.toContainText(blueA.domainName);
    await expect(pageB.locator("main")).not.toContainText(blueA.repoFullName);

    await pageB.goto(`/domains/new?domainId=${blueA.domainId}`);
    await expect(pageB.getByTestId("domain-name-input")).toBeVisible();
    await expect(pageB.locator("main")).not.toContainText(blueA.domainName);

    await pageB.goto(`/pentests/${scanFixtureA.scanId}`);
    await expect(pageB.getByTestId("scan-not-found")).toBeVisible();
    await expect(pageB.locator("main")).not.toContainText(blueA.domainName);
    await expect(pageB.locator("main")).not.toContainText("SQL injection in item search");

    await pageB.goto(`/issues/${scanFixtureA.confirmedFindingId}`);
    await expect(pageB.getByTestId("issue-not-found")).toBeVisible();
    await expect(pageB.locator("main")).not.toContainText("SQL injection in item search");
    await expect(pageB.locator("main")).not.toContainText("sqlite3.OperationalError");

    await pageB.goto(`/pr-reviews/${blueA.patchId}`);
    await expect(pageB.getByTestId("pr-not-found")).toBeVisible();
    await expect(pageB.locator("main")).not.toContainText(blueA.repoFullName);
    await expect(pageB.locator("main")).not.toContainText("html.escape");

    // Scoped list views with ?domain=<domainA> must never expose User A's records
    for (const scopedRoute of [
      `/dashboard?domain=${blueA.domainId}`,
      `/pentests?domain=${blueA.domainId}`,
      `/issues?domain=${blueA.domainId}`,
    ]) {
      await pageB.goto(scopedRoute);
      await expect(pageB.locator("main")).toBeVisible();
      await expect(pageB.locator("main")).not.toContainText(blueA.domainName);
      await expect(pageB.locator("main")).not.toContainText("SQL injection in item search");
    }

    expect(pageBErrors).toEqual([]);

    // -----------------------------------------------------------------------
    // 3. Verify User A's resources are completely untouched after User B attempts
    // -----------------------------------------------------------------------
    const verifyDomainA = await pageA.request.get(`/api/v1/domains/${blueA.domainId}`);
    expect(verifyDomainA.status()).toBe(200);
    const domainAData = (await verifyDomainA.json()) as {
      environment: string;
      repo_connection: { id: string } | null;
    };
    expect(domainAData.environment).toBe("staging");
    expect(domainAData.repo_connection?.id).toBe(blueA.repoConnectionId);

    const verifyFindingA = await pageA.request.get(
      `/api/v1/findings/${scanFixtureA.confirmedFindingId}`,
    );
    expect(verifyFindingA.status()).toBe(200);
    expect(((await verifyFindingA.json()) as { status: string }).status).toBe("open");

    const verifyPatchA = await pageA.request.get(`/api/v1/patches/${blueA.patchId}`);
    expect(verifyPatchA.status()).toBe(200);
  } finally {
    await ctxA.close();
    await ctxB.close();
  }
});
