import { expect, test } from "@playwright/test";
import {
  STORAGE_KEY,
  createConfirmedUser,
  injectSession,
  mintSession,
} from "./helpers";

/**
 * Auth lifecycle, protected route redirects, active shell navigation,
 * explicit Sign-Out session clearing, and honest fresh-workspace empty states.
 *
 * Scope note (plan.md §2, §7): password reset and payment/checkout flows are
 * explicitly N/A in v1 Beta (GitHub OAuth only, beta free plan).
 */

const PROTECTED_ROUTES = [
  "/dashboard",
  "/onboarding",
  "/domains",
  "/domains/new",
  "/pentests",
  "/issues",
  "/pr-reviews",
  "/settings",
] as const;

test("anonymous access to protected routes and BFF APIs is redirected or rejected cleanly", async ({
  page,
}) => {
  const pageErrors: Error[] = [];
  page.on("pageerror", (err) => pageErrors.push(err));

  // Root redirects to /sign-in when unauthenticated
  await page.goto("/");
  await expect(page).toHaveURL(/\/sign-in\?next=%2F$/);
  await expect(page.getByTestId("oauth-github")).toBeVisible();
  // v1 scope: GitHub OAuth only; password reset and payment/checkout are N/A
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.locator('input[type="email"]')).toHaveCount(0);
  await expect(page.getByText(/forgot password|reset password|checkout|credit card/i)).toHaveCount(0);

  for (const route of PROTECTED_ROUTES) {
    await page.goto(route);
    const expectedNext = encodeURIComponent(route);
    await expect(page).toHaveURL(new RegExp(`/sign-in\\?next=${expectedNext}$`));
    await expect(page.getByTestId("oauth-github")).toBeVisible();
  }

  for (const apiPath of ["/api/v1/me", "/api/v1/domains", "/api/v1/findings", "/api/v1/patches"]) {
    const resp = await page.request.get(apiPath);
    expect(resp.status(), `${apiPath} should reject anonymous callers`).toBe(401);
    expect(resp.headers()["cache-control"]).toBe("no-store");
    expect(resp.headers()["x-request-id"]).toBeTruthy();
    const body = (await resp.json()) as { error?: { code?: string } };
    expect(body.error?.code).toBe("UNAUTHENTICATED");
  }

  expect(pageErrors).toEqual([]);
});

test("authenticated navigation, honest fresh-workspace empty states, and explicit sign-out", async ({
  page,
}) => {
  const pageErrors: Error[] = [];
  page.on("pageerror", (err) => pageErrors.push(err));

  const suffix = Math.random().toString(36).slice(2, 10);
  const email = await createConfirmedUser(`e2e-auth-${suffix}`);
  const session = await mintSession(email);
  await injectSession(page, session);

  // 1. Dashboard empty state (honest zero-domain state, no fake score)
  await page.goto("/dashboard");
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await expect(page.getByTestId("dashboard-empty")).toBeVisible();
  await expect(page.getByTestId("run-scan")).toHaveAttribute("aria-disabled", "true");
  await expect(page.getByTestId("quota-meter")).toContainText("0/5");
  await expect(page.getByText(/100%\s*secure|hacker-proof/i)).toHaveCount(0);
  await expect(page.getByText(/\/100/)).toHaveCount(0);

  const nav = page.locator("aside nav[aria-label='Primary']");

  // 2. Navigate via sidebar across every core section and check honest empty states
  await nav.getByRole("link", { name: "Domains" }).click();
  await expect(page).toHaveURL(/\/domains$/);
  await expect(nav.getByRole("link", { name: "Domains" })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("heading", { name: "Add your first domain" })).toBeVisible();
  await expect(page.getByText("0 of 2 domains")).toBeVisible();
  await expect(page.getByTestId("add-domain-empty")).toBeVisible();

  await nav.getByRole("link", { name: "Pentests" }).click();
  await expect(page).toHaveURL(/\/pentests$/);
  await expect(nav.getByRole("link", { name: "Pentests" })).toHaveAttribute("aria-current", "page");
  await expect(page.getByTestId("pentests-empty")).toBeVisible();

  await nav.getByRole("link", { name: "Issues" }).click();
  await expect(page).toHaveURL(/\/issues$/);
  await expect(nav.getByRole("link", { name: "Issues" })).toHaveAttribute("aria-current", "page");
  await expect(page.getByTestId("issues-empty")).toBeVisible();

  await nav.getByRole("link", { name: "PR Reviews" }).click();
  await expect(page).toHaveURL(/\/pr-reviews$/);
  await expect(nav.getByRole("link", { name: "PR Reviews" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(page.getByTestId("pr-reviews-empty")).toBeVisible();

  await nav.getByRole("link", { name: "Settings" }).click();
  await expect(page).toHaveURL(/\/settings$/);
  await expect(nav.getByRole("link", { name: "Settings" })).toHaveAttribute("aria-current", "page");
  await expect(page.getByTestId("settings-panel-profile")).toBeVisible();

  await page.getByTestId("settings-tab-workspace").click();
  await expect(page.getByTestId("settings-panel-workspace")).toContainText("0 / 2");
  await expect(page.getByTestId("settings-panel-workspace")).toContainText("0 / 5");

  await page.getByTestId("settings-tab-github").click();
  await expect(page.getByTestId("github-disconnected-state")).toBeVisible();

  await page.getByTestId("settings-tab-danger").click();
  await expect(page.getByText("No domains registered in this workspace.")).toBeVisible();

  // 3. Explicit Sign-Out clears cookies + localStorage and re-enforces protected redirects
  await page.locator("aside").getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/sign-in$/);
  await expect(page.getByTestId("oauth-github")).toBeVisible();

  // Wait until @supabase/ssr auth cookie is cleared
  await expect
    .poll(async () => {
      const cookies = await page.context().cookies();
      return cookies.some((c) => c.name === STORAGE_KEY || c.name.startsWith(`${STORAGE_KEY}.`));
    })
    .toBe(false);

  const meAfterSignOut = await page.request.get("/api/v1/me");
  expect(meAfterSignOut.status()).toBe(401);

  for (const route of ["/dashboard", "/domains", "/pentests", "/issues", "/pr-reviews", "/settings"]) {
    await page.goto(route);
    await expect(page).toHaveURL(/\/sign-in\?next=/);
  }

  expect(pageErrors).toEqual([]);
});
