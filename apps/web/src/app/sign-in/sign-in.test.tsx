import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(),
}));

import SignInPage from "@/app/sign-in/page";

describe("SignInPage", () => {
  it("renders centered card layout with floating brand mark, GitHub CTA, and no password fields", async () => {
    const element = await SignInPage({ searchParams: Promise.resolve({}) });
    const html = renderToStaticMarkup(element);

    expect(html).toContain("data-testid=\"signin-brand-mark\"");
    expect(html).toContain("Sign in to Mirsad");
    expect(html).toContain("Continue with GitHub");
    expect(html).toContain("href=\"/terms\"");
    expect(html).toContain("href=\"/privacy\"");
    expect(html).not.toContain("type=\"password\"");
    expect(html).not.toContain("type=\"email\"");
  });

  it("renders accessible error and session-expired states", async () => {
    const errorHtml = renderToStaticMarkup(
      await SignInPage({ searchParams: Promise.resolve({ error: "oauth" }) }),
    );
    expect(errorHtml).toContain("role=\"alert\"");
    expect(errorHtml).toContain("GitHub sign-in was cancelled or failed.");

    const expiredHtml = renderToStaticMarkup(
      await SignInPage({ searchParams: Promise.resolve({ reason: "expired" }) }),
    );
    expect(expiredHtml).toContain("Your session expired.");
  });
});
