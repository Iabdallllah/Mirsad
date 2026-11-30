import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { createApiClient } from "@/lib/api/client";

const mockGetServerApiClient = vi.fn();

vi.mock("next/navigation", () => ({
  redirect: (url: string) => {
    throw new Error(`NEXT_REDIRECT:${url}`);
  },
  useRouter: () => ({
    push: vi.fn(),
    replace: vi.fn(),
    refresh: vi.fn(),
  }),
  usePathname: () => "/dashboard",
  useSearchParams: () => new URLSearchParams(),
}));

vi.mock("@/lib/api/server", () => ({
  getServerApiClient: (...args: unknown[]) => mockGetServerApiClient(...args),
}));

import DashboardPage from "./dashboard/page";
import DomainsPage from "./domains/page";
import DomainDetailPage from "./domains/[domainId]/page";
import PentestsPage from "./pentests/page";
import ScanDetailPage from "./pentests/[scanId]/page";
import IssuesPage from "./issues/page";
import IssueDetailPage from "./issues/[findingId]/page";
import PrReviewsPage from "./pr-reviews/page";
import PrReviewDetailPage from "./pr-reviews/[patchId]/page";
import SettingsPage from "./settings/page";
import { MobileDrawer } from "@/components/shell/mobile-drawer";

function mockApiWithFetch(fetchFn: typeof fetch) {
  mockGetServerApiClient.mockResolvedValue({
    api: createApiClient({
      baseUrl: "http://127.0.0.1:8000/api/v1",
      getAccessToken: () => "test-jwt",
      fetchFn,
    }),
    userId: "00000000-0000-4000-8000-000000000001",
    email: "owner@example.com",
    accessToken: "test-jwt",
  });
}

describe("SSR ErrorState resilience on 500, 502, and aborted upstream fetches", () => {
  const scenarios = [
    {
      label: "500 JSON envelope",
      makeFetch: (): typeof fetch => async () =>
        new Response(
          JSON.stringify({
            error: {
              code: "INTERNAL",
              message: "Upstream error during SSR load.",
              request_id: "req-ssr-500",
            },
          }),
          {
            status: 500,
            headers: { "Content-Type": "application/json", "x-request-id": "req-ssr-500" },
          },
        ),
      expectedSnippet: "req-ssr-500",
    },
    {
      label: "502 non-JSON HTML gateway response",
      makeFetch: (): typeof fetch => async () =>
        new Response("<html><body>502 Bad Gateway</body></html>", {
          status: 502,
          statusText: "Bad Gateway",
          headers: { "Content-Type": "text/html", "x-request-id": "req-ssr-502" },
        }),
      expectedSnippet: "req-ssr-502",
    },
    {
      label: "network connection failure",
      makeFetch: (): typeof fetch => async () => {
        throw new TypeError("fetch failed");
      },
      expectedSnippet: "Retry",
    },
  ] as const;

  for (const scenario of scenarios) {
    it(`renders retryable ErrorState without stack traces across all key views on ${scenario.label}`, async () => {
      mockApiWithFetch(scenario.makeFetch());

      const views = [
        await DashboardPage({ searchParams: Promise.resolve({}) }),
        await DomainsPage(),
        await DomainDetailPage({
          params: Promise.resolve({ domainId: "00000000-0000-4000-8000-000000000010" }),
          searchParams: Promise.resolve({}),
        }),
        await PentestsPage({ searchParams: Promise.resolve({}) }),
        await ScanDetailPage({
          params: Promise.resolve({ scanId: "00000000-0000-4000-8000-000000000020" }),
        }),
        await IssuesPage({ searchParams: Promise.resolve({}) }),
        await IssueDetailPage({
          params: Promise.resolve({ findingId: "00000000-0000-4000-8000-000000000030" }),
        }),
        await PrReviewsPage(),
        await PrReviewDetailPage({
          params: Promise.resolve({ patchId: "00000000-0000-4000-8000-000000000040" }),
        }),
        await SettingsPage({ searchParams: Promise.resolve({}) }),
      ];

      for (const element of views) {
        const html = renderToStaticMarkup(element);
        expect(html).toContain('role="alert"');
        expect(html).toContain("Retry");
        expect(html).toContain(scenario.expectedSnippet);
        expect(html).not.toContain("<html>");
        expect(html).not.toContain("TypeError");
        expect(html).not.toContain("at Object.");
        expect(html).not.toContain("node_modules");
      }
    });
  }

  it("renders honest not-found empty states when detail endpoints return 404 (cross-tenant denial)", async () => {
    mockApiWithFetch(async () =>
      new Response(
        JSON.stringify({
          error: { code: "NOT_FOUND", message: "Not found.", request_id: "req-404" },
        }),
        { status: 404, headers: { "Content-Type": "application/json" } },
      ),
    );

    const domainHtml = renderToStaticMarkup(
      await DomainDetailPage({
        params: Promise.resolve({ domainId: "00000000-0000-4000-8000-000000000010" }),
        searchParams: Promise.resolve({}),
      }),
    );
    expect(domainHtml).toContain('data-testid="domain-not-found"');

    const scanHtml = renderToStaticMarkup(
      await ScanDetailPage({
        params: Promise.resolve({ scanId: "00000000-0000-4000-8000-000000000020" }),
      }),
    );
    expect(scanHtml).toContain('data-testid="scan-not-found"');

    const issueHtml = renderToStaticMarkup(
      await IssueDetailPage({
        params: Promise.resolve({ findingId: "00000000-0000-4000-8000-000000000030" }),
      }),
    );
    expect(issueHtml).toContain('data-testid="issue-not-found"');

    const prHtml = renderToStaticMarkup(
      await PrReviewDetailPage({
        params: Promise.resolve({ patchId: "00000000-0000-4000-8000-000000000040" }),
      }),
    );
    expect(prHtml).toContain('data-testid="pr-not-found"');
  });

  it("renders MobileDrawer trigger with accessible label and >=44px touch target", () => {
    const html = renderToStaticMarkup(
      <MobileDrawer>
        <nav>Links</nav>
      </MobileDrawer>,
    );
    expect(html).toContain('aria-label="Open navigation menu"');
    expect(html).toContain("size-11");
  });
});
