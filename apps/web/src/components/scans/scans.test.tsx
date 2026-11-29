import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: vi.fn(),
    replace: vi.fn(),
    refresh: vi.fn(),
  }),
  usePathname: () => "/pentests",
  useSearchParams: () => new URLSearchParams(),
}));

import { CoverageReceiptPanel } from "@/components/scans/coverage-receipt-panel";
import { ScanLaunchPanel } from "@/components/scans/scan-launch-panel";
import { parseCoverageReceipt } from "@/lib/coverage";
import type { DomainOut, UsageOut } from "@/lib/api/types";

const USAGE: UsageOut = {
  domains_used: 1,
  domains_limit: 2,
  scans_used: 1,
  scans_per_month: 5,
  period_start: "2026-11-01T00:00:00Z",
  period_end: "2026-12-01T00:00:00Z",
};

function makeDomain(environment: "staging" | "production"): DomainOut {
  return {
    id: `dom-${environment}`,
    name: `${environment}.example.com`,
    environment,
    verification_status: "verified",
    verified_at: "2026-11-29T10:00:00Z",
    verification_method: "dns_txt",
    verification: null,
    consent_required: false,
    consent_recorded: true,
    consent_version: "2026-11-v1",
    consent_at: "2026-11-29T10:05:00Z",
    next_scan_at: null,
    auth_config: { configured: false },
    created_at: "2026-11-29T09:50:00Z",
    updated_at: "2026-11-29T10:05:00Z",
  };
}

describe("ScanLaunchPanel and CoverageReceiptPanel", () => {
  it("explicitly locks Deep Mode on production domains while enabling it on staging", () => {
    const prodHtml = renderToStaticMarkup(
      <ScanLaunchPanel domain={makeDomain("production")} usage={USAGE} />,
    );
    expect(prodHtml).toContain("data-testid=\"deep-mode-locked\"");
    expect(prodHtml).toContain("Locked on Production");
    expect(prodHtml).toContain("Deep Mode is prevented on production domains");
    expect(prodHtml).toMatch(/<input[^>]*disabled=""[^>]*data-testid="policy-deep"/);
    expect(prodHtml).toContain("Run Safe scan");

    const stagingHtml = renderToStaticMarkup(
      <ScanLaunchPanel domain={makeDomain("staging")} usage={USAGE} />,
    );
    expect(stagingHtml).not.toContain("Locked on Production");
    expect(stagingHtml).toContain("Run Deep scan");
  });

  it("renders full CoverageReceipt outcomes and honest zero-findings headline", () => {
    const receipt = parseCoverageReceipt({
      target: "staging.example.com",
      mode: "deep",
      environment: "staging",
      request_budget: 600,
      requests_used: 95,
      recon_request_budget: 80,
      recon_requests_used: 15,
      playbook_requests_used: 80,
      endpoint_budget: 100,
      endpoints_discovered: 4,
      endpoints_scanned: 1,
      endpoints_skipped: 1,
      endpoints_capped: 1,
      endpoints_failed: 1,
      capped: true,
      cap_reason: "request_budget_exhausted",
      reachable: true,
      discovery: [{ kind: "seed", path: "/", status: "found", detail: "HTTP 200" }],
      entries: [
        {
          method: "GET",
          path: "/health",
          source: "seed",
          outcome: "scanned",
          status_code: 200,
          tests_run: 6,
          findings: 0,
        },
        {
          method: "GET",
          path: "/admin",
          source: "crawl",
          outcome: "skipped",
          reason: "auth_required",
          status_code: 401,
          tests_run: 0,
          findings: 0,
        },
        {
          method: "GET",
          path: "/export",
          source: "crawl",
          outcome: "capped",
          reason: "request_budget_exhausted",
          tests_run: 0,
          findings: 0,
        },
        {
          method: "GET",
          path: "/broken",
          source: "crawl",
          outcome: "failed",
          reason: "request_error",
          status_code: 502,
          tests_run: 1,
          findings: 0,
        },
      ],
      skipped_by_reason: { auth_required: 1 },
      refusals_by_reason: { destructive_payload_refused: 1 },
      notes: ["payload_refused:destructive_payload_refused"],
    });

    const html = renderToStaticMarkup(
      <CoverageReceiptPanel
        domainId="dom-staging"
        scanStatus="partial"
        receipt={receipt}
        findingsCount={0}
      />,
    );

    expect(html).toContain("data-testid=\"coverage-receipt\"");
    expect(html).toContain("No vulnerabilities detected within tested scope.");
    expect(html).not.toMatch(/100%\s*secure|hacker-proof/i);
    expect(html).toContain("auth_required");
    expect(html).toContain("request_budget_exhausted");
    expect(html).toContain("destructive_payload_refused");
    expect(html).toContain("/broken");
    expect(html).toContain("Add optional test credentials");
  });
});
