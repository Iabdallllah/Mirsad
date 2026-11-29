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
import { ScanDetailView } from "@/components/scans/scan-detail-view";
import { ScanDiffPanel } from "@/components/scans/scan-diff-panel";
import { ScanLaunchPanel } from "@/components/scans/scan-launch-panel";
import { parseCoverageReceipt } from "@/lib/coverage";
import type { DomainOut, ScanDiffOut, ScanOut, UsageOut } from "@/lib/api/types";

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

  it("renders ScanDiffPanel classifications and ScanDetailView retest/report actions", () => {
    const scan: ScanOut = {
      id: "scan-2",
      domain_id: "dom-staging",
      mode: "black_box",
      policy_mode: "deep",
      environment: "staging",
      trigger: "manual",
      status: "completed",
      started_at: "2026-11-29T10:10:00Z",
      finished_at: "2026-11-29T10:12:00Z",
      coverage: null,
      score_before: null,
      score_after: null,
      llm_tokens: 1200,
      llm_calls: 2,
      cost_estimate_usd: 0.002,
      deterministic_ratio: 0.98,
      parent_scan_id: "scan-1",
      target_finding_id: null,
      error_code: null,
      error_message: null,
      created_at: "2026-11-29T10:10:00Z",
      updated_at: "2026-11-29T10:12:00Z",
    };

    const diff: ScanDiffOut = {
      scan_id: "scan-2",
      domain_id: "dom-staging",
      scan_status: "completed",
      comparison_ready: true,
      has_baseline: true,
      baseline_scan: {
        id: "scan-1",
        status: "completed",
        trigger: "manual",
        policy_mode: "deep",
        created_at: "2026-11-29T09:00:00Z",
        finished_at: "2026-11-29T09:02:00Z",
      },
      summary: {
        new_count: 1,
        persistent_count: 1,
        verified_fixed_count: 1,
        regression_count: 1,
        not_observed_count: 1,
        confirmed_new_count: 1,
        suspected_new_count: 0,
      },
      new: [
        {
          fingerprint: "fp-new-1234",
          finding_id: "f-new",
          category: "new",
          vuln_type: "sql_injection",
          severity: "critical",
          confidence: "confirmed",
          status: "open",
          title: "New SQLi finding",
          endpoint_path: "/api/items",
          http_method: "GET",
          parameter: "q",
          owasp_category: "A03:2021",
          first_seen_scan_id: "scan-2",
          last_seen_scan_id: "scan-2",
          verified_at: null,
        },
      ],
      persistent: [],
      verified_fixed: [],
      regression: [],
      not_observed: [],
      honesty_note: "Baseline findings not observed remain unverified.",
    };

    const diffHtml = renderToStaticMarkup(<ScanDiffPanel diff={diff} />);
    expect(diffHtml).toContain("data-testid=\"scan-diff\"");
    expect(diffHtml).toContain("data-testid=\"diff-new-count\"");
    expect(diffHtml).toContain("data-testid=\"diff-verified-fixed-count\"");
    expect(diffHtml).toContain("New SQLi finding");
    expect(diffHtml).toContain("Unverified absent findings");

    const detailHtml = renderToStaticMarkup(
      <ScanDetailView
        initialScan={scan}
        initialEvents={[]}
        domain={makeDomain("staging")}
        findings={[]}
        initialDiff={diff}
        usage={USAGE}
      />,
    );
    expect(detailHtml).toContain("data-testid=\"retest-scan\"");
    expect(detailHtml).toContain("data-testid=\"report-download\"");
    expect(detailHtml).toContain("data-testid=\"report-download-sarif\"");
    expect(detailHtml).toContain("data-testid=\"scan-diff\"");
  });
});
