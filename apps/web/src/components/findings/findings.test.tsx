import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: vi.fn(),
    replace: vi.fn(),
    refresh: vi.fn(),
  }),
  usePathname: () => "/issues",
  useSearchParams: () => new URLSearchParams(),
}));

import { FindingDetailContent } from "@/components/findings/finding-detail-content";
import { IssuesWorkspace } from "@/components/findings/issues-workspace";
import type { DomainOut, FindingOut } from "@/lib/api/types";

const DOMAIN: DomainOut = {
  id: "dom-1",
  name: "staging.example.com",
  environment: "staging",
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

const CONFIRMED_FINDING: FindingOut = {
  id: "find-confirmed",
  domain_id: "dom-1",
  first_seen_scan_id: "scan-1",
  last_seen_scan_id: "scan-1",
  fingerprint: "fp-sql-12345",
  vuln_type: "sql_injection",
  severity: "critical",
  confidence: "confirmed",
  status: "open",
  endpoint_path: "/api/items",
  http_method: "GET",
  parameter: "q",
  title: "SQL injection in search query",
  description: "Repeatable database error triggered by quote payload.",
  impact: "Arbitrary query execution risk.",
  owasp_category: "A03:2021 - Injection",
  evidence: {
    kind: "sql_injection",
    technique: "error_based",
    request_url: "https://staging.example.com/api/items?q=[REDACTED]",
    repeatable: true,
  },
  verified_at: null,
  created_at: "2026-11-29T11:00:00Z",
  updated_at: "2026-11-29T11:00:00Z",
};

const SUSPECTED_FINDING: FindingOut = {
  ...CONFIRMED_FINDING,
  id: "find-suspected",
  fingerprint: "fp-bola-999",
  vuln_type: "bola_idor",
  severity: "high",
  confidence: "suspected",
  endpoint_path: "/api/orders/1001",
  title: "Possible broken object-level authorization",
  evidence: {
    kind: "bola_idor",
    confirmation_requires_second_identity: true,
  },
};

describe("Findings workspace and detail components", () => {
  it("separates Confirmed and Suspected issues with clear confidence badges", () => {
    const html = renderToStaticMarkup(
      <IssuesWorkspace
        initialItems={[CONFIRMED_FINDING, SUSPECTED_FINDING]}
        initialNextCursor={null}
        domains={[DOMAIN]}
        hasAnyScans={true}
        latestScanId="scan-1"
        filters={{
          domainId: "",
          severity: "",
          status: "",
          confidence: "",
          vulnType: "",
          endpoint: "",
        }}
      />,
    );

    expect(html).toContain("Confirmed issues (1)");
    expect(html).toContain("Suspected · Informational signals (1)");
    expect(html).toContain("data-testid=\"confidence-confirmed\"");
    expect(html).toContain("data-testid=\"confidence-suspected\"");
    expect(html).toContain("SQL injection in search query");
    expect(html).toContain("Possible broken object-level authorization");
  });

  it("renders sanitized evidence, deduplication fingerprint, and PATCH triage controls", () => {
    const html = renderToStaticMarkup(
      <FindingDetailContent finding={CONFIRMED_FINDING} domain={DOMAIN} />,
    );

    expect(html).toContain("data-testid=\"finding-fingerprint\"");
    expect(html).toContain("fp-sql-12345");
    expect(html).toContain("data-testid=\"finding-evidence\"");
    expect(html).toContain("Tokens, cookies, PII, and raw bodies are redacted");
    expect(html).toContain("data-testid=\"triage-false-positive\"");
    expect(html).toContain("data-testid=\"triage-wont-fix\"");
  });
});
