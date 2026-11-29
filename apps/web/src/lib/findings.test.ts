import { describe, expect, it } from "vitest";
import type { FindingOut } from "@/lib/api/types";
import {
  buildFindingLifecycleSteps,
  describeVulnType,
  extractEvidenceFacts,
  partitionByConfidence,
  sortFindings,
} from "@/lib/findings";

function makeFinding(overrides: Partial<FindingOut> = {}): FindingOut {
  return {
    id: "find-1",
    domain_id: "dom-1",
    first_seen_scan_id: "scan-1",
    last_seen_scan_id: "scan-1",
    fingerprint: "fp-abc-123",
    vuln_type: "sql_injection",
    severity: "high",
    confidence: "confirmed",
    status: "open",
    endpoint_path: "/api/items",
    http_method: "GET",
    parameter: "q",
    title: "SQL injection",
    description: "Repeatable SQL error response.",
    impact: "Database exposure.",
    owasp_category: "A03:2021 - Injection",
    evidence: {
      kind: "sql_injection",
      technique: "error_based",
      request_url: "https://staging.example.com/api/items?q=%27",
      baseline_status: 200,
      probe_statuses: [500],
      repeatable: true,
    },
    verified_at: null,
    created_at: "2026-11-29T10:00:00Z",
    updated_at: "2026-11-29T10:00:00Z",
    ...overrides,
  };
}

describe("sortFindings and partitionByConfidence", () => {
  it("sorts by severity critical -> low then recency, and separates confirmed vs suspected", () => {
    const low = makeFinding({
      id: "f-low",
      severity: "low",
      confidence: "confirmed",
      created_at: "2026-11-29T12:00:00Z",
    });
    const crit = makeFinding({
      id: "f-crit",
      severity: "critical",
      confidence: "confirmed",
      created_at: "2026-11-29T09:00:00Z",
    });
    const susp = makeFinding({
      id: "f-susp",
      severity: "high",
      confidence: "suspected",
      vuln_type: "bola_idor",
      created_at: "2026-11-29T11:00:00Z",
    });

    const sorted = sortFindings([low, susp, crit]);
    expect(sorted.map((item) => item.id)).toEqual(["f-crit", "f-susp", "f-low"]);

    const grouped = partitionByConfidence([low, susp, crit]);
    expect(grouped.confirmed.map((item) => item.id)).toEqual(["f-crit", "f-low"]);
    expect(grouped.suspected.map((item) => item.id)).toEqual(["f-susp"]);
  });
});

describe("extractEvidenceFacts and lifecycle", () => {
  it("extracts sanitized evidence facts and formats vuln types", () => {
    expect(describeVulnType("bola_idor")).toBe("BOLA / IDOR");
    const facts = extractEvidenceFacts(makeFinding().evidence);
    expect(facts.some((f) => f.label === "Evidence kind" && f.value === "sql_injection")).toBe(
      true,
    );
    expect(facts.some((f) => f.label === "Detection technique" && f.value === "error_based")).toBe(
      true,
    );
  });

  it("reflects dismissed triage and verified fixed states in lifecycle steps", () => {
    const dismissed = buildFindingLifecycleSteps("false_positive");
    expect(dismissed.find((s) => s.id === "triaged")?.state).toBe("closed");

    const verified = buildFindingLifecycleSteps("verified_fixed");
    expect(verified.find((s) => s.id === "verified")?.state).toBe("current");
  });
});
