import { describe, expect, it } from "vitest";
import type { ScanEventOut } from "@/lib/api/types";
import {
  buildPhaseTimeline,
  describeSkipReason,
  isTerminalScanStatus,
  parseCoverageReceipt,
} from "@/lib/coverage";

describe("parseCoverageReceipt", () => {
  it("parses complete CoverageReceipt with scanned, skipped, capped, failed, discovery, and refusals", () => {
    const parsed = parseCoverageReceipt({
      target: "staging.example.com",
      mode: "deep",
      environment: "staging",
      request_budget: 600,
      requests_used: 142,
      recon_request_budget: 80,
      recon_requests_used: 18,
      playbook_requests_used: 124,
      endpoint_budget: 100,
      endpoints_discovered: 5,
      endpoints_scanned: 2,
      endpoints_skipped: 1,
      endpoints_capped: 1,
      endpoints_failed: 1,
      capped: true,
      cap_reason: "request_budget_exhausted",
      reachable: true,
      discovery: [
        { kind: "openapi", path: "/openapi.json", status: "found", detail: "4 routes" },
      ],
      entries: [
        {
          method: "GET",
          path: "/api/items",
          source: "openapi",
          outcome: "scanned",
          status_code: 200,
          tests_run: 12,
          findings: 1,
        },
        {
          method: "DELETE",
          path: "/api/admin/users",
          source: "openapi",
          outcome: "skipped",
          reason: "destructive_path_skipped",
          tests_run: 0,
          findings: 0,
        },
        {
          method: "GET",
          path: "/api/reports",
          source: "crawl",
          outcome: "capped",
          reason: "request_budget_exhausted",
          tests_run: 0,
          findings: 0,
        },
        {
          method: "GET",
          path: "/api/flaky",
          source: "crawl",
          outcome: "failed",
          reason: "request_error",
          status_code: 502,
          tests_run: 1,
          findings: 0,
        },
      ],
      skipped_by_reason: { destructive_path_skipped: 1 },
      refusals_by_reason: { destructive_payload_refused: 2 },
      notes: ["payload_refused:destructive_payload_refused"],
    });

    expect(parsed).not.toBeNull();
    expect(parsed?.endpoints_scanned).toBe(2);
    expect(parsed?.endpoints_skipped).toBe(1);
    expect(parsed?.endpoints_capped).toBe(1);
    expect(parsed?.endpoints_failed).toBe(1);
    expect(parsed?.cap_reason).toBe("request_budget_exhausted");
    expect(parsed?.entries).toHaveLength(4);
    expect(parsed?.refusals_by_reason).toEqual({ destructive_payload_refused: 2 });
  });

  it("returns null for absent coverage", () => {
    expect(parseCoverageReceipt(null)).toBeNull();
    expect(parseCoverageReceipt(undefined)).toBeNull();
  });
});

describe("describeSkipReason and phase timeline", () => {
  it("translates backend skip reasons into explicit user-facing copy", () => {
    expect(describeSkipReason("safe_mode_method_blocked")).toContain("Safe Mode");
    expect(describeSkipReason("auth_required")).toContain("Authentication required");
  });

  it("marks queued scans and terminal states accurately", () => {
    expect(isTerminalScanStatus("queued")).toBe(false);
    expect(isTerminalScanStatus("running")).toBe(false);
    expect(isTerminalScanStatus("partial")).toBe(true);
    expect(isTerminalScanStatus("cancelled")).toBe(true);

    const events: ScanEventOut[] = [
      {
        id: "ev-2",
        scan_id: "s-1",
        phase: "llm_triage_and_prioritization",
        level: "warn",
        message: "LLM triage degraded to deterministic-only mode.",
        metadata: null,
        created_at: "2026-11-29T10:02:00Z",
      },
      {
        id: "ev-1",
        scan_id: "s-1",
        phase: "queued",
        level: "info",
        message: "Scan queued.",
        metadata: null,
        created_at: "2026-11-29T10:00:00Z",
      },
    ];

    const timeline = buildPhaseTimeline(
      {
        status: "partial",
        created_at: "2026-11-29T10:00:00Z",
        started_at: "2026-11-29T10:00:05Z",
        finished_at: "2026-11-29T10:03:00Z",
      },
      events,
    );
    expect(timeline.find((s) => s.id === "llm_triage_and_prioritization")?.state).toBe(
      "degraded",
    );
    expect(timeline.find((s) => s.id === "finalize")?.state).toBe("done");
  });
});
