import { describe, expect, it, vi } from "vitest";
import { ApiClientError, createApiClient, isApiClientError } from "@/lib/api/client";

describe("createApiClient", () => {
  it("targets /api/v1 paths, attaches Bearer token, and parses typed responses", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          items: [],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    const api = createApiClient({
      baseUrl: "http://127.0.0.1:8000/api/v1/",
      getAccessToken: () => "jwt-token-123",
      fetchFn: fetchMock,
    });

    const result = await api.listDomains();
    expect(result).toEqual({ items: [] });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("http://127.0.0.1:8000/api/v1/domains");
    expect(init?.method).toBe("GET");
    expect(init?.cache).toBe("no-store");
    expect(init?.headers).toMatchObject({
      Accept: "application/json",
      Authorization: "Bearer jwt-token-123",
    });
  });

  it("sends Idempotency-Key header when launching a scan", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          scan_id: "scan-1",
          domain_id: "dom-1",
          status: "queued",
          mode: "black_box",
          policy_mode: "safe",
          environment: "production",
          trigger: "manual",
          quota: { used: 1, limit: 5, period_end: "2026-12-01T00:00:00Z" },
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      ),
    );

    const api = createApiClient({ fetchFn: fetchMock });
    const created = await api.createScan(
      "dom-1",
      { trigger: "manual", mode: "black_box", policy_mode: "safe" },
      { idempotencyKey: "idem-key-001" },
    );

    expect(created.scan_id).toBe("scan-1");
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/v1/domains/dom-1/scans");
    expect(init?.method).toBe("POST");
    expect(init?.headers).toMatchObject({
      "Content-Type": "application/json",
      "Idempotency-Key": "idem-key-001",
    });
  });

  it("builds filtered query strings for findings and handles 204 responses", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ items: [], next_cursor: null }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }));

    const api = createApiClient({ fetchFn: fetchMock });
    await api.listFindings({
      domain_id: "dom-1",
      severity: "critical",
      confidence: "confirmed",
      status: "open",
      limit: 25,
    });
    await api.deleteDomain("dom-1");

    const [findingsUrl] = fetchMock.mock.calls[0];
    expect(String(findingsUrl)).toBe(
      "/api/v1/findings?domain_id=dom-1&severity=critical&confidence=confirmed&status=open&limit=25",
    );
    const [deleteUrl, deleteInit] = fetchMock.mock.calls[1];
    expect(deleteUrl).toBe("/api/v1/domains/dom-1");
    expect(deleteInit?.method).toBe("DELETE");
  });

  it("parses FastAPI error envelopes into ApiClientError with requestId", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          error: {
            code: "MODE_NOT_ALLOWED",
            message: "Deep Mode is not allowed on production targets.",
            details: { environment: "production" },
            request_id: "req-abc-123",
          },
        }),
        { status: 422, headers: { "Content-Type": "application/json" } },
      ),
    );

    const api = createApiClient({ fetchFn: fetchMock });
    try {
      await api.createScan("dom-prod", {
        trigger: "manual",
        mode: "black_box",
        policy_mode: "deep",
      });
      throw new Error("Expected error");
    } catch (err) {
      expect(isApiClientError(err)).toBe(true);
      if (err instanceof ApiClientError) {
        expect(err.status).toBe(422);
        expect(err.code).toBe("MODE_NOT_ALLOWED");
        expect(err.message).toBe("Deep Mode is not allowed on production targets.");
        expect(err.details).toEqual({ environment: "production" });
        expect(err.requestId).toBe("req-abc-123");
      }
    }
  });

  it("calls scan diff, retest with Idempotency-Key, and downloads PDF/SARIF reports", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            scan_id: "scan-2",
            domain_id: "dom-1",
            scan_status: "completed",
            comparison_ready: true,
            has_baseline: true,
            baseline_scan: null,
            summary: {
              new_count: 1,
              persistent_count: 0,
              verified_fixed_count: 0,
              regression_count: 0,
              not_observed_count: 0,
              confirmed_new_count: 1,
              suspected_new_count: 0,
            },
            new: [],
            persistent: [],
            verified_fixed: [],
            regression: [],
            not_observed: [],
            honesty_note: null,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            scan_id: "scan-3",
            domain_id: "dom-1",
            status: "queued",
            mode: "black_box",
            policy_mode: "safe",
            environment: "production",
            trigger: "manual",
            parent_scan_id: "scan-2",
            quota: { used: 2, limit: 5, period_end: "2026-12-01T00:00:00Z" },
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response("%PDF-1.4 mock", {
          status: 200,
          headers: {
            "Content-Type": "application/pdf",
            "Content-Disposition": 'attachment; filename="mirsad-scan-2.pdf"',
          },
        }),
      )
      .mockResolvedValueOnce(
        new Response('{"version":"2.1.0","runs":[]}', {
          status: 200,
          headers: {
            "Content-Type": "application/sarif+json",
            "Content-Disposition": 'attachment; filename="mirsad-scan-2.sarif.json"',
          },
        }),
      );

    const api = createApiClient({ fetchFn: fetchMock });

    const diff = await api.getScanDiff("scan-2", { base_scan_id: "scan-1" });
    expect(diff.summary.new_count).toBe(1);
    expect(String(fetchMock.mock.calls[0][0])).toBe(
      "/api/v1/scans/scan-2/diff?base_scan_id=scan-1",
    );

    const retest = await api.retestScan("scan-2", undefined, {
      idempotencyKey: "retest-key-1",
    });
    expect(retest.parent_scan_id).toBe("scan-2");
    expect(fetchMock.mock.calls[1][0]).toBe("/api/v1/scans/scan-2/retest");
    expect(fetchMock.mock.calls[1][1]?.headers).toMatchObject({
      "Idempotency-Key": "retest-key-1",
    });

    const pdf = await api.downloadScanReport("scan-2", "pdf");
    expect(pdf.filename).toBe("mirsad-scan-2.pdf");
    expect(pdf.contentType).toBe("application/pdf");

    const sarif = await api.downloadScanReport("scan-2", "sarif");
    expect(sarif.filename).toBe("mirsad-scan-2.sarif.json");
    expect(sarif.contentType).toBe("application/sarif+json");
  });

  it("calls GitHub installation, workspace rename, and domain repo linking endpoints", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ configured: true, app_slug: "mirsad", install_url: "https://github.com/apps/mirsad/installations/new?state=abc" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ id: "dom-1", name: "app.example.com", repo_connection: { id: "rc-1", installation_id: 9, repo_id: 77, repo_full_name: "acme/app", status: "connected" } }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ id: "ws-1", name: "Acme Security", plan: "beta", role: "owner", suspended_at: null }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const api = createApiClient({ fetchFn: fetchMock });

    const installUrl = await api.getGitHubInstallUrl();
    expect(installUrl.configured).toBe(true);
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/github/install-url");

    const linked = await api.linkDomainRepo("dom-1", { repo_connection_id: "rc-1" });
    expect(linked.repo_connection?.repo_full_name).toBe("acme/app");
    expect(fetchMock.mock.calls[1][0]).toBe("/api/v1/domains/dom-1/repo");
    expect(fetchMock.mock.calls[1][1]?.method).toBe("POST");

    await api.unlinkDomainRepo("dom-1");
    expect(fetchMock.mock.calls[2][0]).toBe("/api/v1/domains/dom-1/repo");
    expect(fetchMock.mock.calls[2][1]?.method).toBe("DELETE");

    const ws = await api.updateWorkspace({ name: "Acme Security" });
    expect(ws.name).toBe("Acme Security");
    expect(fetchMock.mock.calls[3][0]).toBe("/api/v1/workspace");
    expect(fetchMock.mock.calls[3][1]?.method).toBe("PATCH");
  });
});
