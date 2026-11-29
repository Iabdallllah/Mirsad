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
});
