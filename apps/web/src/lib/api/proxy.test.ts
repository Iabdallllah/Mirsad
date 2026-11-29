import { describe, expect, it } from "vitest";
import {
  buildForwardHeaders,
  buildResponseHeaders,
  buildSafeProxyPath,
  resolveLockedUpstreamUrl,
} from "@/lib/api/proxy";

describe("BFF proxy path and origin locks", () => {
  it("accepts only declared /api/v1 resource routes", () => {
    expect(buildSafeProxyPath(["me"])).toBe("me");
    expect(buildSafeProxyPath(["domains"])).toBe("domains");
    expect(buildSafeProxyPath(["domains", "dom-123", "verify"])).toBe(
      "domains/dom-123/verify",
    );
    expect(buildSafeProxyPath(["scans", "scan-123", "cancel"])).toBe(
      "scans/scan-123/cancel",
    );
    expect(buildSafeProxyPath(["findings", "find-123"])).toBe("findings/find-123");
  });

  it("blocks path traversal, encoded dots, backslashes, and unallowlisted paths", () => {
    expect(buildSafeProxyPath(["domains", "..", "me"])).toBeNull();
    expect(buildSafeProxyPath(["domains", "%2e%2e"])).toBeNull();
    expect(buildSafeProxyPath(["domains", "a\\b"])).toBeNull();
    expect(buildSafeProxyPath(["domains", "dom-1", "unknown"])).toBeNull();
    expect(buildSafeProxyPath(["webhooks", "github"])).toBeNull();
    expect(buildSafeProxyPath(["ready"])).toBeNull();
    expect(buildSafeProxyPath(["domains", "dom-1", "verify", "extra"])).toBeNull();
  });

  it("locks resolved upstream URLs to the configured FastAPI origin and base path", () => {
    const url = resolveLockedUpstreamUrl(
      "http://127.0.0.1:8000/api/v1/",
      "domains/dom-1/scans",
      "?limit=10",
    );
    expect(url.toString()).toBe("http://127.0.0.1:8000/api/v1/domains/dom-1/scans?limit=10");

    expect(() =>
      resolveLockedUpstreamUrl("ftp://127.0.0.1:8000/api/v1", "me", ""),
    ).toThrow();
    expect(() =>
      resolveLockedUpstreamUrl("https://user:pass@api.example.com/api/v1", "me", ""),
    ).toThrow();
  });

  it("drops sensitive incoming headers and restricts forwarded/response headers", () => {
    const incoming = new Headers({
      Cookie: "sb-secret=123",
      Authorization: "Bearer client-spoof",
      Host: "evil.example",
      "X-Forwarded-For": "10.0.0.1",
      "Content-Type": "application/json",
      "Idempotency-Key": "idem-123",
    });

    const forwarded = buildForwardHeaders({
      accessToken: "server-verified-jwt",
      requestId: "req-1",
      incomingHeaders: incoming,
    });

    expect(forwarded.get("Authorization")).toBe("Bearer server-verified-jwt");
    expect(forwarded.get("Cookie")).toBeNull();
    expect(forwarded.get("Host")).toBeNull();
    expect(forwarded.get("X-Forwarded-For")).toBeNull();
    expect(forwarded.get("Idempotency-Key")).toBe("idem-123");
    expect(forwarded.get("Content-Type")).toBe("application/json");

    const resp = buildResponseHeaders(
      new Headers({
        "content-type": "application/json",
        "set-cookie": "leak=1",
        "x-internal-secret": "nope",
      }),
      "req-1",
    );
    expect(resp.get("set-cookie")).toBeNull();
    expect(resp.get("x-internal-secret")).toBeNull();
    expect(resp.get("cache-control")).toBe("no-store");
    expect(resp.get("content-type")).toBe("application/json");
  });
});
