import { describe, expect, it } from "vitest";
import nextConfig from "../../next.config";
import { buildContentSecurityPolicy, buildSecurityHeaders } from "./security-headers";

describe("Next.js security headers & source map hardening", () => {
  it("disables production browser source maps and X-Powered-By", () => {
    expect(nextConfig.productionBrowserSourceMaps).toBe(false);
    expect(nextConfig.poweredByHeader).toBe(false);
  });

  it("emits defensive headers across all routes", async () => {
    const rules = await nextConfig.headers?.();
    expect(rules).toBeDefined();
    expect(rules?.length).toBeGreaterThan(0);

    const rootRule = rules?.find((rule) => rule.source === "/:path*");
    expect(rootRule).toBeDefined();

    const byKey = new Map(
      (rootRule?.headers ?? []).map((h) => [h.key.toLowerCase(), h.value]),
    );
    expect(byKey.get("x-content-type-options")).toBe("nosniff");
    expect(byKey.get("referrer-policy")).toBe("strict-origin-when-cross-origin");
    expect(byKey.get("x-frame-options")).toBe("DENY");
    expect(byKey.get("permissions-policy")).toContain("camera=()");
    expect(byKey.get("content-security-policy")).toContain("frame-ancestors 'none'");
  });

  it("enforces HSTS and omits unsafe-eval in HTTPS production", () => {
    const headers = buildSecurityHeaders({
      isDev: false,
      supabaseUrl: "https://example-project.supabase.co",
      appUrl: "https://app.mirsad.example",
    });
    const byKey = new Map(headers.map((h) => [h.key.toLowerCase(), h.value]));

    expect(byKey.get("strict-transport-security")).toBe(
      "max-age=63072000; includeSubDomains",
    );
    const csp = byKey.get("content-security-policy") ?? "";
    expect(csp).not.toContain("'unsafe-eval'");
    expect(csp).toContain("https://example-project.supabase.co");
    expect(csp).toContain("wss://example-project.supabase.co");
    expect(csp).toContain("upgrade-insecure-requests");
  });

  it("omits upgrade-insecure-requests for loopback HTTP E2E targets", () => {
    const csp = buildContentSecurityPolicy({
      isDev: false,
      supabaseUrl: "http://127.0.0.1:54321",
      appUrl: "http://127.0.0.1:3000",
    });
    expect(csp).toContain("http://127.0.0.1:54321");
    expect(csp).toContain("ws://127.0.0.1:54321");
    expect(csp).not.toContain("upgrade-insecure-requests");
  });
});
