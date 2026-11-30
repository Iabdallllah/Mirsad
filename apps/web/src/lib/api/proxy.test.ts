import { describe, expect, it } from "vitest";
import {
  buildForwardHeaders,
  buildResponseHeaders,
  buildSafeProxyPath,
  getReportDownloadKind,
  isRouteMethodAllowed,
  isValidDownloadContentType,
  resolveLockedUpstreamUrl,
  sanitizeContentDisposition,
} from "@/lib/api/proxy";

describe("BFF proxy path and origin locks", () => {
  it("accepts only declared /api/v1 resource routes including diff, retest, and reports", () => {
    expect(buildSafeProxyPath(["me"])).toBe("me");
    expect(buildSafeProxyPath(["domains"])).toBe("domains");
    expect(buildSafeProxyPath(["domains", "dom-123", "verify"])).toBe(
      "domains/dom-123/verify",
    );
    expect(buildSafeProxyPath(["scans", "scan-123", "cancel"])).toBe(
      "scans/scan-123/cancel",
    );
    expect(buildSafeProxyPath(["scans", "scan-123", "diff"])).toBe(
      "scans/scan-123/diff",
    );
    expect(buildSafeProxyPath(["scans", "scan-123", "retest"])).toBe(
      "scans/scan-123/retest",
    );
    expect(buildSafeProxyPath(["scans", "scan-123", "report", "pdf"])).toBe(
      "scans/scan-123/report/pdf",
    );
    expect(buildSafeProxyPath(["scans", "scan-123", "report", "sarif"])).toBe(
      "scans/scan-123/report/sarif",
    );
    expect(buildSafeProxyPath(["findings", "find-123"])).toBe("findings/find-123");
    expect(buildSafeProxyPath(["findings", "find-123", "fix"])).toBe(
      "findings/find-123/fix",
    );
    expect(buildSafeProxyPath(["findings", "find-123", "regenerate-fix"])).toBe(
      "findings/find-123/regenerate-fix",
    );
    expect(buildSafeProxyPath(["findings", "find-123", "reverify"])).toBe(
      "findings/find-123/reverify",
    );
    expect(buildSafeProxyPath(["patches"])).toBe("patches");
    expect(buildSafeProxyPath(["patches", "patch-123"])).toBe("patches/patch-123");
    expect(buildSafeProxyPath(["workspace"])).toBe("workspace");
    expect(buildSafeProxyPath(["patches", "p-1", "merge"])).toBeNull();
    expect(buildSafeProxyPath(["findings", "f-1", "delete"])).toBeNull();
    expect(buildSafeProxyPath(["repos"])).toBe("repos");
    expect(buildSafeProxyPath(["domains", "dom-123", "repo"])).toBe("domains/dom-123/repo");
    expect(buildSafeProxyPath(["github", "install-url"])).toBe("github/install-url");
    expect(buildSafeProxyPath(["github", "installations"])).toBe("github/installations");
    expect(buildSafeProxyPath(["github", "installations", "inst-123"])).toBe(
      "github/installations/inst-123",
    );
    expect(buildSafeProxyPath(["github", "installations", "inst-123", "sync"])).toBe(
      "github/installations/inst-123/sync",
    );
    expect(buildSafeProxyPath(["github", "installations", "inst-123", "repos"])).toBe(
      "github/installations/inst-123/repos",
    );
  });

  it("blocks path traversal, webhooks/github isolation, and unallowlisted paths/methods", () => {
    expect(buildSafeProxyPath(["domains", "..", "me"])).toBeNull();
    expect(buildSafeProxyPath(["domains", "%2e%2e"])).toBeNull();
    expect(buildSafeProxyPath(["domains", "a\\b"])).toBeNull();
    expect(buildSafeProxyPath(["domains", "dom-1", "unknown"])).toBeNull();
    expect(buildSafeProxyPath(["webhooks"])).toBeNull();
    expect(buildSafeProxyPath(["webhooks", "github"])).toBeNull();
    expect(buildSafeProxyPath(["webhooks", "github", "replay"])).toBeNull();
    expect(buildSafeProxyPath(["github"])).toBeNull();
    expect(buildSafeProxyPath(["github", "installations", "inst-1", "token"])).toBeNull();
    expect(buildSafeProxyPath(["github", "secrets"])).toBeNull();
    expect(buildSafeProxyPath(["ready"])).toBeNull();
    expect(buildSafeProxyPath(["domains", "dom-1", "verify", "extra"])).toBeNull();
    expect(buildSafeProxyPath(["scans", "scan-1", "report"])).toBeNull();
    expect(buildSafeProxyPath(["scans", "scan-1", "report", "html"])).toBeNull();
    expect(buildSafeProxyPath(["scans", "scan-1", "report", "pdf", "extra"])).toBeNull();
    expect(buildSafeProxyPath(["domains", "dom-1", "report", "pdf"])).toBeNull();

    expect(isRouteMethodAllowed("github/install-url", "GET")).toBe(true);
    expect(isRouteMethodAllowed("github/install-url", "POST")).toBe(false);
    expect(isRouteMethodAllowed("github/installations", "GET")).toBe(true);
    expect(isRouteMethodAllowed("github/installations", "POST")).toBe(true);
    expect(isRouteMethodAllowed("github/installations", "DELETE")).toBe(false);
    expect(isRouteMethodAllowed("github/installations/inst-1", "DELETE")).toBe(true);
    expect(isRouteMethodAllowed("github/installations/inst-1", "GET")).toBe(false);
    expect(isRouteMethodAllowed("github/installations/inst-1/sync", "POST")).toBe(true);
    expect(isRouteMethodAllowed("github/installations/inst-1/sync", "GET")).toBe(false);
    expect(isRouteMethodAllowed("repos", "GET")).toBe(true);
    expect(isRouteMethodAllowed("repos", "POST")).toBe(false);
    expect(isRouteMethodAllowed("domains/dom-1/repo", "POST")).toBe(true);
    expect(isRouteMethodAllowed("domains/dom-1/repo", "DELETE")).toBe(true);
    expect(isRouteMethodAllowed("domains/dom-1/repo", "GET")).toBe(false);
    expect(isRouteMethodAllowed("workspace", "PATCH")).toBe(true);
    expect(isRouteMethodAllowed("workspace", "GET")).toBe(false);
    expect(isRouteMethodAllowed("webhooks/github", "POST")).toBe(false);
    expect(isRouteMethodAllowed("patches", "GET")).toBe(true);
    expect(isRouteMethodAllowed("patches", "POST")).toBe(false);
    expect(isRouteMethodAllowed("patches/patch-1", "GET")).toBe(true);
    expect(isRouteMethodAllowed("patches/patch-1", "DELETE")).toBe(false);
    expect(isRouteMethodAllowed("findings/find-1/fix", "POST")).toBe(true);
    expect(isRouteMethodAllowed("findings/find-1/fix", "GET")).toBe(false);
    expect(isRouteMethodAllowed("findings/find-1/regenerate-fix", "POST")).toBe(true);
    expect(isRouteMethodAllowed("findings/find-1/reverify", "POST")).toBe(true);
    expect(isRouteMethodAllowed("findings/find-1/reverify", "GET")).toBe(false);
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
    expect(forwarded.get("Accept")).toBe("application/json");
    expect(forwarded.get("Cookie")).toBeNull();
    expect(forwarded.get("Host")).toBeNull();
    expect(forwarded.get("X-Forwarded-For")).toBeNull();
    expect(forwarded.get("Idempotency-Key")).toBe("idem-123");
    expect(forwarded.get("Content-Type")).toBe("application/json");

    const pdfForward = buildForwardHeaders({
      accessToken: "server-verified-jwt",
      requestId: "req-2",
      incomingHeaders: incoming,
      downloadKind: "pdf",
    });
    expect(pdfForward.get("Accept")).toBe("application/pdf, application/json");

    const resp = buildResponseHeaders(
      new Headers({
        "content-type": "application/json",
        "content-disposition": 'attachment; filename="sneaky.pdf"',
        "set-cookie": "leak=1",
        "x-internal-secret": "nope",
      }),
      "req-1",
    );
    expect(resp.get("set-cookie")).toBeNull();
    expect(resp.get("x-internal-secret")).toBeNull();
    expect(resp.get("content-disposition")).toBeNull();
    expect(resp.get("cache-control")).toBe("no-store");
    expect(resp.get("x-content-type-options")).toBe("nosniff");
    expect(resp.get("content-type")).toBe("application/json");
  });

  it("validates PDF and SARIF download headers strictly and blocks unsafe Content-Disposition", () => {
    expect(getReportDownloadKind("scans/scan-123/report/pdf")).toBe("pdf");
    expect(getReportDownloadKind("scans/scan-123/report/sarif")).toBe("sarif");
    expect(getReportDownloadKind("scans/scan-123/diff")).toBeNull();

    expect(
      sanitizeContentDisposition('attachment; filename="mirsad-scan-1234.pdf"', "pdf"),
    ).toBe('attachment; filename="mirsad-scan-1234.pdf"');
    expect(
      sanitizeContentDisposition('attachment; filename="mirsad-scan-1234.sarif.json"', "sarif"),
    ).toBe('attachment; filename="mirsad-scan-1234.sarif.json"');
    expect(sanitizeContentDisposition('inline; filename="evil.pdf"', "pdf")).toBeNull();
    expect(sanitizeContentDisposition('attachment; filename="../evil.pdf"', "pdf")).toBeNull();
    expect(sanitizeContentDisposition('attachment; filename="evil.html"', "pdf")).toBeNull();
    expect(sanitizeContentDisposition('attachment; filename="a.pdf"; evil=1', "pdf")).toBeNull();

    const pdfHeaders = new Headers({
      "content-type": "application/pdf",
      "content-disposition": 'attachment; filename="mirsad-scan-abcd.pdf"',
      "set-cookie": "leak=1",
    });
    expect(isValidDownloadContentType(pdfHeaders, "pdf")).toBe(true);
    expect(isValidDownloadContentType(pdfHeaders, "sarif")).toBe(false);

    const builtPdf = buildResponseHeaders(pdfHeaders, "req-pdf", { downloadKind: "pdf" });
    expect(builtPdf.get("content-type")).toBe("application/pdf");
    expect(builtPdf.get("content-disposition")).toBe('attachment; filename="mirsad-scan-abcd.pdf"');
    expect(builtPdf.get("cache-control")).toBe("no-store");
    expect(builtPdf.get("x-content-type-options")).toBe("nosniff");
    expect(builtPdf.get("set-cookie")).toBeNull();

    const sarifHeaders = new Headers({
      "content-type": "application/sarif+json",
      "content-disposition": 'attachment; filename="mirsad-scan-abcd.sarif.json"',
    });
    expect(isValidDownloadContentType(sarifHeaders, "sarif")).toBe(true);
    const builtSarif = buildResponseHeaders(sarifHeaders, "req-sarif", { downloadKind: "sarif" });
    expect(builtSarif.get("content-type")).toBe("application/sarif+json");
    expect(builtSarif.get("content-disposition")).toBe(
      'attachment; filename="mirsad-scan-abcd.sarif.json"',
    );
    expect(builtSarif.get("cache-control")).toBe("no-store");

    // Non-download route must strip application/pdf even if upstream tried to send it
    const nonDownloadPdf = buildResponseHeaders(pdfHeaders, "req-non-dl");
    expect(nonDownloadPdf.get("content-type")).toBeNull();
    expect(nonDownloadPdf.get("content-disposition")).toBeNull();

    // Unsafe HTML content-type on download route is rejected
    expect(
      isValidDownloadContentType(new Headers({ "content-type": "text/html" }), "pdf"),
    ).toBe(false);
    const unsafeHtml = buildResponseHeaders(
      new Headers({
        "content-type": "text/html",
        "content-disposition": 'attachment; filename="mirsad-scan-abcd.pdf"',
      }),
      "req-html",
      { downloadKind: "pdf" },
    );
    expect(unsafeHtml.get("content-type")).toBeNull();
    expect(unsafeHtml.get("content-disposition")).toBeNull();
  });
});
