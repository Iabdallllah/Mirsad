/**
 * Security validation helpers for the Next.js /api/v1/[...path] BFF proxy.
 * Locks forwarding strictly to the configured FastAPI origin + allowlisted
 * /api/v1 resource routes, blocks path traversal / double-encoding, and
 * sanitizes forwarded request/response headers.
 */

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const SAFE_SEGMENT_RE = /^[a-zA-Z0-9_-]{1,128}$/;
const SAFE_REQUEST_ID_RE = /^[a-zA-Z0-9._:-]{1,64}$/;

const DOMAIN_SUBRESOURCES = new Set([
  "verification",
  "verify",
  "consent",
  "auth-config",
  "scans",
]);
const SCAN_SUBRESOURCES = new Set(["cancel", "events", "diff", "retest"]);
const SCAN_REPORT_FORMATS = new Set(["pdf", "sarif"]);

export type ReportDownloadKind = "pdf" | "sarif";

export function isAllowedMethod(method: string): boolean {
  return ALLOWED_METHODS.has(method.toUpperCase());
}

/**
 * Validate decoded catch-all segments against exact Phase 2 /api/v1 routes.
 * Rejects dots (`.`, `..`), percent signs, slashes, colons, and unknown routes.
 */
export function buildSafeProxyPath(segments: readonly string[]): string | null {
  if (segments.length === 0 || segments.length > 4) return null;
  for (const segment of segments) {
    if (!SAFE_SEGMENT_RE.test(segment)) {
      return null;
    }
  }

  const [resource, id, subresource, fourth] = segments;
  if (resource === "me" && segments.length === 1) {
    return "me";
  }
  if (resource === "domains") {
    if (segments.length === 1) return "domains";
    if (segments.length === 2 && id) return `domains/${encodeURIComponent(id)}`;
    if (segments.length === 3 && id && subresource && DOMAIN_SUBRESOURCES.has(subresource)) {
      return `domains/${encodeURIComponent(id)}/${subresource}`;
    }
    return null;
  }
  if (resource === "scans") {
    if (segments.length === 2 && id) return `scans/${encodeURIComponent(id)}`;
    if (segments.length === 3 && id && subresource && SCAN_SUBRESOURCES.has(subresource)) {
      return `scans/${encodeURIComponent(id)}/${subresource}`;
    }
    if (
      segments.length === 4 &&
      id &&
      subresource === "report" &&
      fourth &&
      SCAN_REPORT_FORMATS.has(fourth)
    ) {
      return `scans/${encodeURIComponent(id)}/report/${fourth}`;
    }
    return null;
  }
  if (resource === "findings") {
    if (segments.length === 1) return "findings";
    if (segments.length === 2 && id) return `findings/${encodeURIComponent(id)}`;
    return null;
  }

  return null;
}

export function getReportDownloadKind(safeRelativePath: string): ReportDownloadKind | null {
  const match = /^scans\/[a-zA-Z0-9_-]{1,128}\/report\/(pdf|sarif)$/.exec(safeRelativePath);
  if (!match) return null;
  return match[1] as ReportDownloadKind;
}

const SAFE_PDF_DISPOSITION_RE =
  /^attachment;\s*filename="([a-zA-Z0-9][a-zA-Z0-9._-]{0,95}\.pdf)"$/i;
const SAFE_SARIF_DISPOSITION_RE =
  /^attachment;\s*filename="([a-zA-Z0-9][a-zA-Z0-9._-]{0,90}\.sarif\.json)"$/i;

export function sanitizeContentDisposition(
  raw: string | null,
  downloadKind: ReportDownloadKind,
): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || /[\r\n/\\]/.test(trimmed) || trimmed.includes("..")) {
    return null;
  }
  const matcher =
    downloadKind === "pdf" ? SAFE_PDF_DISPOSITION_RE : SAFE_SARIF_DISPOSITION_RE;
  const match = matcher.exec(trimmed);
  if (!match?.[1]) return null;
  return `attachment; filename="${match[1]}"`;
}

export function isValidDownloadContentType(
  upstreamHeaders: Headers,
  downloadKind: ReportDownloadKind,
): boolean {
  const contentType = upstreamHeaders.get("content-type")?.trim();
  if (!contentType) return false;
  if (downloadKind === "pdf") {
    return /^application\/pdf(?:\s*;.*)?$/i.test(contentType);
  }
  return /^application\/sarif\+json(?:\s*;.*)?$/i.test(contentType);
}

/**
 * Construct the upstream URL and assert that scheme, origin, and base path
 * prefix match the configured FastAPI base URL exactly.
 */
export function resolveLockedUpstreamUrl(
  baseUrlRaw: string,
  safeRelativePath: string,
  search: string,
): URL {
  const base = new URL(baseUrlRaw);
  if (base.protocol !== "http:" && base.protocol !== "https:") {
    throw new Error("Invalid upstream API protocol.");
  }
  if (base.username || base.password) {
    throw new Error("Upstream API URL must not embed credentials.");
  }

  const basePath = base.pathname.replace(/\/+$/, "");
  const target = new URL(base.origin);
  target.pathname = `${basePath}/${safeRelativePath}`;
  target.search = search;

  if (target.origin !== base.origin || !target.pathname.startsWith(`${basePath}/`)) {
    throw new Error("Upstream URL escaped configured FastAPI base path.");
  }
  return target;
}

export function sanitizeRequestId(raw: string | null): string {
  if (raw && SAFE_REQUEST_ID_RE.test(raw.trim())) {
    return raw.trim();
  }
  return crypto.randomUUID();
}

export function buildForwardHeaders(params: {
  accessToken: string;
  requestId: string;
  incomingHeaders: Headers;
  downloadKind?: ReportDownloadKind | null;
}): Headers {
  const acceptHeader =
    params.downloadKind === "pdf"
      ? "application/pdf, application/json"
      : params.downloadKind === "sarif"
        ? "application/sarif+json, application/json"
        : "application/json";

  const headers = new Headers({
    Authorization: `Bearer ${params.accessToken}`,
    Accept: acceptHeader,
    "x-request-id": params.requestId,
  });

  const contentType = params.incomingHeaders.get("content-type")?.trim();
  if (contentType && /^application\/json(?:\s*;.*)?$/i.test(contentType)) {
    headers.set("Content-Type", contentType);
  }

  const idempotencyKey = params.incomingHeaders.get("idempotency-key")?.trim();
  if (
    idempotencyKey &&
    idempotencyKey.length <= 128 &&
    !/[\r\n]/.test(idempotencyKey)
  ) {
    headers.set("Idempotency-Key", idempotencyKey);
  }

  return headers;
}

export function buildResponseHeaders(
  upstreamHeaders: Headers,
  fallbackRequestId: string,
  options?: { downloadKind?: ReportDownloadKind | null },
): Headers {
  const headers = new Headers({
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-request-id": sanitizeRequestId(
      upstreamHeaders.get("x-request-id") ?? fallbackRequestId,
    ),
  });
  const contentType = upstreamHeaders.get("content-type")?.trim();
  const downloadKind = options?.downloadKind ?? null;

  if (downloadKind === "pdf" && contentType && /^application\/pdf(?:\s*;.*)?$/i.test(contentType)) {
    headers.set("content-type", "application/pdf");
    const safeDisposition = sanitizeContentDisposition(
      upstreamHeaders.get("content-disposition"),
      "pdf",
    );
    if (safeDisposition) {
      headers.set("content-disposition", safeDisposition);
    }
    return headers;
  }

  if (
    downloadKind === "sarif" &&
    contentType &&
    /^application\/sarif\+json(?:\s*;.*)?$/i.test(contentType)
  ) {
    headers.set("content-type", "application/sarif+json");
    const safeDisposition = sanitizeContentDisposition(
      upstreamHeaders.get("content-disposition"),
      "sarif",
    );
    if (safeDisposition) {
      headers.set("content-disposition", safeDisposition);
    }
    return headers;
  }

  if (contentType && /^application\/json(?:\s*;.*)?$/i.test(contentType)) {
    headers.set("content-type", contentType);
  }
  return headers;
}
