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
const SCAN_SUBRESOURCES = new Set(["cancel", "events"]);

export function isAllowedMethod(method: string): boolean {
  return ALLOWED_METHODS.has(method.toUpperCase());
}

/**
 * Validate decoded catch-all segments against exact Phase 2 /api/v1 routes.
 * Rejects dots (`.`, `..`), percent signs, slashes, colons, and unknown routes.
 */
export function buildSafeProxyPath(segments: readonly string[]): string | null {
  if (segments.length === 0 || segments.length > 3) return null;
  for (const segment of segments) {
    if (!SAFE_SEGMENT_RE.test(segment)) {
      return null;
    }
  }

  const [resource, id, subresource] = segments;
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
    return null;
  }
  if (resource === "findings") {
    if (segments.length === 1) return "findings";
    if (segments.length === 2 && id) return `findings/${encodeURIComponent(id)}`;
    return null;
  }

  return null;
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
}): Headers {
  const headers = new Headers({
    Authorization: `Bearer ${params.accessToken}`,
    Accept: "application/json",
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
): Headers {
  const headers = new Headers({
    "cache-control": "no-store",
    "x-request-id": sanitizeRequestId(
      upstreamHeaders.get("x-request-id") ?? fallbackRequestId,
    ),
  });
  const contentType = upstreamHeaders.get("content-type")?.trim();
  if (contentType && /^application\/json(?:\s*;.*)?$/i.test(contentType)) {
    headers.set("content-type", contentType);
  }
  return headers;
}
