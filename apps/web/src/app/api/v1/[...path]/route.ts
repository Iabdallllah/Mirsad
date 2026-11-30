import { NextResponse, type NextRequest } from "next/server";
import { getUpstreamApiBaseUrl } from "@/lib/api/server";
import {
  buildForwardHeaders,
  buildResponseHeaders,
  buildSafeProxyPath,
  getReportDownloadKind,
  isAllowedMethod,
  isRouteMethodAllowed,
  isValidDownloadContentType,
  resolveLockedUpstreamUrl,
  sanitizeRequestId,
} from "@/lib/api/proxy";
import { createClient } from "@/lib/supabase/server";

export const dynamic = "force-dynamic";

function errorResponse(status: number, code: string, message: string, requestId: string) {
  return NextResponse.json(
    {
      error: {
        code,
        message,
        details: {},
        request_id: requestId,
      },
    },
    {
      status,
      headers: {
        "x-request-id": requestId,
        "cache-control": "no-store",
      },
    },
  );
}

async function handleProxy(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  const requestId = sanitizeRequestId(request.headers.get("x-request-id"));
  if (!isAllowedMethod(request.method)) {
    return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed.", requestId);
  }

  const { path } = await context.params;
  const safePath = buildSafeProxyPath(path);
  if (!safePath) {
    return errorResponse(400, "BAD_REQUEST", "Invalid API path.", requestId);
  }
  if (!isRouteMethodAllowed(safePath, request.method)) {
    return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed for route.", requestId);
  }

  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) {
    return errorResponse(401, "UNAUTHENTICATED", "Authentication required.", requestId);
  }

  const {
    data: { session },
  } = await supabase.auth.getSession();
  const token = session?.access_token;
  if (!token) {
    return errorResponse(
      401,
      "UNAUTHENTICATED",
      "Session token missing. Sign in again.",
      requestId,
    );
  }

  let upstreamUrl: URL;
  try {
    upstreamUrl = resolveLockedUpstreamUrl(
      getUpstreamApiBaseUrl(),
      safePath,
      request.nextUrl.search,
    );
  } catch {
    return errorResponse(
      503,
      "DEPENDENCY_UNAVAILABLE",
      "API upstream URL configuration is invalid.",
      requestId,
    );
  }

  const downloadKind = getReportDownloadKind(safePath);

  const forwardHeaders = buildForwardHeaders({
    accessToken: token,
    requestId,
    incomingHeaders: request.headers,
    downloadKind,
  });

  let body: string | undefined;
  if (request.method !== "GET" && request.method !== "HEAD") {
    const raw = await request.text();
    if (raw) body = raw;
  }

  let upstream: Response;
  try {
    upstream = await fetch(upstreamUrl, {
      method: request.method,
      headers: forwardHeaders,
      body,
      cache: "no-store",
      redirect: "manual",
    });
  } catch {
    return errorResponse(
      503,
      "DEPENDENCY_UNAVAILABLE",
      "API service is temporarily unavailable.",
      requestId,
    );
  }

  if (upstream.status >= 300 && upstream.status < 400) {
    return errorResponse(
      502,
      "BAD_GATEWAY",
      "Unexpected redirect from upstream API.",
      requestId,
    );
  }

  if (upstream.ok && downloadKind && !isValidDownloadContentType(upstream.headers, downloadKind)) {
    return errorResponse(
      502,
      "BAD_GATEWAY",
      "Unexpected content type from upstream API.",
      requestId,
    );
  }

  const responseHeaders = buildResponseHeaders(upstream.headers, requestId, {
    downloadKind,
  });

  if (upstream.status === 204) {
    return new Response(null, { status: 204, headers: responseHeaders });
  }

  if (upstream.body) {
    return new Response(upstream.body, {
      status: upstream.status,
      headers: responseHeaders,
    });
  }

  const payload = await upstream.arrayBuffer();
  return new Response(payload, {
    status: upstream.status,
    headers: responseHeaders,
  });
}

export const GET = handleProxy;
export const POST = handleProxy;
export const PUT = handleProxy;
export const PATCH = handleProxy;
export const DELETE = handleProxy;
