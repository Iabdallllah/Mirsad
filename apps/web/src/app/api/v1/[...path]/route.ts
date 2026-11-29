import { NextResponse, type NextRequest } from "next/server";
import { getUpstreamApiBaseUrl } from "@/lib/api/server";
import { createClient } from "@/lib/supabase/server";

export const dynamic = "force-dynamic";

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const ALLOWED_RESOURCES = new Set(["me", "domains", "scans", "findings"]);

function validatePathSegments(segments: string[]): string | null {
  if (!segments.length || !ALLOWED_RESOURCES.has(segments[0])) return null;
  for (const segment of segments) {
    if (
      !segment ||
      segment === "." ||
      segment === ".." ||
      segment.includes("/") ||
      segment.includes("\\") ||
      segment.includes("://") ||
      /[\r\n]/.test(segment)
    ) {
      return null;
    }
  }
  return segments.map((segment) => encodeURIComponent(segment)).join("/");
}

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
      headers: { "x-request-id": requestId },
    },
  );
}

async function handleProxy(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  const requestId = request.headers.get("x-request-id") || crypto.randomUUID();
  if (!ALLOWED_METHODS.has(request.method)) {
    return errorResponse(405, "METHOD_NOT_ALLOWED", "Method not allowed.", requestId);
  }

  const { path } = await context.params;
  const safePath = validatePathSegments(path);
  if (!safePath) {
    return errorResponse(400, "BAD_REQUEST", "Invalid API path.", requestId);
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
    return errorResponse(401, "UNAUTHENTICATED", "Session token missing. Sign in again.", requestId);
  }

  const upstreamUrl = new URL(`${getUpstreamApiBaseUrl()}/${safePath}`);
  upstreamUrl.search = request.nextUrl.search;

  const forwardHeaders = new Headers({
    Authorization: `Bearer ${token}`,
    Accept: "application/json",
    "x-request-id": requestId,
  });

  const contentType = request.headers.get("content-type");
  if (contentType) {
    forwardHeaders.set("Content-Type", contentType);
  }
  const idempotencyKey = request.headers.get("idempotency-key");
  if (idempotencyKey) {
    forwardHeaders.set("Idempotency-Key", idempotencyKey);
  }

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
    });
  } catch {
    return errorResponse(
      503,
      "DEPENDENCY_UNAVAILABLE",
      "API service is temporarily unavailable.",
      requestId,
    );
  }

  const responseHeaders = new Headers();
  responseHeaders.set(
    "x-request-id",
    upstream.headers.get("x-request-id") ?? requestId,
  );
  const upstreamType = upstream.headers.get("content-type");
  if (upstreamType) {
    responseHeaders.set("content-type", upstreamType);
  }

  if (upstream.status === 204) {
    return new Response(null, { status: 204, headers: responseHeaders });
  }

  const payload = await upstream.text();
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
