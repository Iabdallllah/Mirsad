export type SecurityHeader = {
  key: string;
  value: string;
};

export type SecurityHeaderOptions = {
  isDev?: boolean;
  supabaseUrl?: string;
  appUrl?: string;
};

function isLoopbackHttpOrigin(rawUrl: string | undefined): boolean {
  if (!rawUrl) return false;
  try {
    const parsed = new URL(rawUrl);
    return (
      parsed.protocol === "http:" &&
      (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost")
    );
  } catch {
    return false;
  }
}

function resolveSupabaseConnectSources(supabaseUrl: string | undefined): string[] {
  if (!supabaseUrl) return [];
  try {
    const parsed = new URL(supabaseUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return [];
    const wsProtocol = parsed.protocol === "https:" ? "wss:" : "ws:";
    return [parsed.origin, `${wsProtocol}//${parsed.host}`];
  } catch {
    return [];
  }
}

/**
 * Build defensive Content-Security-Policy for Next.js + Supabase without
 * breaking local development HMR or Playwright E2E over loopback HTTP.
 */
export function buildContentSecurityPolicy(options?: SecurityHeaderOptions): string {
  const isDev = options?.isDev ?? process.env.NODE_ENV === "development";
  const supabaseUrl = options?.supabaseUrl ?? process.env.NEXT_PUBLIC_SUPABASE_URL;
  const appUrl = options?.appUrl ?? process.env.NEXT_PUBLIC_APP_URL;

  const connectSources = Array.from(
    new Set(["'self'", ...resolveSupabaseConnectSources(supabaseUrl)]),
  );

  const isHttpsProd =
    !isDev &&
    !isLoopbackHttpOrigin(appUrl) &&
    !isLoopbackHttpOrigin(supabaseUrl) &&
    (appUrl ? appUrl.startsWith("https://") : true);

  const directives = [
    "default-src 'self'",
    `script-src 'self' 'unsafe-inline'${isDev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' blob: data:",
    "font-src 'self'",
    `connect-src ${connectSources.join(" ")}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ];

  if (isHttpsProd) {
    directives.push("upgrade-insecure-requests");
  }

  return directives.join("; ");
}

/**
 * Defensive browser security headers applied to all Next.js routes.
 */
export function buildSecurityHeaders(options?: SecurityHeaderOptions): SecurityHeader[] {
  const isDev = options?.isDev ?? process.env.NODE_ENV === "development";
  const headers: SecurityHeader[] = [
    { key: "X-Content-Type-Options", value: "nosniff" },
    { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
    { key: "X-Frame-Options", value: "DENY" },
    {
      key: "Permissions-Policy",
      value: "camera=(), microphone=(), geolocation=(), browsing-topics=()",
    },
    {
      key: "Content-Security-Policy",
      value: buildContentSecurityPolicy(options),
    },
  ];

  if (!isDev) {
    headers.push({
      key: "Strict-Transport-Security",
      value: "max-age=63072000; includeSubDomains",
    });
  }

  return headers;
}
