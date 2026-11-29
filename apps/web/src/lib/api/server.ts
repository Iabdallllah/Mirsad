import { createClient } from "@/lib/supabase/server";
import { createApiClient, type MirsadApiClient } from "./client";

/**
 * Resolve the upstream FastAPI /api/v1 base URL for server-to-server calls.
 * Never exposes internal server URLs or keys to browser bundles.
 */
export function getUpstreamApiBaseUrl(): string {
  const configured =
    process.env.API_BASE_URL ??
    process.env.NEXT_PUBLIC_API_BASE_URL ??
    "http://127.0.0.1:8000/api/v1";
  return configured.replace(/\/+$/, "");
}

/**
 * Build a server-side FastAPI client bound to the authenticated Supabase user.
 * Calls `getUser()` first per @supabase/ssr security guidelines before reading
 * the session JWT for Authorization forwarding.
 */
export async function getServerApiClient(): Promise<{
  api: MirsadApiClient;
  userId: string | null;
  email: string | null;
  accessToken: string | null;
}> {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) {
    return {
      api: createApiClient({ baseUrl: getUpstreamApiBaseUrl() }),
      userId: null,
      email: null,
      accessToken: null,
    };
  }

  const {
    data: { session },
  } = await supabase.auth.getSession();
  const accessToken = session?.access_token ?? null;

  return {
    api: createApiClient({
      baseUrl: getUpstreamApiBaseUrl(),
      getAccessToken: () => accessToken,
    }),
    userId: user.id,
    email: user.email ?? null,
    accessToken,
  };
}
