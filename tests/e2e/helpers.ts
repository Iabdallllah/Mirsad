import { Client } from "pg";

/**
 * E2E helpers for the local Supabase + FastAPI environment.
 *
 * GitHub OAuth needs external credentials, so specs mint a REAL local
 * Supabase session through the admin API (email + hashed magic link) and
 * inject it exactly as @supabase/ssr stores it:
 *  - base64url cookie (server/middleware path), encodeURIComponent-wrapped
 *  - localStorage entry (browser client path)
 * Keys come from the git-ignored .env.test; no secret is committed.
 */

export const SUPABASE_URL = process.env.NEXT_PUBLIC_SUPABASE_URL ?? "http://127.0.0.1:54321";
const SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY ?? "";
const ANON_KEY = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? "";
const DATABASE_URL =
  process.env.DATABASE_URL ?? "postgresql://postgres:postgres@127.0.0.1:54322/postgres";

/** sb-<first hostname segment>-auth-token (supabase-js default storage key). */
export const STORAGE_KEY = `sb-${new URL(SUPABASE_URL).hostname.split(".")[0]}-auth-token`;

type Session = {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  expires_at: number;
  token_type: string;
  user: { id: string; email?: string };
};

function headers(key: string) {
  return {
    apikey: key,
    Authorization: `Bearer ${key}`,
    "Content-Type": "application/json",
  };
}

export async function createConfirmedUser(username: string): Promise<string> {
  const email = `${username}-${Date.now()}@users.noreply.github.com`;
  const response = await fetch(`${SUPABASE_URL}/auth/v1/admin/users`, {
    method: "POST",
    headers: headers(SERVICE_ROLE_KEY),
    body: JSON.stringify({
      email,
      password: crypto.randomUUID(),
      email_confirm: true,
      user_metadata: { user_name: username, avatar_url: "https://example.com/a.png" },
    }),
  });
  if (!response.ok)
    throw new Error(`create user failed: ${response.status} ${await response.text()}`);
  return email;
}

export async function mintSession(email: string): Promise<Session> {
  const linkResponse = await fetch(`${SUPABASE_URL}/auth/v1/admin/generate_link`, {
    method: "POST",
    headers: headers(SERVICE_ROLE_KEY),
    body: JSON.stringify({ type: "magiclink", email }),
  });
  if (!linkResponse.ok) throw new Error(`generate link failed: ${linkResponse.status}`);
  const link = (await linkResponse.json()) as { hashed_token: string };

  const verifyResponse = await fetch(`${SUPABASE_URL}/auth/v1/verify`, {
    method: "POST",
    headers: headers(ANON_KEY),
    body: JSON.stringify({ type: "magiclink", token_hash: link.hashed_token }),
  });
  if (!verifyResponse.ok) throw new Error(`verify failed: ${verifyResponse.status}`);
  return (await verifyResponse.json()) as Session;
}

function sessionPayload(session: Session) {
  return {
    provider_token: null,
    provider_refresh_token: null,
    access_token: session.access_token,
    refresh_token: session.refresh_token,
    expires_in: session.expires_in,
    expires_at: session.expires_at,
    token_type: session.token_type,
    user: session.user,
  };
}

/**
 * Inject the session before any app code runs: localStorage for the browser
 * client, and the base64url cookie the server client/middleware reads.
 * @supabase/ssr writes cookie values as `base64-<base64url(JSON)>`.
 */
export async function injectSession(
  page: import("@playwright/test").Page,
  session: Session,
  baseURL = "http://127.0.0.1:3000",
) {
  const stored = sessionPayload(session);
  const cookieValue = `base64-${Buffer.from(JSON.stringify(stored), "utf8").toString("base64url")}`;

  await page.context().addCookies([
    {
      name: STORAGE_KEY,
      value: cookieValue,
      url: baseURL,
      httpOnly: false,
      sameSite: "Lax",
    },
  ]);

  await page.addInitScript(
    ([key, value]) => window.localStorage.setItem(key, JSON.stringify(value)),
    [STORAGE_KEY, stored] as const,
  );
}

async function withDb<T>(fn: (client: Client) => Promise<T>): Promise<T> {
  const client = new Client({ connectionString: DATABASE_URL });
  await client.connect();
  try {
    return await fn(client);
  } finally {
    await client.end();
  }
}

export async function markDomainVerifiedInTestDb(
  domainId: string,
  method: "dns_txt" | "well_known_file" = "dns_txt",
): Promise<void> {
  await withDb(async (client) => {
    await client.query(
      `
      update public.domains
      set verification_status = 'verified',
          verified_at = now(),
          verification_method = $2::public.verification_method,
          updated_at = now()
      where id = $1::uuid
      `,
      [domainId, method],
    );
  });
}

export async function getDomainAuthConfigCiphertextFromDb(
  domainId: string,
): Promise<string | null> {
  return withDb(async (client) => {
    const res = await client.query<{ encrypted_value: string }>(
      "select encrypted_value from public.domain_auth_configs where domain_id = $1::uuid",
      [domainId],
    );
    return res.rows[0]?.encrypted_value ?? null;
  });
}

export async function seedCompletedScanAndFindingsInTestDb(params: {
  domainId: string;
  domainName: string;
}): Promise<{
  scanId: string;
  confirmedFindingId: string;
  suspectedFindingId: string;
}> {
  return withDb(async (client) => {
    const domRes = await client.query<{
      workspace_id: string;
      environment: "staging" | "production";
    }>("select workspace_id, environment from public.domains where id = $1::uuid", [
      params.domainId,
    ]);
    const dom = domRes.rows[0];
    if (!dom) throw new Error(`Domain ${params.domainId} not found in test DB`);

    const coverage = {
      target: params.domainName,
      mode: "deep",
      environment: dom.environment,
      request_budget: 600,
      requests_used: 185,
      recon_request_budget: 80,
      recon_requests_used: 24,
      playbook_requests_used: 161,
      endpoint_budget: 100,
      endpoints_discovered: 4,
      endpoints_scanned: 1,
      endpoints_skipped: 1,
      endpoints_capped: 1,
      endpoints_failed: 1,
      capped: true,
      cap_reason: "request_budget_exhausted",
      reachable: true,
      discovery: [
        { kind: "seed", path: "/", status: "found", detail: "HTTP 200" },
        { kind: "openapi", path: "/openapi.json", status: "found", detail: "4 routes" },
      ],
      entries: [
        {
          method: "GET",
          path: "/api/items",
          source: "openapi",
          outcome: "scanned",
          status_code: 200,
          tests_run: 14,
          findings: 2,
        },
        {
          method: "GET",
          path: "/admin/audit",
          source: "openapi",
          outcome: "skipped",
          reason: "auth_required",
          status_code: 401,
          tests_run: 0,
          findings: 0,
        },
        {
          method: "GET",
          path: "/api/reports/export",
          source: "crawl",
          outcome: "capped",
          reason: "request_budget_exhausted",
          tests_run: 0,
          findings: 0,
        },
        {
          method: "GET",
          path: "/api/upstream-health",
          source: "crawl",
          outcome: "failed",
          reason: "request_error",
          status_code: 502,
          tests_run: 1,
          findings: 0,
        },
      ],
      skipped_by_reason: { auth_required: 1 },
      refusals_by_reason: { destructive_payload_refused: 1 },
      notes: ["payload_refused:destructive_payload_refused"],
    };

    const scanInsert = await client.query<{ id: string }>(
      `
      insert into public.scans (
        workspace_id, domain_id, mode, policy_mode, environment, trigger, status,
        started_at, finished_at, coverage, llm_tokens, llm_calls, cost_estimate_usd,
        deterministic_ratio
      )
      values (
        $1::uuid, $2::uuid, 'black_box', 'deep', $3::public.environment,
        'manual', 'partial',
        now() - interval '90 seconds', now() - interval '5 seconds',
        $4::jsonb, 4200, 3, 0.0125, 0.9840
      )
      returning id
      `,
      [dom.workspace_id, params.domainId, dom.environment, JSON.stringify(coverage)],
    );
    const scanId = scanInsert.rows[0].id;

    const events = [
      ["queued", "info", "Scan queued."],
      ["recon", "info", "Phase recon completed: discovered 4 endpoints."],
      ["playbooks", "warn", "Phase playbooks capped: request_budget_exhausted."],
      [
        "llm_triage_and_prioritization",
        "info",
        "Phase llm_triage_and_prioritization completed.",
      ],
      ["completed", "warn", "Scan partial: 2 finding(s), 1/4 endpoint(s) scanned."],
    ];
    for (const [phase, level, message] of events) {
      await client.query(
        `
        insert into public.scan_events (scan_id, phase, level, message)
        values ($1::uuid, $2, $3, $4)
        `,
        [scanId, phase, level, message],
      );
    }

    const confirmedInsert = await client.query<{ id: string }>(
      `
      insert into public.findings (
        workspace_id, domain_id, first_seen_scan_id, last_seen_scan_id,
        fingerprint, vuln_type, severity, confidence, status,
        endpoint_path, http_method, parameter, title, description,
        impact, owasp_category, evidence
      )
      values (
        $1::uuid, $2::uuid, $3::uuid, $3::uuid,
        $4, 'sql_injection', 'critical', 'confirmed', 'open',
        '/api/items', 'GET', 'q',
        'SQL injection in item search',
        'Parameter q triggers repeatable SQL error signatures.',
        'An attacker could read arbitrary rows from the database.',
        'A03:2021 - Injection',
        $5::jsonb
      )
      returning id
      `,
      [
        dom.workspace_id,
        params.domainId,
        scanId,
        `fp-sqli-${scanId.slice(0, 8)}`,
        JSON.stringify({
          kind: "sql_injection",
          technique: "error_based",
          parameter: "q",
          baseline_status: 200,
          probe_statuses: [500],
          error_signature: "sqlite3.OperationalError",
          repeatable: true,
          request_url: `https://${params.domainName}/api/items?q=%27`,
        }),
      ],
    );

    const suspectedInsert = await client.query<{ id: string }>(
      `
      insert into public.findings (
        workspace_id, domain_id, first_seen_scan_id, last_seen_scan_id,
        fingerprint, vuln_type, severity, confidence, status,
        endpoint_path, http_method, parameter, title, description,
        impact, owasp_category, evidence
      )
      values (
        $1::uuid, $2::uuid, $3::uuid, $3::uuid,
        $4, 'bola_idor', 'high', 'suspected', 'open',
        '/api/orders/{id}', 'GET', 'id',
        'Possible broken object-level authorization',
        'Two identifiers returned structurally different responses; requires a second tenant identity to confirm.',
        'Cross-tenant record disclosure if authorization checks are missing.',
        'A01:2021 - Broken Access Control',
        $5::jsonb
      )
      returning id
      `,
      [
        dom.workspace_id,
        params.domainId,
        scanId,
        `fp-bola-${scanId.slice(0, 8)}`,
        JSON.stringify({
          kind: "bola_idor",
          identifier_location: "path",
          statuses: [200, 200],
          similarity: 0.412,
          confirmation_requires_second_identity: true,
          request_url: `https://${params.domainName}/api/orders/1001`,
        }),
      ],
    );

    return {
      scanId,
      confirmedFindingId: confirmedInsert.rows[0].id,
      suspectedFindingId: suspectedInsert.rows[0].id,
    };
  });
}
