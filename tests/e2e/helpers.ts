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

const DEFAULT_WEB_BASE_URL = `http://127.0.0.1:${process.env.PLAYWRIGHT_WEB_PORT ?? "3000"}`;

/**
 * Inject the session before any app code runs: localStorage for the browser
 * client, and the base64url cookie the server client/middleware reads.
 * @supabase/ssr writes cookie values as `base64-<base64url(JSON)>`.
 */
export async function injectSession(
  page: import("@playwright/test").Page,
  session: Session,
  baseURL = DEFAULT_WEB_BASE_URL,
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
    ([key, value]) => {
      const markerKey = "__mirsad_e2e_seeded_token";
      if (window.sessionStorage.getItem(markerKey) !== value.access_token) {
        window.localStorage.setItem(key, JSON.stringify(value));
        window.sessionStorage.setItem(markerKey, value.access_token);
      }
    },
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
  baseScanId: string;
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

    const baseScanInsert = await client.query<{ id: string }>(
      `
      insert into public.scans (
        workspace_id, domain_id, mode, policy_mode, environment, trigger, status,
        started_at, finished_at, coverage, llm_tokens, llm_calls, cost_estimate_usd,
        deterministic_ratio, created_at
      )
      values (
        $1::uuid, $2::uuid, 'black_box', 'deep', $3::public.environment,
        'manual', 'completed',
        now() - interval '15 minutes', now() - interval '14 minutes',
        $4::jsonb, 1800, 1, 0.0050, 0.9900, now() - interval '15 minutes'
      )
      returning id
      `,
      [dom.workspace_id, params.domainId, dom.environment, JSON.stringify(coverage)],
    );
    const baseScanId = baseScanInsert.rows[0].id;

    const scanInsert = await client.query<{ id: string }>(
      `
      insert into public.scans (
        workspace_id, domain_id, mode, policy_mode, environment, trigger, status,
        started_at, finished_at, coverage, llm_tokens, llm_calls, cost_estimate_usd,
        deterministic_ratio, parent_scan_id
      )
      values (
        $1::uuid, $2::uuid, 'black_box', 'deep', $3::public.environment,
        'manual', 'partial',
        now() - interval '90 seconds', now() - interval '5 seconds',
        $4::jsonb, 4200, 3, 0.0125, 0.9840, $5::uuid
      )
      returning id
      `,
      [dom.workspace_id, params.domainId, dom.environment, JSON.stringify(coverage), baseScanId],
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

    const sqliEvidence = {
      kind: "sql_injection",
      technique: "error_based",
      parameter: "q",
      baseline_status: 200,
      probe_statuses: [500],
      error_signature: "sqlite3.OperationalError",
      repeatable: true,
      request_url: `https://${params.domainName}/api/items?q=%27`,
    };
    const sqliFingerprint = `fp-sqli-${scanId.slice(0, 8)}`;

    const confirmedInsert = await client.query<{ id: string }>(
      `
      insert into public.findings (
        workspace_id, domain_id, first_seen_scan_id, last_seen_scan_id,
        fingerprint, vuln_type, severity, confidence, status,
        endpoint_path, http_method, parameter, title, description,
        impact, owasp_category, evidence
      )
      values (
        $1::uuid, $2::uuid, $3::uuid, $4::uuid,
        $5, 'sql_injection', 'critical', 'confirmed', 'open',
        '/api/items', 'GET', 'q',
        'SQL injection in item search',
        'Parameter q triggers repeatable SQL error signatures.',
        'An attacker could read arbitrary rows from the database.',
        'A03:2021 - Injection',
        $6::jsonb
      )
      returning id
      `,
      [
        dom.workspace_id,
        params.domainId,
        baseScanId,
        scanId,
        sqliFingerprint,
        JSON.stringify(sqliEvidence),
      ],
    );

    const bolaEvidence = {
      kind: "bola_idor",
      identifier_location: "path",
      statuses: [200, 200],
      similarity: 0.412,
      confirmation_requires_second_identity: true,
      request_url: `https://${params.domainName}/api/orders/1001`,
    };
    const bolaFingerprint = `fp-bola-${scanId.slice(0, 8)}`;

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
        bolaFingerprint,
        JSON.stringify(bolaEvidence),
      ],
    );

    await client.query(
      `
      insert into public.scan_findings (
        workspace_id, domain_id, scan_id, finding_id,
        fingerprint, vuln_type, severity, confidence, finding_status,
        endpoint_path, http_method, parameter, title, description,
        impact, owasp_category, evidence
      )
      values
      (
        $1::uuid, $2::uuid, $3::uuid, $4::uuid,
        $5, 'sql_injection', 'critical', 'confirmed', 'open',
        '/api/items', 'GET', 'q',
        'SQL injection in item search',
        'Parameter q triggers repeatable SQL error signatures.',
        'An attacker could read arbitrary rows from the database.',
        'A03:2021 - Injection',
        $6::jsonb
      ),
      (
        $1::uuid, $2::uuid, $7::uuid, $4::uuid,
        $5, 'sql_injection', 'critical', 'confirmed', 'open',
        '/api/items', 'GET', 'q',
        'SQL injection in item search',
        'Parameter q triggers repeatable SQL error signatures.',
        'An attacker could read arbitrary rows from the database.',
        'A03:2021 - Injection',
        $6::jsonb
      ),
      (
        $1::uuid, $2::uuid, $7::uuid, $8::uuid,
        $9, 'bola_idor', 'high', 'suspected', 'open',
        '/api/orders/{id}', 'GET', 'id',
        'Possible broken object-level authorization',
        'Two identifiers returned structurally different responses; requires a second tenant identity to confirm.',
        'Cross-tenant record disclosure if authorization checks are missing.',
        'A01:2021 - Broken Access Control',
        $10::jsonb
      )
      `,
      [
        dom.workspace_id,
        params.domainId,
        baseScanId,
        confirmedInsert.rows[0].id,
        sqliFingerprint,
        JSON.stringify(sqliEvidence),
        scanId,
        suspectedInsert.rows[0].id,
        bolaFingerprint,
        JSON.stringify(bolaEvidence),
      ],
    );

    return {
      scanId,
      baseScanId,
      confirmedFindingId: confirmedInsert.rows[0].id,
      suspectedFindingId: suspectedInsert.rows[0].id,
    };
  });
}

export async function seedDiffScenarioInTestDb(params: {
  email: string;
  domainName: string;
}): Promise<{ domainId: string; scan1Id: string; scan2Id: string }> {
  return withDb(async (client) => {
    const userRes = await client.query<{ id: string }>(
      "select id from auth.users where email = $1",
      [params.email],
    );
    const userId = userRes.rows[0]?.id;
    if (!userId) throw new Error(`User ${params.email} not found`);

    const wsRes = await client.query<{ workspace_id: string }>(
      "select workspace_id from public.workspace_members where user_id = $1::uuid limit 1",
      [userId],
    );
    const workspaceId = wsRes.rows[0]?.workspace_id;
    if (!workspaceId) throw new Error(`Workspace for ${params.email} not found`);

    const domRes = await client.query<{ id: string }>(
      `
      insert into public.domains (
        workspace_id, name, environment, verification_status, verified_at,
        consent_version, consent_at
      )
      values ($1::uuid, $2, 'staging', 'verified', now(), '2026-11-v1', now())
      returning id
      `,
      [workspaceId, params.domainName],
    );
    const domainId = domRes.rows[0].id;

    const s1 = await client.query<{ id: string }>(
      `
      insert into public.scans (
        workspace_id, domain_id, mode, policy_mode, environment, trigger, status,
        started_at, finished_at, created_at
      )
      values (
        $1::uuid, $2::uuid, 'black_box', 'deep', 'staging', 'manual', 'completed',
        now() - interval '20 minutes', now() - interval '19 minutes', now() - interval '20 minutes'
      )
      returning id
      `,
      [workspaceId, domainId],
    );
    const scan1Id = s1.rows[0].id;

    const s2 = await client.query<{ id: string }>(
      `
      insert into public.scans (
        workspace_id, domain_id, mode, policy_mode, environment, trigger, status,
        parent_scan_id, started_at, finished_at, created_at
      )
      values (
        $1::uuid, $2::uuid, 'black_box', 'deep', 'staging', 'manual', 'completed',
        $3::uuid, now() - interval '5 minutes', now() - interval '4 minutes', now() - interval '5 minutes'
      )
      returning id
      `,
      [workspaceId, domainId, scan1Id],
    );
    const scan2Id = s2.rows[0].id;

    const findingsSpec = [
      { key: "persist", sev: "high", conf: "confirmed", status: "open", first: scan1Id, last: scan2Id, in1: true, in2: true, s2Status: "open", title: "Persistent header issue" },
      { key: "fixed", sev: "critical", conf: "confirmed", status: "verified_fixed", first: scan1Id, last: scan1Id, in1: true, in2: false, s2Status: "open", title: "Fixed SQL injection" },
      { key: "new", sev: "medium", conf: "confirmed", status: "open", first: scan2Id, last: scan2Id, in1: false, in2: true, s2Status: "open", title: "New XSS reflection" },
      { key: "reg", sev: "critical", conf: "confirmed", status: "regression", first: scan1Id, last: scan2Id, in1: false, in2: true, s2Status: "regression", title: "Regressed auth bypass" },
    ];

    for (const item of findingsSpec) {
      const fp = `fp-${item.key}-${scan2Id.slice(0, 8)}`;
      const fRes = await client.query<{ id: string }>(
        `
        insert into public.findings (
          workspace_id, domain_id, first_seen_scan_id, last_seen_scan_id,
          fingerprint, vuln_type, severity, confidence, status,
          endpoint_path, http_method, parameter, title
        )
        values (
          $1::uuid, $2::uuid, $3::uuid, $4::uuid,
          $5, 'sql_injection', $6::public.severity, $7::public.confidence,
          $8::public.finding_status, '/api/test', 'GET', 'id', $9
        )
        returning id
        `,
        [workspaceId, domainId, item.first, item.last, fp, item.sev, item.conf, item.status, item.title],
      );
      const fid = fRes.rows[0].id;
      if (item.in1) {
        await client.query(
          `
          insert into public.scan_findings (
            workspace_id, domain_id, scan_id, finding_id, fingerprint,
            vuln_type, severity, confidence, finding_status,
            endpoint_path, http_method, parameter, title
          )
          values ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, 'sql_injection', $6::public.severity, $7::public.confidence, 'open', '/api/test', 'GET', 'id', $8)
          `,
          [workspaceId, domainId, scan1Id, fid, fp, item.sev, item.conf, item.title],
        );
      }
      if (item.in2) {
        await client.query(
          `
          insert into public.scan_findings (
            workspace_id, domain_id, scan_id, finding_id, fingerprint,
            vuln_type, severity, confidence, finding_status,
            endpoint_path, http_method, parameter, title
          )
          values ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, 'sql_injection', $6::public.severity, $7::public.confidence, $8::public.finding_status, '/api/test', 'GET', 'id', $9)
          `,
          [workspaceId, domainId, scan2Id, fid, fp, item.sev, item.conf, item.s2Status, item.title],
        );
      }
    }

    return { domainId, scan1Id, scan2Id };
  });
}

export async function seedGitHubInstallationInTestDb(params: {
  email: string;
  accountLogin?: string;
  repoFullName?: string;
  defaultBranch?: string;
}): Promise<{
  installationRecordId: string;
  installationId: number;
  repoConnectionId: string;
  accountLogin: string;
  repoFullName: string;
}> {
  return withDb(async (client) => {
    const userRes = await client.query<{ id: string }>(
      "select id from auth.users where email = $1",
      [params.email],
    );
    const userId = userRes.rows[0]?.id;
    if (!userId) throw new Error(`User ${params.email} not found`);

    const wsRes = await client.query<{ workspace_id: string }>(
      "select workspace_id from public.workspace_members where user_id = $1::uuid limit 1",
      [userId],
    );
    const workspaceId = wsRes.rows[0]?.workspace_id;
    if (!workspaceId) throw new Error(`Workspace for ${params.email} not found`);

    const installationId = Math.floor(100_000 + Math.random() * 8_000_000);
    const repoId = Math.floor(100_000 + Math.random() * 8_000_000);
    const accountLogin = params.accountLogin ?? `acme-e2e-${installationId.toString().slice(0, 4)}`;
    const repoFullName = params.repoFullName ?? `${accountLogin}/web-app`;
    const defaultBranch = params.defaultBranch ?? "main";

    const instInsert = await client.query<{ id: string }>(
      `
      insert into public.github_installations (
        workspace_id, installation_id, account_id, account_login, account_type,
        repository_selection, permissions, events, status, connected_by_user_id,
        last_synced_at
      )
      values (
        $1::uuid, $2, $3, $4, 'Organization', 'selected',
        '{"contents":"write","pull_requests":"write","metadata":"read"}'::jsonb,
        '["push","pull_request","deployment_status","check_suite","installation"]'::jsonb,
        'connected', $5::uuid, now()
      )
      returning id
      `,
      [workspaceId, installationId, installationId + 1, accountLogin, userId],
    );
    const installationRecordId = instInsert.rows[0].id;

    const repoInsert = await client.query<{ id: string }>(
      `
      insert into public.repo_connections (
        workspace_id, github_installation_id, installation_id, repo_id,
        repo_full_name, default_branch, is_private, status
      )
      values ($1::uuid, $2::uuid, $3, $4, $5, $6, true, 'connected')
      returning id
      `,
      [workspaceId, installationRecordId, installationId, repoId, repoFullName, defaultBranch],
    );

    return {
      installationRecordId,
      installationId,
      repoConnectionId: repoInsert.rows[0].id,
      accountLogin,
      repoFullName,
    };
  });
}

export async function seedBlueAgentScenarioInTestDb(params: {
  email: string;
}): Promise<{
  workspaceId: string;
  installationRecordId: string;
  repoConnectionId: string;
  domainId: string;
  domainName: string;
  scanId: string;
  repoFullName: string;
  findingGenerateId: string;
  findingPrId: string;
  patchId: string;
}> {
  const gh = await seedGitHubInstallationInTestDb({ email: params.email });
  return withDb(async (client) => {
    const userRes = await client.query<{ id: string }>(
      "select id from auth.users where email = $1",
      [params.email],
    );
    const userId = userRes.rows[0]?.id;
    if (!userId) throw new Error(`User ${params.email} not found`);

    const wsRes = await client.query<{ workspace_id: string }>(
      "select workspace_id from public.workspace_members where user_id = $1::uuid limit 1",
      [userId],
    );
    const workspaceId = wsRes.rows[0]?.workspace_id;
    if (!workspaceId) throw new Error(`Workspace for ${params.email} not found`);

    const suffix = Math.random().toString(36).slice(2, 8);
    const domainName = `blue-e2e-${suffix}.example.com`;
    const domRes = await client.query<{ id: string }>(
      `
      insert into public.domains (
        workspace_id, name, environment, verification_status, verified_at,
        verification_method, consent_version, consent_at, repo_connection_id
      )
      values (
        $1::uuid, $2, 'staging', 'verified', now(),
        'dns_txt', '2026-11-v1', now(), $3::uuid
      )
      returning id
      `,
      [workspaceId, domainName, gh.repoConnectionId],
    );
    const domainId = domRes.rows[0].id;

    const scanRes = await client.query<{ id: string }>(
      `
      insert into public.scans (
        workspace_id, domain_id, repo_connection_id, mode, policy_mode,
        environment, trigger, status, finished_at
      )
      values ($1::uuid, $2::uuid, $3::uuid, 'grey_box', 'deep', 'staging', 'manual', 'completed', now())
      returning id
      `,
      [workspaceId, domainId, gh.repoConnectionId],
    );
    const scanId = scanRes.rows[0].id;

    const genFindingRes = await client.query<{ id: string }>(
      `
      insert into public.findings (
        workspace_id, domain_id, first_seen_scan_id, last_seen_scan_id,
        fingerprint, vuln_type, severity, confidence, status,
        endpoint_path, http_method, parameter, title, description, owasp_category, evidence
      )
      values (
        $1::uuid, $2::uuid, $3::uuid, $3::uuid,
        $4, 'sql_injection', 'critical', 'confirmed', 'open',
        '/api/products', 'GET', 'q', 'SQL injection in /api/products',
        'SQL query string interpolation confirmed by timing and error probes.',
        'A03:2021 - Injection',
        '{"kind":"sql_injection","request_url":"https://blue-e2e.example.com/api/products?q=1"}'::jsonb
      )
      returning id
      `,
      [workspaceId, domainId, scanId, `fp-gen-${suffix}`],
    );
    const findingGenerateId = genFindingRes.rows[0].id;

    const prFindingRes = await client.query<{ id: string }>(
      `
      insert into public.findings (
        workspace_id, domain_id, first_seen_scan_id, last_seen_scan_id,
        fingerprint, vuln_type, severity, confidence, status,
        endpoint_path, http_method, parameter, title, description, owasp_category, evidence
      )
      values (
        $1::uuid, $2::uuid, $3::uuid, $3::uuid,
        $4, 'reflected_xss', 'high', 'confirmed', 'pr_open',
        '/search', 'GET', 'query', 'Reflected XSS in /search',
        'Unescaped HTML response for query parameter.',
        'A03:2021 - Injection',
        '{"kind":"reflected_xss","request_url":"https://blue-e2e.example.com/search?query=test"}'::jsonb
      )
      returning id
      `,
      [workspaceId, domainId, scanId, `fp-pr-${suffix}`],
    );
    const findingPrId = prFindingRes.rows[0].id;

    const patchRes = await client.query<{ id: string }>(
      `
      insert into public.patches (
        workspace_id, finding_id, domain_id, scan_id, repo_connection_id,
        branch_name, base_branch, base_sha, head_sha, commit_sha,
        pr_number, pr_url, pr_title, status, generation_status, is_draft, ci_status,
        diff_text, files_changed, explanation, testing_instructions,
        llm_provider, llm_model, llm_tokens, llm_calls
      )
      values (
        $1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid,
        $6, 'main', 'base001', 'head002', 'head002',
        73, $7, '[Mirsad Fix] Escape HTML output in /search',
        'pr_open', 'completed', true, 'pending',
        $8, '["app/search.py"]'::jsonb,
        'Wraps user query input with html.escape(..., quote=True).',
        'Run pytest against /search with script payloads.',
        'mock', 'mock/deterministic', 380, 1
      )
      returning id
      `,
      [
        workspaceId,
        findingPrId,
        domainId,
        scanId,
        gh.repoConnectionId,
        `mirsad/fix-${suffix}-reflected-xss`,
        `https://github.com/${gh.repoFullName}/pull/73`,
        "diff --git a/app/search.py b/app/search.py\n--- a/app/search.py\n+++ b/app/search.py\n@@ -1,2 +1,2 @@\n-return HTMLResponse(f'<p>{query}</p>')\n+return HTMLResponse(f'<p>{html.escape(query, quote=True)}</p>')",
      ],
    );
    const patchId = patchRes.rows[0].id;

    await client.query(
      `
      insert into public.patch_jobs (patch_id, finding_id, workspace_id, status, attempts, finished_at)
      values ($1::uuid, $2::uuid, $3::uuid, 'completed', 1, now())
      `,
      [patchId, findingPrId, workspaceId],
    );

    return {
      workspaceId,
      installationRecordId: gh.installationRecordId,
      repoConnectionId: gh.repoConnectionId,
      domainId,
      domainName,
      scanId,
      repoFullName: gh.repoFullName,
      findingGenerateId,
      findingPrId,
      patchId,
    };
  });
}

export async function getWorkspaceIdForEmail(email: string): Promise<string> {
  return withDb(async (client) => {
    const res = await client.query<{ workspace_id: string }>(
      `
      select wm.workspace_id
      from public.workspace_members wm
      join auth.users u on u.id = wm.user_id
      where u.email = $1
      limit 1
      `,
      [email],
    );
    const wid = res.rows[0]?.workspace_id;
    if (!wid) throw new Error(`Workspace for ${email} not found`);
    return wid;
  });
}

export async function setWorkspaceScansUsedInTestDb(
  email: string,
  scansUsed: number,
): Promise<void> {
  await withDb(async (client) => {
    await client.query(
      `
      update public.plan_limits pl
      set scans_used = $2, updated_at = now()
      from public.workspace_members wm
      join auth.users u on u.id = wm.user_id
      where u.email = $1 and pl.workspace_id = wm.workspace_id
      `,
      [email, scansUsed],
    );
  });
}

export async function seedVerifiedConsentedDomainInTestDb(params: {
  email: string;
  domainName: string;
  environment?: "staging" | "production";
}): Promise<{ domainId: string; workspaceId: string }> {
  return withDb(async (client) => {
    const wsRes = await client.query<{ workspace_id: string }>(
      `
      select wm.workspace_id
      from public.workspace_members wm
      join auth.users u on u.id = wm.user_id
      where u.email = $1
      limit 1
      `,
      [params.email],
    );
    const workspaceId = wsRes.rows[0]?.workspace_id;
    if (!workspaceId) throw new Error(`Workspace for ${params.email} not found`);

    const env = params.environment ?? "staging";
    const domRes = await client.query<{ id: string }>(
      `
      insert into public.domains (
        workspace_id, name, environment, verification_status, verified_at,
        verification_method, consent_version, consent_at
      )
      values (
        $1::uuid, $2, $3::public.environment, 'verified', now(),
        'dns_txt', '2026-11-v1', now()
      )
      returning id
      `,
      [workspaceId, params.domainName, env],
    );
    return { domainId: domRes.rows[0].id, workspaceId };
  });
}
