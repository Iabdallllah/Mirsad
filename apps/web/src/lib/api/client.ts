import type {
  DomainAuthConfigIn,
  DomainAuthConfigSummaryOut,
  DomainConsentIn,
  DomainConsentOut,
  DomainCreateIn,
  DomainListOut,
  DomainOut,
  DomainRepoLinkIn,
  DomainUpdateIn,
  DomainVerifyIn,
  DomainVerifyOut,
  FindingListOut,
  FindingOut,
  FindingUpdateIn,
  GetScanDiffQuery,
  GitHubInstallationConnectIn,
  GitHubInstallationListOut,
  GitHubInstallationOut,
  GitHubInstallUrlOut,
  ListDomainScansQuery,
  ListFindingsQuery,
  ListPatchesQuery,
  ListScanEventsQuery,
  MeOut,
  PatchGenerateIn,
  PatchGenerateOut,
  PatchListOut,
  PatchOut,
  RepoConnectionListOut,
  ScanCreateIn,
  ScanCreateOut,
  ScanDiffOut,
  ScanEventListOut,
  ScanListOut,
  ScanOut,
  ScanRetestIn,
  VerificationDetailOut,
  WorkspaceOut,
  WorkspaceUpdateIn,
} from "./types";

/**
 * Active Rules of Engagement version accepted by services/api (services/api/app/config.py).
 */
export const ACTIVE_CONSENT_VERSION = "2026-11-v1";

export type ApiErrorEnvelope = {
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
    request_id?: string;
  };
};

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: Record<string, unknown>;
  readonly requestId: string;

  constructor(params: {
    status: number;
    code: string;
    message: string;
    details?: Record<string, unknown>;
    requestId?: string;
  }) {
    super(params.message);
    this.name = "ApiClientError";
    this.status = params.status;
    this.code = params.code;
    this.details = params.details ?? {};
    this.requestId = params.requestId ?? "unknown";
  }
}

export function isApiClientError(err: unknown): err is ApiClientError {
  return err instanceof ApiClientError;
}

export type CreateApiClientOptions = {
  baseUrl?: string;
  getAccessToken?: () => Promise<string | null> | string | null;
  fetchFn?: typeof fetch;
};

function buildQuery(params?: Record<string, string | number | null | undefined>): string {
  if (!params) return "";
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") {
      search.set(key, String(value));
    }
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

async function parseErrorResponse(response: Response): Promise<ApiClientError> {
  const headerRequestId = response.headers.get("x-request-id") ?? undefined;
  let parsed: Partial<ApiErrorEnvelope> | null = null;
  try {
    parsed = (await response.json()) as Partial<ApiErrorEnvelope>;
  } catch {
    parsed = null;
  }

  const envelope = parsed?.error;
  if (envelope && typeof envelope.code === "string" && typeof envelope.message === "string") {
    return new ApiClientError({
      status: response.status,
      code: envelope.code,
      message: envelope.message,
      details:
        envelope.details && typeof envelope.details === "object" ? envelope.details : {},
      requestId: envelope.request_id ?? headerRequestId ?? "unknown",
    });
  }

  return new ApiClientError({
    status: response.status,
    code: response.status === 401 ? "UNAUTHENTICATED" : "REQUEST_FAILED",
    message: response.statusText || `Request failed (${response.status}).`,
    requestId: headerRequestId ?? "unknown",
  });
}

export function createApiClient(options: CreateApiClientOptions = {}) {
  const baseUrl = (options.baseUrl ?? "/api/v1").replace(/\/+$/, "");
  const fetchImpl = options.fetchFn ?? fetch;

  async function request<T>(
    method: string,
    path: string,
    init?: {
      body?: unknown;
      headers?: Record<string, string>;
      query?: Record<string, string | number | null | undefined>;
    },
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      ...(init?.headers ?? {}),
    };

    if (options.getAccessToken) {
      const token = await options.getAccessToken();
      if (token) {
        headers.Authorization = `Bearer ${token}`;
      }
    }

    let serializedBody: string | undefined;
    if (init?.body !== undefined) {
      headers["Content-Type"] = "application/json";
      serializedBody = JSON.stringify(init.body);
    }

    const url = `${baseUrl}${path}${buildQuery(init?.query)}`;
    const response = await fetchImpl(url, {
      method,
      headers,
      body: serializedBody,
      cache: "no-store",
    });

    if (!response.ok) {
      throw await parseErrorResponse(response);
    }

    if (response.status === 204) {
      return undefined as T;
    }

    return (await response.json()) as T;
  }

  return {
    getMe(): Promise<MeOut> {
      return request<MeOut>("GET", "/me");
    },

    updateWorkspace(body: WorkspaceUpdateIn): Promise<WorkspaceOut> {
      return request<WorkspaceOut>("PATCH", "/workspace", { body });
    },

    getGitHubInstallUrl(): Promise<GitHubInstallUrlOut> {
      return request<GitHubInstallUrlOut>("GET", "/github/install-url");
    },

    listGitHubInstallations(): Promise<GitHubInstallationListOut> {
      return request<GitHubInstallationListOut>("GET", "/github/installations");
    },

    connectGitHubInstallation(
      body: GitHubInstallationConnectIn,
    ): Promise<GitHubInstallationOut> {
      return request<GitHubInstallationOut>("POST", "/github/installations", { body });
    },

    syncGitHubInstallation(
      installationRecordId: string,
    ): Promise<GitHubInstallationOut> {
      return request<GitHubInstallationOut>(
        "POST",
        `/github/installations/${encodeURIComponent(installationRecordId)}/sync`,
      );
    },

    listInstallationRepos(
      installationRecordId: string,
    ): Promise<RepoConnectionListOut> {
      return request<RepoConnectionListOut>(
        "GET",
        `/github/installations/${encodeURIComponent(installationRecordId)}/repos`,
      );
    },

    disconnectGitHubInstallation(installationRecordId: string): Promise<void> {
      return request<void>(
        "DELETE",
        `/github/installations/${encodeURIComponent(installationRecordId)}`,
      );
    },

    listRepos(): Promise<RepoConnectionListOut> {
      return request<RepoConnectionListOut>("GET", "/repos");
    },

    linkDomainRepo(domainId: string, body: DomainRepoLinkIn): Promise<DomainOut> {
      return request<DomainOut>(
        "POST",
        `/domains/${encodeURIComponent(domainId)}/repo`,
        { body },
      );
    },

    unlinkDomainRepo(domainId: string): Promise<void> {
      return request<void>("DELETE", `/domains/${encodeURIComponent(domainId)}/repo`);
    },

    listDomains(): Promise<DomainListOut> {
      return request<DomainListOut>("GET", "/domains");
    },

    createDomain(body: DomainCreateIn): Promise<DomainOut> {
      return request<DomainOut>("POST", "/domains", { body });
    },

    getDomain(domainId: string): Promise<DomainOut> {
      return request<DomainOut>("GET", `/domains/${encodeURIComponent(domainId)}`);
    },

    updateDomain(domainId: string, body: DomainUpdateIn): Promise<DomainOut> {
      return request<DomainOut>("PATCH", `/domains/${encodeURIComponent(domainId)}`, {
        body,
      });
    },

    deleteDomain(domainId: string): Promise<void> {
      return request<void>("DELETE", `/domains/${encodeURIComponent(domainId)}`);
    },

    getDomainVerification(domainId: string): Promise<VerificationDetailOut> {
      return request<VerificationDetailOut>(
        "GET",
        `/domains/${encodeURIComponent(domainId)}/verification`,
      );
    },

    verifyDomain(domainId: string, body: DomainVerifyIn): Promise<DomainVerifyOut> {
      return request<DomainVerifyOut>(
        "POST",
        `/domains/${encodeURIComponent(domainId)}/verify`,
        { body },
      );
    },

    recordDomainConsent(
      domainId: string,
      body: DomainConsentIn,
    ): Promise<DomainConsentOut> {
      return request<DomainConsentOut>(
        "POST",
        `/domains/${encodeURIComponent(domainId)}/consent`,
        { body },
      );
    },

    setDomainAuthConfig(
      domainId: string,
      body: DomainAuthConfigIn,
    ): Promise<DomainAuthConfigSummaryOut> {
      return request<DomainAuthConfigSummaryOut>(
        "PUT",
        `/domains/${encodeURIComponent(domainId)}/auth-config`,
        { body },
      );
    },

    deleteDomainAuthConfig(domainId: string): Promise<void> {
      return request<void>(
        "DELETE",
        `/domains/${encodeURIComponent(domainId)}/auth-config`,
      );
    },

    listDomainScans(
      domainId: string,
      query?: ListDomainScansQuery,
    ): Promise<ScanListOut> {
      return request<ScanListOut>(
        "GET",
        `/domains/${encodeURIComponent(domainId)}/scans`,
        { query },
      );
    },

    createScan(
      domainId: string,
      body: ScanCreateIn,
      opts?: { idempotencyKey?: string },
    ): Promise<ScanCreateOut> {
      const headers: Record<string, string> = {};
      if (opts?.idempotencyKey) {
        headers["Idempotency-Key"] = opts.idempotencyKey;
      }
      return request<ScanCreateOut>(
        "POST",
        `/domains/${encodeURIComponent(domainId)}/scans`,
        { body, headers },
      );
    },

    getScan(scanId: string): Promise<ScanOut> {
      return request<ScanOut>("GET", `/scans/${encodeURIComponent(scanId)}`);
    },

    cancelScan(scanId: string): Promise<ScanOut> {
      return request<ScanOut>("POST", `/scans/${encodeURIComponent(scanId)}/cancel`);
    },

    getScanDiff(scanId: string, query?: GetScanDiffQuery): Promise<ScanDiffOut> {
      return request<ScanDiffOut>("GET", `/scans/${encodeURIComponent(scanId)}/diff`, {
        query,
      });
    },

    retestScan(
      scanId: string,
      body?: ScanRetestIn,
      opts?: { idempotencyKey?: string },
    ): Promise<ScanCreateOut> {
      const headers: Record<string, string> = {};
      if (opts?.idempotencyKey) {
        headers["Idempotency-Key"] = opts.idempotencyKey;
      }
      return request<ScanCreateOut>("POST", `/scans/${encodeURIComponent(scanId)}/retest`, {
        body: body ?? {},
        headers,
      });
    },

    async downloadScanReport(
      scanId: string,
      format: "pdf" | "sarif",
    ): Promise<{ blob: Blob; filename: string; contentType: string }> {
      const headers: Record<string, string> = {
        Accept:
          format === "pdf"
            ? "application/pdf, application/json"
            : "application/sarif+json, application/json",
      };
      if (options.getAccessToken) {
        const token = await options.getAccessToken();
        if (token) {
          headers.Authorization = `Bearer ${token}`;
        }
      }
      const url = `${baseUrl}/scans/${encodeURIComponent(scanId)}/report/${format}`;
      const response = await fetchImpl(url, {
        method: "GET",
        headers,
        cache: "no-store",
      });
      if (!response.ok) {
        throw await parseErrorResponse(response);
      }
      const contentType = response.headers.get("content-type")?.trim() ?? "";
      const expectedPrefix =
        format === "pdf" ? "application/pdf" : "application/sarif+json";
      if (!contentType.toLowerCase().startsWith(expectedPrefix)) {
        throw new ApiClientError({
          status: 502,
          code: "BAD_GATEWAY",
          message: `Unexpected report content type (${contentType || "missing"}).`,
          requestId: response.headers.get("x-request-id") ?? "unknown",
        });
      }
      const disposition = response.headers.get("content-disposition") ?? "";
      const filenameMatch = /filename="([a-zA-Z0-9][a-zA-Z0-9._-]{0,95})"/.exec(
        disposition,
      );
      const fallbackFilename = `mirsad-scan-${scanId.slice(0, 8)}.${
        format === "pdf" ? "pdf" : "sarif.json"
      }`;
      return {
        blob: await response.blob(),
        filename: filenameMatch?.[1] ?? fallbackFilename,
        contentType,
      };
    },

    listScanEvents(
      scanId: string,
      query?: ListScanEventsQuery,
    ): Promise<ScanEventListOut> {
      return request<ScanEventListOut>(
        "GET",
        `/scans/${encodeURIComponent(scanId)}/events`,
        { query },
      );
    },

    listFindings(query?: ListFindingsQuery): Promise<FindingListOut> {
      return request<FindingListOut>("GET", "/findings", { query });
    },

    getFinding(findingId: string): Promise<FindingOut> {
      return request<FindingOut>("GET", `/findings/${encodeURIComponent(findingId)}`);
    },

    updateFindingStatus(
      findingId: string,
      body: FindingUpdateIn,
    ): Promise<FindingOut> {
      return request<FindingOut>("PATCH", `/findings/${encodeURIComponent(findingId)}`, {
        body,
      });
    },

    listPatches(query?: ListPatchesQuery): Promise<PatchListOut> {
      return request<PatchListOut>("GET", "/patches", { query });
    },

    getPatch(patchId: string): Promise<PatchOut> {
      return request<PatchOut>("GET", `/patches/${encodeURIComponent(patchId)}`);
    },

    generateFindingFix(
      findingId: string,
      body?: PatchGenerateIn,
      opts?: { idempotencyKey?: string },
    ): Promise<PatchGenerateOut> {
      const headers: Record<string, string> = {};
      if (opts?.idempotencyKey) {
        headers["Idempotency-Key"] = opts.idempotencyKey;
      }
      return request<PatchGenerateOut>(
        "POST",
        `/findings/${encodeURIComponent(findingId)}/fix`,
        { body: body ?? {}, headers },
      );
    },

    regenerateFindingFix(
      findingId: string,
      body?: PatchGenerateIn,
      opts?: { idempotencyKey?: string },
    ): Promise<PatchGenerateOut> {
      const headers: Record<string, string> = {};
      if (opts?.idempotencyKey) {
        headers["Idempotency-Key"] = opts.idempotencyKey;
      }
      return request<PatchGenerateOut>(
        "POST",
        `/findings/${encodeURIComponent(findingId)}/regenerate-fix`,
        { body: body ?? {}, headers },
      );
    },

    reverifyFinding(
      findingId: string,
      opts?: { idempotencyKey?: string },
    ): Promise<ScanCreateOut> {
      const headers: Record<string, string> = {};
      if (opts?.idempotencyKey) {
        headers["Idempotency-Key"] = opts.idempotencyKey;
      }
      return request<ScanCreateOut>(
        "POST",
        `/findings/${encodeURIComponent(findingId)}/reverify`,
        { headers },
      );
    },
  };
}

export type MirsadApiClient = ReturnType<typeof createApiClient>;

/** Browser-safe client that targets the same-origin Next.js /api/v1 BFF proxy. */
export const browserApiClient = createApiClient({ baseUrl: "/api/v1" });
