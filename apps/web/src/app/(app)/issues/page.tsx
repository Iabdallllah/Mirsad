import { Suspense } from "react";
import { redirect } from "next/navigation";
import { getServerApiClient } from "@/lib/api/server";
import { isApiClientError } from "@/lib/api/client";
import type {
  DomainOut,
  FindingConfidence,
  FindingOut,
  FindingSeverity,
  FindingStatus,
} from "@/lib/api/types";
import { PageHeader } from "@/components/ui/page-header";
import { ErrorState } from "@/components/ui/error-state";
import { IssuesWorkspace } from "@/components/findings/issues-workspace";

export const metadata = { title: "Issues" };
export const dynamic = "force-dynamic";

type IssuesPageProps = {
  searchParams: Promise<{
    domain?: string;
    domain_id?: string;
    severity?: string;
    status?: string;
    confidence?: string;
    vuln_type?: string;
    endpoint?: string;
  }>;
};

const VALID_SEVERITIES = new Set<FindingSeverity>([
  "critical",
  "high",
  "medium",
  "low",
]);
const VALID_CONFIDENCES = new Set<FindingConfidence>(["confirmed", "suspected"]);
const VALID_STATUSES = new Set<FindingStatus>([
  "open",
  "patch_needs_review",
  "pr_open",
  "waiting_deploy",
  "verifying",
  "verified_fixed",
  "still_vulnerable",
  "false_positive",
  "wont_fix",
  "regression",
]);

export default async function IssuesPage({ searchParams }: IssuesPageProps) {
  const params = await searchParams;
  const { api, userId } = await getServerApiClient();
  if (!userId) redirect("/sign-in");

  const domainId = (params.domain_id ?? params.domain ?? "").trim();
  const severity =
    params.severity && VALID_SEVERITIES.has(params.severity as FindingSeverity)
      ? (params.severity as FindingSeverity)
      : "";
  const confidence =
    params.confidence && VALID_CONFIDENCES.has(params.confidence as FindingConfidence)
      ? (params.confidence as FindingConfidence)
      : "";
  const status =
    params.status && VALID_STATUSES.has(params.status as FindingStatus)
      ? (params.status as FindingStatus)
      : "";
  const vulnType = (params.vuln_type ?? "").trim();
  const endpoint = (params.endpoint ?? "").trim();

  let items: FindingOut[] = [];
  let nextCursor: string | null = null;
  let domains: DomainOut[] = [];
  let hasAnyScans = false;
  let latestScanId: string | null = null;
  let loadError: { message: string; requestId?: string } | null = null;

  try {
    const [domainsRes, findingsRes] = await Promise.all([
      api.listDomains(),
      api.listFindings({
        limit: 50,
        domain_id: domainId || undefined,
        severity: severity || undefined,
        status: status || undefined,
        confidence: confidence || undefined,
        vuln_type: vulnType || undefined,
        endpoint: endpoint || undefined,
      }),
    ]);

    domains = domainsRes.items;
    items = findingsRes.items;
    nextCursor = findingsRes.next_cursor ?? null;

    if (items.length === 0 && domains.length > 0) {
      const scanDomains = domainId
        ? domains.filter((d) => d.id === domainId)
        : domains;
      if (scanDomains.length > 0) {
        const scansLists = await Promise.all(
          scanDomains.map((d) => api.listDomainScans(d.id, { limit: 1 })),
        );
        const allLatest = scansLists
          .flatMap((res) => res.items)
          .sort(
            (a, b) =>
              new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
          );
        if (allLatest.length > 0) {
          hasAnyScans = true;
          latestScanId = allLatest[0].id;
        }
      }
    }
  } catch (err) {
    if (isApiClientError(err)) {
      loadError = { message: err.message, requestId: err.requestId };
    } else {
      loadError = { message: "Could not load findings from the API." };
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Issues"
        subtitle="Confirmed findings and informational signals, with sanitized evidence."
      />

      {loadError ? (
        <ErrorState
          title="Issues could not load"
          message={loadError.message}
          requestId={loadError.requestId}
          retryHref="/issues"
        />
      ) : (
        <Suspense fallback={null}>
          <IssuesWorkspace
            key={JSON.stringify({
              domainId,
              severity,
              status,
              confidence,
              vulnType,
              endpoint,
              firstId: items[0]?.id ?? "",
              firstUpdated: items[0]?.updated_at ?? "",
            })}
            initialItems={items}
            initialNextCursor={nextCursor}
            domains={domains}
            hasAnyScans={hasAnyScans}
            latestScanId={latestScanId}
            filters={{
              domainId,
              severity,
              status,
              confidence,
              vulnType,
              endpoint,
            }}
          />
        </Suspense>
      )}
    </div>
  );
}
