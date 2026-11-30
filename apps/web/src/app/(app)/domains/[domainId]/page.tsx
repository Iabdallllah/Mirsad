import { Globe } from "lucide-react";
import { redirect } from "next/navigation";
import { getServerApiClient } from "@/lib/api/server";
import { isApiClientError } from "@/lib/api/client";
import type {
  DomainOut,
  FindingOut,
  RepoConnectionOut,
  ScanOut,
  UsageOut,
  VerificationDetailOut,
} from "@/lib/api/types";
import { EmptyState } from "@/components/ui/empty-state";
import { ErrorState } from "@/components/ui/error-state";
import { ButtonLink } from "@/components/ui/button";
import { PageHeader } from "@/components/ui/page-header";
import { DomainDetailView } from "@/components/domains/domain-detail-view";

export const metadata = { title: "Domain" };
export const dynamic = "force-dynamic";

type DomainDetailProps = {
  params: Promise<{ domainId: string }>;
  searchParams: Promise<{ tab?: string }>;
};

const VALID_TABS = new Set([
  "overview",
  "verification",
  "scans",
  "issues",
  "auth-config",
  "repo",
  "danger",
]);

export default async function DomainDetailPage({
  params,
  searchParams,
}: DomainDetailProps) {
  const { domainId } = await params;
  const { tab } = await searchParams;

  const { api, userId } = await getServerApiClient();
  if (!userId) redirect("/sign-in");

  let domain: DomainOut | null = null;
  let verification: VerificationDetailOut | null = null;
  let scans: ScanOut[] = [];
  let findings: FindingOut[] = [];
  let repos: RepoConnectionOut[] = [];
  let usage: UsageOut | null = null;
  let notFoundState = false;
  let loadError: { message: string; requestId?: string } | null = null;

  try {
    const [domainRes, verificationRes, scansRes, findingsRes, meRes, reposRes] =
      await Promise.all([
        api.getDomain(domainId),
        api.getDomainVerification(domainId),
        api.listDomainScans(domainId, { limit: 25 }),
        api.listFindings({ domain_id: domainId, limit: 25 }),
        api.getMe(),
        api.listRepos().catch(() => ({ items: [] })),
      ]);
    domain = domainRes;
    verification = verificationRes;
    scans = scansRes.items;
    findings = findingsRes.items;
    usage = meRes.usage;
    repos = reposRes.items;
  } catch (err) {
    if (isApiClientError(err) && (err.status === 404 || err.status === 422)) {
      notFoundState = true;
    } else if (isApiClientError(err)) {
      loadError = { message: err.message, requestId: err.requestId };
    } else {
      loadError = { message: "Could not load domain details from the API." };
    }
  }

  if (notFoundState) {
    return (
      <div className="flex flex-col gap-6">
        <PageHeader title="Domain detail" subtitle="Control room for a registered target." />
        <EmptyState
          icon={Globe}
          testId="domain-not-found"
          title="Domain not found"
          description="This domain does not exist in your workspace or the identifier is invalid."
          action={<ButtonLink href="/domains">Back to domains</ButtonLink>}
        />
      </div>
    );
  }

  if (loadError || !domain || !verification) {
    return (
      <div className="flex flex-col gap-6">
        <PageHeader title="Domain detail" subtitle="Control room for a registered target." />
        <ErrorState
          title="Domain detail could not load"
          message={loadError?.message ?? "Unable to fetch domain details."}
          requestId={loadError?.requestId}
          retryHref={`/domains/${encodeURIComponent(domainId)}`}
        />
      </div>
    );
  }

  const initialTab =
    tab && VALID_TABS.has(tab)
      ? (tab as
          | "overview"
          | "verification"
          | "scans"
          | "issues"
          | "auth-config"
          | "repo"
          | "danger")
      : domain.verification_status !== "verified" || !domain.consent_recorded
        ? "verification"
        : "overview";

  return (
    <DomainDetailView
      initialDomain={domain}
      initialVerification={verification}
      initialScans={scans}
      initialFindings={findings}
      initialRepos={repos}
      usage={usage}
      initialTab={initialTab}
    />
  );
}
