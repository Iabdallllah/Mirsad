import Link from "next/link";
import { ArrowLeft, ShieldAlert } from "lucide-react";
import { redirect } from "next/navigation";
import { getServerApiClient } from "@/lib/api/server";
import { isApiClientError } from "@/lib/api/client";
import type { DomainOut, FindingOut, PatchOut } from "@/lib/api/types";
import { EmptyState } from "@/components/ui/empty-state";
import { ErrorState } from "@/components/ui/error-state";
import { ButtonLink } from "@/components/ui/button";
import { PageHeader } from "@/components/ui/page-header";
import { FindingDetailContent } from "@/components/findings/finding-detail-content";

export const metadata = { title: "Issue" };
export const dynamic = "force-dynamic";

type IssueDetailProps = {
  params: Promise<{ findingId: string }>;
};

export default async function IssueDetailPage({ params }: IssueDetailProps) {
  const { findingId } = await params;
  const { api, userId } = await getServerApiClient();
  if (!userId) redirect("/sign-in");

  let finding: FindingOut | null = null;
  let domain: DomainOut | null = null;
  let initialPatches: PatchOut[] = [];
  let notFoundState = false;
  let loadError: { message: string; requestId?: string } | null = null;

  try {
    finding = await api.getFinding(findingId);
    const [loadedDomain, patchList] = await Promise.all([
      api.getDomain(finding.domain_id),
      api.listPatches({ finding_id: findingId, limit: 10 }).catch(() => ({
        items: [] as PatchOut[],
        next_cursor: null,
      })),
    ]);
    domain = loadedDomain;
    initialPatches = patchList.items;
  } catch (err) {
    if (isApiClientError(err) && (err.status === 404 || err.status === 422)) {
      notFoundState = true;
    } else if (isApiClientError(err)) {
      loadError = { message: err.message, requestId: err.requestId };
    } else {
      loadError = { message: "Could not load finding details from the API." };
    }
  }

  if (notFoundState) {
    return (
      <div className="flex flex-col gap-6">
        <PageHeader title="Issue detail" subtitle="Sanitized proof and triage." />
        <EmptyState
          icon={ShieldAlert}
          testId="issue-not-found"
          title="Issue not found"
          description="No finding matches this identifier in your workspace."
          action={<ButtonLink href="/issues">Back to issues</ButtonLink>}
        />
      </div>
    );
  }

  if (loadError || !finding) {
    return (
      <div className="flex flex-col gap-6">
        <PageHeader title="Issue detail" subtitle="Sanitized proof and triage." />
        <ErrorState
          title="Issue detail could not load"
          message={loadError?.message ?? "Unable to load finding."}
          requestId={loadError?.requestId}
          retryHref={`/issues/${encodeURIComponent(findingId)}`}
        />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <div>
        <Link
          href="/issues"
          className="inline-flex items-center gap-1.5 text-xs text-text-muted hover:text-text"
        >
          <ArrowLeft aria-hidden="true" className="size-3.5" />
          Back to issues
        </Link>
      </div>

      <FindingDetailContent finding={finding} domain={domain} initialPatches={initialPatches} />
    </div>
  );
}
