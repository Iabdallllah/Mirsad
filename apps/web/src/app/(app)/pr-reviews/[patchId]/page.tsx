import Link from "next/link";
import { ArrowLeft, GitPullRequest } from "lucide-react";
import { redirect } from "next/navigation";
import { getServerApiClient } from "@/lib/api/server";
import { isApiClientError } from "@/lib/api/client";
import type { PatchOut } from "@/lib/api/types";
import { EmptyState } from "@/components/ui/empty-state";
import { ErrorState } from "@/components/ui/error-state";
import { ButtonLink } from "@/components/ui/button";
import { PageHeader } from "@/components/ui/page-header";
import { PrReviewDetailContent } from "@/components/patches/pr-review-detail-content";

type PrDetailProps = {
  params: Promise<{ patchId: string }>;
};

export const metadata = { title: "Pull request" };
export const dynamic = "force-dynamic";

export default async function PrReviewDetailPage({ params }: PrDetailProps) {
  const { patchId } = await params;
  const { api, userId } = await getServerApiClient();
  if (!userId) redirect("/sign-in");

  let patch: PatchOut | null = null;
  let notFoundState = false;
  let loadError: { message: string; requestId?: string } | null = null;

  try {
    patch = await api.getPatch(patchId);
  } catch (err) {
    if (isApiClientError(err) && (err.status === 404 || err.status === 422)) {
      notFoundState = true;
    } else if (isApiClientError(err)) {
      loadError = { message: err.message, requestId: err.requestId };
    } else {
      loadError = { message: "Could not load pull request details from the API." };
    }
  }

  if (notFoundState) {
    return (
      <div className="flex flex-col gap-6">
        <PageHeader title="PR review" subtitle="Pull request status and sanitized diff." />
        <EmptyState
          icon={GitPullRequest}
          testId="pr-not-found"
          title="Pull request not found"
          description="No Blue Agent patch matches this identifier in your workspace."
          action={<ButtonLink href="/pr-reviews">Back to PR reviews</ButtonLink>}
        />
      </div>
    );
  }

  if (loadError || !patch) {
    return (
      <div className="flex flex-col gap-6">
        <PageHeader title="PR review" subtitle="Pull request status and sanitized diff." />
        <ErrorState
          title="PR detail could not load"
          message={loadError?.message ?? "Unable to load patch."}
          requestId={loadError?.requestId}
          retryHref={`/pr-reviews/${encodeURIComponent(patchId)}`}
        />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <div>
        <Link
          href="/pr-reviews"
          className="inline-flex items-center gap-1.5 text-xs text-text-muted hover:text-text"
        >
          <ArrowLeft aria-hidden="true" className="size-3.5" />
          Back to PR reviews
        </Link>
      </div>

      <PrReviewDetailContent initialPatch={patch} />
    </div>
  );
}
