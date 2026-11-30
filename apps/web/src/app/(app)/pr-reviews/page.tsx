import { redirect } from "next/navigation";
import { getServerApiClient } from "@/lib/api/server";
import { isApiClientError } from "@/lib/api/client";
import type { PatchOut } from "@/lib/api/types";
import { ErrorState } from "@/components/ui/error-state";
import { PageHeader } from "@/components/ui/page-header";
import { PrReviewsWorkspace } from "@/components/patches/pr-reviews-workspace";

export const metadata = { title: "PR Reviews" };
export const dynamic = "force-dynamic";

export default async function PrReviewsPage() {
  const { api, userId } = await getServerApiClient();
  if (!userId) redirect("/sign-in");

  let items: PatchOut[] = [];
  let nextCursor: string | null = null;
  let loadError: { message: string; requestId?: string } | null = null;

  try {
    const res = await api.listPatches({ limit: 50 });
    items = res.items;
    nextCursor = res.next_cursor ?? null;
  } catch (err) {
    loadError = isApiClientError(err)
      ? { message: err.message, requestId: err.requestId }
      : { message: "Could not load PR review status from the API." };
  }

  if (loadError) {
    return (
      <div className="flex flex-col gap-6">
        <PageHeader
          title="PR Reviews"
          subtitle="Status mirror for Mirsad-authored Draft pull requests."
        />
        <ErrorState
          title="PR reviews could not load"
          message={loadError.message}
          requestId={loadError.requestId}
          retryHref="/pr-reviews"
        />
      </div>
    );
  }

  return <PrReviewsWorkspace initialItems={items} initialNextCursor={nextCursor} />;
}
