"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { ExternalLink, GitBranch, GitPullRequest, Loader2 } from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type { PatchOut, PatchStatus } from "@/lib/api/types";
import { formatLocalTimestamp } from "@/lib/domains";
import { Alert } from "@/components/ui/alert";
import { Button, ButtonLink } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { PageHeader } from "@/components/ui/page-header";
import { PatchStatusBadge, SeverityBadge } from "@/components/ui/badges";

type FilterOption =
  | { id: "all"; label: string }
  | { id: PatchStatus; label: string }
  | { id: "generating"; label: string };

const FILTER_OPTIONS: readonly FilterOption[] = [
  { id: "all", label: "All PRs" },
  { id: "pr_open", label: "PR Open" },
  { id: "ci_failed", label: "CI Failed" },
  { id: "changes_requested", label: "Changes Requested" },
  { id: "merged", label: "Merged" },
  { id: "generating", label: "Generating / Queued" },
];

type PrReviewsWorkspaceProps = {
  initialItems: PatchOut[];
  initialNextCursor: string | null;
};

export function PrReviewsWorkspace({
  initialItems,
  initialNextCursor,
}: PrReviewsWorkspaceProps) {
  const [items, setItems] = useState<PatchOut[]>(initialItems);
  const [nextCursor, setNextCursor] = useState<string | null>(initialNextCursor);
  const [activeFilter, setActiveFilter] = useState<FilterOption["id"]>("all");
  const [loadingMore, setLoadingMore] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const filteredItems = useMemo(() => {
    if (activeFilter === "all") return items;
    if (activeFilter === "generating") {
      return items.filter(
        (p) => p.generation_status === "queued" || p.generation_status === "running",
      );
    }
    return items.filter((p) => p.status === activeFilter);
  }, [activeFilter, items]);

  async function handleLoadMore() {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    setLoadError(null);
    try {
      const page = await browserApiClient.listPatches({ cursor: nextCursor, limit: 50 });
      setItems((prev) => {
        const seen = new Set(prev.map((p) => p.id));
        return [...prev, ...page.items.filter((p) => !seen.has(p.id))];
      });
      setNextCursor(page.next_cursor ?? null);
    } catch (err) {
      setLoadError(
        isApiClientError(err) ? err.message : "Could not load additional pull requests.",
      );
    } finally {
      setLoadingMore(false);
    }
  }

  return (
    <div className="flex flex-col gap-6" data-testid="pr-reviews-page">
      <PageHeader
        title="PR Reviews"
        subtitle="Status mirror for Mirsad-authored Draft pull requests. Review and merge always happen on GitHub — Mirsad never auto-merges."
        actions={
          <ButtonLink href="/issues" variant="secondary">
            Browse confirmed issues
          </ButtonLink>
        }
      />

      {items.length > 0 ? (
        <div
          role="group"
          aria-label="Filter pull requests by state"
          className="flex flex-wrap items-center gap-2"
        >
          {FILTER_OPTIONS.map((opt) => {
            const active = opt.id === activeFilter;
            return (
              <button
                key={opt.id}
                type="button"
                aria-pressed={active}
                onClick={() => setActiveFilter(opt.id)}
                className={`min-h-10 rounded-full border px-3.5 text-xs font-medium transition-colors ${
                  active
                    ? "border-accent/60 bg-accent/15 text-accent"
                    : "border-border bg-surface-1 text-text-muted hover:bg-surface-2 hover:text-text"
                }`}
              >
                {opt.label}
              </button>
            );
          })}
        </div>
      ) : null}

      {loadError ? (
        <Alert variant="critical" title="Could not load more PRs">
          <span>{loadError}</span>
        </Alert>
      ) : null}

      {items.length === 0 ? (
        <EmptyState
          icon={GitPullRequest}
          testId="pr-reviews-empty"
          title="No pull requests yet"
          description="Open any Confirmed issue on a repository-linked domain and click Generate Draft Fix PR. Mirsad opens Draft PRs for review and never auto-merges."
          action={
            <div className="flex flex-wrap items-center justify-center gap-3">
              <ButtonLink href="/issues" variant="primary">
                View confirmed issues
              </ButtonLink>
              <ButtonLink href="/settings?tab=github" variant="secondary">
                GitHub settings
              </ButtonLink>
            </div>
          }
        />
      ) : filteredItems.length === 0 ? (
        <EmptyState
          icon={GitPullRequest}
          title="No pull requests in this state"
          description="Try another filter or switch back to All PRs."
          action={
            <Button type="button" variant="secondary" onClick={() => setActiveFilter("all")}>
              Show all PRs
            </Button>
          }
        />
      ) : (
        <ul data-testid="pr-reviews-list" className="flex flex-col gap-3">
          {filteredItems.map((patch) => (
            <li
              key={patch.id}
              data-testid={`pr-row-${patch.id}`}
              className="flex flex-col gap-3 rounded-lg border border-border bg-surface-1 p-5 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="flex min-w-0 flex-col gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <PatchStatusBadge
                    status={patch.status}
                    generationStatus={patch.generation_status}
                    isDraft={patch.is_draft}
                  />
                  {patch.finding ? <SeverityBadge severity={patch.finding.severity} /> : null}
                  {patch.repo_full_name ? (
                    <span className="text-xs font-medium text-text-muted">
                      {patch.repo_full_name}
                    </span>
                  ) : null}
                </div>

                <Link
                  href={`/pr-reviews/${encodeURIComponent(patch.id)}`}
                  className="text-base font-semibold text-text hover:text-accent"
                >
                  {patch.pr_title ?? patch.finding?.title ?? patch.branch_name}
                </Link>

                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-text-muted">
                  <span className="inline-flex items-center gap-1 font-mono">
                    <GitBranch aria-hidden="true" className="size-3.5" />
                    {patch.branch_name}
                  </span>
                  {patch.finding?.domain_name ? (
                    <span>Domain: {patch.finding.domain_name}</span>
                  ) : null}
                  {patch.ci_status ? <span>CI: {patch.ci_status}</span> : null}
                  <span>Updated {formatLocalTimestamp(patch.updated_at)}</span>
                </div>
              </div>

              <div className="flex shrink-0 flex-wrap items-center gap-2">
                {patch.pr_url ? (
                  <a
                    href={patch.pr_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex min-h-11 items-center gap-1.5 rounded-md border border-border-strong bg-bg px-3.5 text-xs font-medium text-text hover:bg-surface-2"
                  >
                    Open PR #{patch.pr_number ?? ""}
                    <ExternalLink aria-hidden="true" className="size-3.5" />
                  </a>
                ) : null}
                <ButtonLink
                  href={`/pr-reviews/${encodeURIComponent(patch.id)}`}
                  variant="secondary"
                >
                  View diff
                </ButtonLink>
              </div>
            </li>
          ))}
        </ul>
      )}

      {nextCursor ? (
        <div className="flex justify-center">
          <Button type="button" variant="secondary" disabled={loadingMore} onClick={handleLoadMore}>
            {loadingMore ? <Loader2 aria-hidden="true" className="size-4 animate-spin" /> : null}
            Load more pull requests
          </Button>
        </div>
      ) : null}
    </div>
  );
}
