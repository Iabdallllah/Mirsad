"use client";

import { useState } from "react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import * as Dialog from "@radix-ui/react-dialog";
import { ArrowRight, Eye, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type {
  DomainOut,
  FindingConfidence,
  FindingOut,
  FindingSeverity,
  FindingStatus,
} from "@/lib/api/types";
import { formatLocalTimestamp } from "@/lib/domains";
import { describeVulnType, partitionByConfidence } from "@/lib/findings";
import { Alert } from "@/components/ui/alert";
import { Button, ButtonLink } from "@/components/ui/button";
import {
  ConfidenceBadge,
  FindingStatusPill,
  SeverityBadge,
} from "@/components/ui/badges";
import { FindingDetailContent } from "@/components/findings/finding-detail-content";

type IssuesWorkspaceProps = {
  initialItems: FindingOut[];
  initialNextCursor: string | null;
  domains: DomainOut[];
  hasAnyScans: boolean;
  latestScanId: string | null;
  filters: {
    domainId: string;
    severity: FindingSeverity | "";
    status: FindingStatus | "";
    confidence: FindingConfidence | "";
    vulnType: string;
    endpoint: string;
  };
};

const SEVERITIES: FindingSeverity[] = ["critical", "high", "medium", "low"];
const STATUSES: FindingStatus[] = [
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
];

export function IssuesWorkspace({
  initialItems,
  initialNextCursor,
  domains,
  hasAnyScans,
  latestScanId,
  filters,
}: IssuesWorkspaceProps) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();

  const [items, setItems] = useState<FindingOut[]>(initialItems);
  const [nextCursor, setNextCursor] = useState<string | null>(initialNextCursor);
  const [loadingMore, setLoadingMore] = useState(false);
  const [loadMoreError, setLoadMoreError] = useState<string | null>(null);
  const [drawerFinding, setDrawerFinding] = useState<FindingOut | null>(null);

  const [endpointDraft, setEndpointDraft] = useState(filters.endpoint);
  const [vulnDraft, setVulnDraft] = useState(filters.vulnType);

  const domainMap = new Map(domains.map((d) => [d.id, d]));
  const hasActiveFilters = Boolean(
    filters.domainId ||
      filters.severity ||
      filters.status ||
      filters.confidence ||
      filters.vulnType ||
      filters.endpoint,
  );

  function pushFilters(patch: Record<string, string>) {
    const params = new URLSearchParams(searchParams.toString());
    for (const [key, value] of Object.entries(patch)) {
      if (!value) params.delete(key);
      else params.set(key, value);
    }
    const qs = params.toString();
    router.push(qs ? `${pathname}?${qs}` : pathname);
  }

  function clearFilters() {
    setEndpointDraft("");
    setVulnDraft("");
    router.push(pathname);
  }

  async function loadMore() {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    setLoadMoreError(null);
    try {
      const page = await browserApiClient.listFindings({
        domain_id: filters.domainId || undefined,
        severity: filters.severity || undefined,
        status: filters.status || undefined,
        confidence: filters.confidence || undefined,
        vuln_type: filters.vulnType || undefined,
        endpoint: filters.endpoint || undefined,
        cursor: nextCursor,
        limit: 50,
      });
      setItems((prev) => [...prev, ...page.items]);
      setNextCursor(page.next_cursor ?? null);
    } catch (err) {
      setLoadMoreError(
        isApiClientError(err)
          ? `${err.message} (Request ID: ${err.requestId})`
          : "Could not load additional findings.",
      );
    } finally {
      setLoadingMore(false);
    }
  }

  function handleFindingUpdated(updated: FindingOut) {
    setItems((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
    setDrawerFinding(updated);
  }

  const { confirmed, suspected } = partitionByConfidence(items);

  return (
    <div className="flex flex-col gap-6">
      {/* Filter bar */}
      <form
        onSubmit={(event) => {
          event.preventDefault();
          pushFilters({
            endpoint: endpointDraft.trim(),
            vuln_type: vulnDraft.trim(),
          });
        }}
        className="grid gap-3 rounded-lg border border-border bg-surface-1 p-4 sm:grid-cols-2 lg:grid-cols-6"
      >
        <div>
          <label
            htmlFor="filter-severity"
            className="text-xs font-medium uppercase tracking-wide text-text-muted"
          >
            Severity
          </label>
          <select
            id="filter-severity"
            data-testid="filter-severity"
            value={filters.severity}
            onChange={(event) => pushFilters({ severity: event.target.value })}
            className="mt-1 min-h-11 w-full rounded-md border border-border-strong bg-bg px-3 text-sm text-text"
          >
            <option value="">All severities</option>
            {SEVERITIES.map((sev) => (
              <option key={sev} value={sev}>
                {sev}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label
            htmlFor="filter-confidence"
            className="text-xs font-medium uppercase tracking-wide text-text-muted"
          >
            Confidence
          </label>
          <select
            id="filter-confidence"
            data-testid="filter-confidence"
            value={filters.confidence}
            onChange={(event) => pushFilters({ confidence: event.target.value })}
            className="mt-1 min-h-11 w-full rounded-md border border-border-strong bg-bg px-3 text-sm text-text"
          >
            <option value="">All confidence</option>
            <option value="confirmed">Confirmed</option>
            <option value="suspected">Suspected</option>
          </select>
        </div>

        <div>
          <label
            htmlFor="filter-status"
            className="text-xs font-medium uppercase tracking-wide text-text-muted"
          >
            Status
          </label>
          <select
            id="filter-status"
            data-testid="filter-status"
            value={filters.status}
            onChange={(event) => pushFilters({ status: event.target.value })}
            className="mt-1 min-h-11 w-full rounded-md border border-border-strong bg-bg px-3 text-sm text-text"
          >
            <option value="">All statuses</option>
            {STATUSES.map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label
            htmlFor="filter-vuln-type"
            className="text-xs font-medium uppercase tracking-wide text-text-muted"
          >
            Type
          </label>
          <input
            id="filter-vuln-type"
            type="text"
            value={vulnDraft}
            onChange={(event) => setVulnDraft(event.target.value)}
            placeholder="sql_injection"
            className="mt-1 min-h-11 w-full rounded-md border border-border-strong bg-bg px-3 font-mono text-xs text-text placeholder:text-text-muted"
          />
        </div>

        <div>
          <label
            htmlFor="filter-endpoint"
            className="text-xs font-medium uppercase tracking-wide text-text-muted"
          >
            Endpoint
          </label>
          <input
            id="filter-endpoint"
            type="text"
            value={endpointDraft}
            onChange={(event) => setEndpointDraft(event.target.value)}
            placeholder="/api/login"
            className="mt-1 min-h-11 w-full rounded-md border border-border-strong bg-bg px-3 font-mono text-xs text-text placeholder:text-text-muted"
          />
        </div>

        <div className="flex items-end gap-2">
          <Button type="submit" variant="secondary" className="flex-1">
            Apply
          </Button>
          {hasActiveFilters ? (
            <Button type="button" variant="ghost" onClick={clearFilters}>
              Clear
            </Button>
          ) : null}
        </div>
      </form>

      {items.length === 0 ? (
        hasActiveFilters ? (
          <div className="flex flex-col items-start gap-3 rounded-lg border border-border bg-surface-1 p-6">
            <h2 className="text-base font-semibold text-text">
              No issues match the current filters
            </h2>
            <p className="text-sm text-text-muted">
              Clear or adjust the filters above to view findings across your workspace.
            </p>
            <Button type="button" variant="secondary" onClick={clearFilters}>
              Clear filters
            </Button>
          </div>
        ) : hasAnyScans ? (
          <Alert variant="info" title="No vulnerabilities detected within tested scope.">
            <p>
              Completed scans reported zero issues. Review the Coverage Receipt to see
              tested endpoints and any skipped or auth-gated paths.
            </p>
            {latestScanId ? (
              <div className="mt-3">
                <ButtonLink href={`/pentests/${latestScanId}`} variant="secondary">
                  View Coverage Receipt
                </ButtonLink>
              </div>
            ) : null}
          </Alert>
        ) : (
          <div
            data-testid="issues-empty"
            className="flex flex-col items-start gap-3 rounded-lg border border-border bg-surface-1 p-6"
          >
            <div className="flex items-center gap-2 text-text">
              <ShieldAlert aria-hidden="true" className="size-5 text-accent" />
              <h2 className="text-base font-semibold">No issues yet</h2>
            </div>
            <p className="text-sm text-text-muted">
              Findings appear here after a verified domain finishes scanning. Every finding
              includes sanitized proof and a deterministic fingerprint.
            </p>
            <ButtonLink href="/domains">View domains</ButtonLink>
          </div>
        )
      ) : (
        <div className="flex flex-col gap-8">
          {confirmed.length > 0 ? (
            <FindingsSection
              title={`Confirmed issues (${confirmed.length})`}
              description="Verified with repeatable deterministic evidence."
              findings={confirmed}
              domainMap={domainMap}
              onInspect={setDrawerFinding}
            />
          ) : null}

          {suspected.length > 0 ? (
            <FindingsSection
              title={`Suspected · Informational signals (${suspected.length})`}
              description="Informational signals are not scored and receive no automatic PR until confirmed."
              findings={suspected}
              domainMap={domainMap}
              onInspect={setDrawerFinding}
            />
          ) : null}

          {nextCursor ? (
            <div className="flex flex-col items-start gap-2">
              {loadMoreError ? (
                <p role="alert" className="text-xs text-critical">
                  {loadMoreError}
                </p>
              ) : null}
              <Button
                type="button"
                variant="secondary"
                disabled={loadingMore}
                onClick={loadMore}
              >
                {loadingMore ? "Loading…" : "Load more findings"}
              </Button>
            </div>
          ) : null}
        </div>
      )}

      {/* Finding Detail Drawer (Radix Dialog: focus-trapped, Esc closes, restores focus) */}
      <Dialog.Root
        open={drawerFinding !== null}
        onOpenChange={(open) => {
          if (!open) setDrawerFinding(null);
        }}
      >
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-40 bg-bg/80" />
          <Dialog.Content
            data-testid="finding-detail-drawer"
            className="fixed inset-y-0 right-0 z-50 w-full max-w-2xl overflow-y-auto border-l border-border-strong bg-bg p-6"
          >
            <div className="mb-4 flex items-center justify-between gap-2">
              <Dialog.Title className="text-xs font-medium uppercase tracking-wide text-text-muted">
                Finding inspector
              </Dialog.Title>
              <Dialog.Close asChild>
                <button
                  type="button"
                  aria-label="Close finding detail drawer"
                  className="inline-flex size-10 items-center justify-center rounded-md border border-border text-text-muted hover:bg-surface-2 hover:text-text"
                >
                  <X aria-hidden="true" className="size-4" />
                </button>
              </Dialog.Close>
            </div>
            <Dialog.Description className="sr-only">
              Sanitized proof, deduplication fingerprint, and triage controls for the
              selected security finding.
            </Dialog.Description>
            {drawerFinding ? (
              <FindingDetailContent
                key={drawerFinding.id}
                finding={drawerFinding}
                domain={domainMap.get(drawerFinding.domain_id) ?? null}
                isDrawer
                onUpdated={handleFindingUpdated}
              />
            ) : null}
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}

function FindingsSection({
  title,
  description,
  findings,
  domainMap,
  onInspect,
}: {
  title: string;
  description: string;
  findings: FindingOut[];
  domainMap: Map<string, DomainOut>;
  onInspect: (finding: FindingOut) => void;
}) {
  return (
    <section className="flex flex-col gap-3">
      <div>
        <h2 className="flex items-center gap-2 text-lg font-semibold text-text">
          <ShieldCheck aria-hidden="true" className="size-5 text-accent" />
          {title}
        </h2>
        <p className="mt-0.5 text-xs text-text-muted">{description}</p>
      </div>

      <div className="hidden overflow-x-auto rounded-lg border border-border md:block">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">{title}</caption>
          <thead className="bg-surface-2 text-xs uppercase tracking-wide text-text-muted">
            <tr>
              <th scope="col" className="px-4 py-3 font-medium">
                Severity
              </th>
              <th scope="col" className="px-4 py-3 font-medium">
                Finding
              </th>
              <th scope="col" className="px-4 py-3 font-medium">
                Endpoint
              </th>
              <th scope="col" className="px-4 py-3 font-medium">
                Confidence
              </th>
              <th scope="col" className="px-4 py-3 font-medium">
                Status
              </th>
              <th scope="col" className="px-4 py-3 font-medium">
                Last seen
              </th>
              <th scope="col" className="px-4 py-3 text-right font-medium">
                Actions
              </th>
            </tr>
          </thead>
          <tbody>
            {findings.map((finding) => {
              const target = domainMap.get(finding.domain_id);
              return (
                <tr
                  key={finding.id}
                  data-testid="issue-row"
                  className="border-t border-border bg-surface-1 hover:bg-surface-2/60"
                >
                  <td className="px-4 py-3">
                    <SeverityBadge severity={finding.severity} />
                  </td>
                  <td className="px-4 py-3">
                    <Link
                      href={`/issues/${finding.id}`}
                      className="font-medium text-text underline-offset-4 hover:text-accent hover:underline"
                    >
                      {finding.title}
                    </Link>
                    <p className="mt-0.5 text-xs text-text-muted">
                      {describeVulnType(finding.vuln_type)}
                      {target ? ` · ${target.name}` : ""}
                    </p>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-text-muted">
                    {finding.endpoint_path
                      ? `${finding.http_method ?? "GET"} ${finding.endpoint_path}`
                      : "—"}
                  </td>
                  <td className="px-4 py-3">
                    <ConfidenceBadge confidence={finding.confidence} />
                  </td>
                  <td className="px-4 py-3">
                    <FindingStatusPill status={finding.status} />
                  </td>
                  <td className="px-4 py-3 text-xs text-text-muted tabular-nums">
                    {formatLocalTimestamp(finding.updated_at)}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex items-center justify-end gap-2">
                      <Button
                        type="button"
                        variant="secondary"
                        onClick={() => onInspect(finding)}
                        data-testid="inspect-finding-drawer"
                        className="px-3 text-xs"
                      >
                        <Eye aria-hidden="true" className="size-3.5" />
                        Inspect
                      </Button>
                      <Link
                        href={`/issues/${finding.id}`}
                        className="inline-flex items-center gap-1 text-xs font-medium text-accent underline-offset-4 hover:underline"
                      >
                        Detail
                        <ArrowRight aria-hidden="true" className="size-3.5" />
                      </Link>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <ul className="flex flex-col gap-3 md:hidden">
        {findings.map((finding) => {
          const target = domainMap.get(finding.domain_id);
          return (
            <li
              key={finding.id}
              data-testid="issue-row"
              className="flex flex-col gap-2.5 rounded-lg border border-border bg-surface-1 p-4"
            >
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={finding.severity} />
                <ConfidenceBadge confidence={finding.confidence} />
                <FindingStatusPill status={finding.status} />
              </div>
              <Link
                href={`/issues/${finding.id}`}
                className="text-sm font-semibold text-text underline-offset-4 hover:text-accent hover:underline"
              >
                {finding.title}
              </Link>
              {finding.endpoint_path ? (
                <code className="break-all font-mono text-xs text-text-muted">
                  {finding.http_method ?? "GET"} {finding.endpoint_path}
                </code>
              ) : null}
              <p className="text-xs text-text-muted">
                {target ? `${target.name} · ` : ""}
                {formatLocalTimestamp(finding.updated_at)}
              </p>
              <div className="flex flex-wrap gap-2 pt-1">
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => onInspect(finding)}
                >
                  Inspect drawer
                </Button>
                <ButtonLink href={`/issues/${finding.id}`} variant="ghost">
                  Open detail
                </ButtonLink>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
