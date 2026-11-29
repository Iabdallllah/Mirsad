import Link from "next/link";
import { redirect } from "next/navigation";
import { Globe, Radar, ShieldCheck } from "lucide-react";
import { getServerApiClient } from "@/lib/api/server";
import { isApiClientError } from "@/lib/api/client";
import type { DomainOut, FindingOut, ScanOut } from "@/lib/api/types";
import { parseCoverageReceipt } from "@/lib/coverage";
import { formatLocalTimestamp } from "@/lib/domains";
import { sortFindings } from "@/lib/findings";
import { PageHeader } from "@/components/ui/page-header";
import { EmptyState } from "@/components/ui/empty-state";
import { ErrorState } from "@/components/ui/error-state";
import { ButtonLink } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import {
  ConfidenceBadge,
  FindingStatusPill,
  ScanStatusPill,
  SeverityBadge,
} from "@/components/ui/badges";

export const metadata = { title: "Dashboard" };
export const dynamic = "force-dynamic";

type DashboardPageProps = {
  searchParams: Promise<{ domain?: string }>;
};

/**
 * Dashboard (design.md §6.3): the 10-second answer to "what is my security
 * state?". Renders honest empty states and real FastAPI scan/finding data —
 * never fabricated scores or absolute safety claims.
 */
export default async function DashboardPage({ searchParams }: DashboardPageProps) {
  const { domain: domainFilter } = await searchParams;
  const { api, userId } = await getServerApiClient();
  if (!userId) redirect("/sign-in");

  let allDomains: DomainOut[] = [];
  let scans: ScanOut[] = [];
  let findings: FindingOut[] = [];
  let loadError: { message: string; requestId?: string } | null = null;

  try {
    const domainsRes = await api.listDomains();
    allDomains = domainsRes.items;

    const scopedDomains = domainFilter
      ? allDomains.filter((d) => d.id === domainFilter)
      : allDomains;

    if (scopedDomains.length > 0) {
      const [scansLists, findingsRes] = await Promise.all([
        Promise.all(
          scopedDomains.map((d) => api.listDomainScans(d.id, { limit: 10 })),
        ),
        api.listFindings({
          domain_id: domainFilter || undefined,
          limit: 50,
        }),
      ]);
      scans = scansLists
        .flatMap((res) => res.items)
        .sort(
          (a, b) =>
            new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
        );
      findings = sortFindings(findingsRes.items);
    }
  } catch (err) {
    if (isApiClientError(err)) {
      loadError = { message: err.message, requestId: err.requestId };
    } else {
      loadError = { message: "Could not load workspace security state from the API." };
    }
  }

  const hasDomains = allDomains.length > 0;
  const readyDomains = allDomains.filter(
    (d) => d.verification_status === "verified" && d.consent_recorded,
  );
  const verifiedOnly = allDomains.filter((d) => d.verification_status === "verified");
  const canRunScan = readyDomains.length > 0;
  const latestScan = scans[0] ?? null;
  const activeScan =
    scans.find((s) => s.status === "queued" || s.status === "running") ?? null;

  const scanHref = canRunScan
    ? `/domains/${readyDomains[0].id}`
    : verifiedOnly.length > 0
      ? `/domains/${verifiedOnly[0].id}?tab=verification`
      : hasDomains
        ? `/domains/${allDomains[0].id}?tab=verification`
        : "/domains/new";

  const openConfirmed = findings.filter(
    (f) => f.status === "open" && f.confidence === "confirmed",
  );
  const criticalCount = openConfirmed.filter((f) => f.severity === "critical").length;
  const highCount = openConfirmed.filter((f) => f.severity === "high").length;

  const latestCoverage = latestScan
    ? parseCoverageReceipt(latestScan.coverage)
    : null;

  const domainMap = new Map(allDomains.map((d) => [d.id, d]));

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Dashboard"
        subtitle="Evidence over assurance — what was tested, found, fixed, and verified."
        actions={
          <ButtonLink
            href={scanHref}
            data-testid="run-scan"
            aria-disabled={!canRunScan}
            title={
              canRunScan
                ? "Run a scan"
                : "Verify a domain and accept consent before running scans"
            }
            className={!canRunScan ? "pointer-events-none opacity-50" : undefined}
          >
            <Radar aria-hidden="true" className="size-4" />
            Run scan
          </ButtonLink>
        }
      />

      {loadError ? (
        <ErrorState
          title="Dashboard could not load"
          message={loadError.message}
          requestId={loadError.requestId}
          retryHref="/dashboard"
        />
      ) : !hasDomains ? (
        <EmptyState
          icon={Globe}
          testId="dashboard-empty"
          title="Add your first domain"
          description="Verify ownership of a staging or production domain, accept Rules of Engagement, then run your first scan."
          action={
            <ButtonLink href="/domains/new" data-testid="add-domain">
              Add domain
            </ButtonLink>
          }
        />
      ) : verifiedOnly.length === 0 ? (
        <EmptyState
          icon={ShieldCheck}
          title="Verify your domain"
          description="A domain must be verified before any scan can run. Open the domain to complete DNS TXT or file verification, then accept consent."
          action={
            <ButtonLink href={scanHref} data-testid="verify-domain">
              Verify domain
            </ButtonLink>
          }
        />
      ) : !canRunScan ? (
        <EmptyState
          icon={ShieldCheck}
          title="Accept Rules of Engagement consent"
          description="Your domain is verified. Record explicit authorization consent before queuing your first scan."
          action={
            <ButtonLink href={scanHref} data-testid="verify-domain">
              Review & accept consent
            </ButtonLink>
          }
        />
      ) : !latestScan ? (
        <EmptyState
          icon={Radar}
          title="Run your first scan"
          description="Your domain is verified and consented. Start a scan to see confirmed issues with sanitized evidence and an honest Coverage Receipt."
          action={
            <ButtonLink href={scanHref} data-testid="run-scan-empty">
              Run your first scan
            </ButtonLink>
          }
        />
      ) : (
        <>
          {activeScan ? (
            <Alert variant="info" title="Scan in progress">
              A scan ({activeScan.status}) is active.{" "}
              <Link
                href={`/pentests/${activeScan.id}`}
                className="font-medium text-accent underline underline-offset-4"
              >
                View live logs
              </Link>
            </Alert>
          ) : null}

          {latestScan.status === "blocked" || latestScan.status === "partial" ? (
            <Alert
              variant="warning"
              title={
                latestScan.status === "blocked"
                  ? "WAF blocked the latest scan"
                  : "Latest scan ended with partial coverage"
              }
            >
              Inspect the{" "}
              <Link
                href={`/pentests/${latestScan.id}`}
                className="font-medium text-accent underline underline-offset-4"
              >
                Coverage Receipt
              </Link>{" "}
              to see which endpoints were skipped or capped.
            </Alert>
          ) : null}

          {criticalCount > 0 ? (
            <Alert
              variant="critical"
              title={`${criticalCount} open critical issue${criticalCount === 1 ? "" : "s"}`}
              role="alert"
            >
              Review sanitized proof and triage or remediate.{" "}
              <Link
                href="/issues?severity=critical"
                className="font-medium text-accent underline underline-offset-4"
              >
                Review critical issues
              </Link>
            </Alert>
          ) : null}

          <section
            aria-labelledby="kpi-heading"
            className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
          >
            <h2 id="kpi-heading" className="sr-only">
              Security overview
            </h2>
            <KpiCard
              label="Security Score"
              value={
                latestScan.score_after !== null && latestScan.score_after !== undefined
                  ? `${latestScan.score_after}/100`
                  : "Unscored"
              }
              context={
                latestCoverage
                  ? `${latestCoverage.endpoints_scanned}/${latestCoverage.endpoints_discovered} endpoints scanned.`
                  : "Scores update only after verified remediation."
              }
            />
            <KpiCard
              label="Open critical / high issues"
              value={String(criticalCount + highCount)}
              context={`${criticalCount} Critical, ${highCount} High confirmed open`}
            />
            <KpiCard
              label="Pending PRs"
              value="—"
              context="Automated Blue Agent PRs arrive in the next milestone."
            />
            <div className="rounded-lg border border-border bg-surface-1 p-5">
              <p className="text-xs font-medium uppercase tracking-wide text-text-muted">
                Last scan
              </p>
              <div className="mt-2">
                <ScanStatusPill status={latestScan.status} />
              </div>
              <p className="mt-2 text-xs text-text-muted tabular-nums">
                {formatLocalTimestamp(latestScan.created_at)} ·{" "}
                {latestCoverage
                  ? `${latestCoverage.endpoints_scanned}/${latestCoverage.endpoints_discovered} scanned`
                  : "Coverage pending"}
              </p>
            </div>
          </section>

          {domainFilter ? (
            <p className="text-sm text-text-muted">
              Showing context for{" "}
              <span className="font-mono text-text">
                {domainMap.get(domainFilter)?.name ?? domainFilter}
              </span>
              .{" "}
              <Link
                href="/dashboard"
                className="text-accent underline underline-offset-4 hover:opacity-90"
              >
                Clear domain filter
              </Link>
            </p>
          ) : null}

          <section
            aria-labelledby="top-issues-heading"
            className="flex flex-col gap-3 rounded-lg border border-border bg-surface-1 p-6"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 id="top-issues-heading" className="text-lg font-semibold text-text">
                Top open issues
              </h2>
              <Link
                href="/issues"
                className="text-xs font-medium text-accent underline-offset-4 hover:underline"
              >
                View all issues
              </Link>
            </div>

            {openConfirmed.length === 0 ? (
              <p className="text-sm text-text-muted">
                No vulnerabilities detected within tested scope.{" "}
                <Link
                  href={`/pentests/${latestScan.id}`}
                  className="text-accent underline underline-offset-4 hover:opacity-90"
                >
                  Inspect Coverage Receipt
                </Link>
              </p>
            ) : (
              <ul className="flex flex-col gap-2.5">
                {openConfirmed.slice(0, 5).map((finding) => (
                  <li
                    key={finding.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-bg p-3.5"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={finding.severity} />
                      <ConfidenceBadge confidence={finding.confidence} />
                      <FindingStatusPill status={finding.status} />
                      <Link
                        href={`/issues/${finding.id}`}
                        className="text-sm font-medium text-text underline-offset-4 hover:text-accent hover:underline"
                      >
                        {finding.title}
                      </Link>
                      {finding.endpoint_path ? (
                        <code className="font-mono text-xs text-text-muted">
                          {finding.http_method ?? "GET"} {finding.endpoint_path}
                        </code>
                      ) : null}
                    </div>
                    <span className="text-xs text-text-muted tabular-nums">
                      {formatLocalTimestamp(finding.updated_at)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section
            aria-labelledby="honesty-heading"
            className="rounded-lg border border-border bg-surface-1 p-6"
          >
            <h2
              id="honesty-heading"
              className="flex items-center gap-2 text-lg font-semibold text-text"
            >
              <ShieldCheck aria-hidden="true" className="size-5 text-accent" />
              Coverage, not guarantees
            </h2>
            <p className="mt-1 max-w-prose text-sm text-text-muted">
              Every completed scan ships with a Coverage Receipt that lists what was tested,
              skipped, capped, and failed. &ldquo;No findings&rdquo; means no
              vulnerabilities were detected within tested scope — never a blanket guarantee
              of safety.
            </p>
            <p className="mt-3 text-xs">
              <Link
                href={`/pentests/${latestScan.id}`}
                className="text-accent underline underline-offset-4 hover:opacity-90"
              >
                Open latest Coverage Receipt
              </Link>
            </p>
          </section>
        </>
      )}
    </div>
  );
}

function KpiCard({
  label,
  value,
  context,
}: {
  label: string;
  value: string;
  context: string;
}) {
  return (
    <div className="rounded-lg border border-border bg-surface-1 p-5">
      <p className="text-xs font-medium uppercase tracking-wide text-text-muted">
        {label}
      </p>
      <p className="mt-2 font-display text-2xl font-semibold text-text tabular-nums">
        {value}
      </p>
      <p className="mt-2 text-xs text-text-muted">{context}</p>
    </div>
  );
}
