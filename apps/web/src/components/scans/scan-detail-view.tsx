"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AlertTriangle,
  ArrowLeft,
  Ban,
  CheckCircle2,
  Clock,
  Download,
  FileCode2,
  Loader2,
  RefreshCw,
  RotateCw,
  Terminal,
  XCircle,
} from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type {
  DomainOut,
  FindingOut,
  ScanDiffOut,
  ScanEventOut,
  ScanOut,
  UsageOut,
} from "@/lib/api/types";
import {
  buildPhaseTimeline,
  formatScanDuration,
  isTerminalScanStatus,
  parseCoverageReceipt,
  type PhaseStepState,
} from "@/lib/coverage";
import {
  checkScanPreconditions,
  formatLocalTimestamp,
  formatUtcTimestamp,
} from "@/lib/domains";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  ConfidenceBadge,
  EnvironmentBadge,
  FindingStatusPill,
  PolicyModeBadge,
  ScanStatusPill,
  SeverityBadge,
} from "@/components/ui/badges";
import { CoverageReceiptPanel } from "@/components/scans/coverage-receipt-panel";
import { ScanDiffPanel } from "@/components/scans/scan-diff-panel";

type ScanDetailViewProps = {
  initialScan: ScanOut;
  initialEvents: ScanEventOut[];
  domain: DomainOut | null;
  findings: FindingOut[];
  initialDiff?: ScanDiffOut | null;
  usage?: UsageOut | null;
};

const POLL_INTERVAL_MS = 2500;

function PhaseStateIcon({ state }: { state: PhaseStepState }) {
  switch (state) {
    case "done":
      return <CheckCircle2 aria-hidden="true" className="size-4 text-success" />;
    case "running":
      return <Loader2 aria-hidden="true" className="size-4 animate-spin text-accent" />;
    case "degraded":
      return <AlertTriangle aria-hidden="true" className="size-4 text-warning" />;
    case "failed":
      return <XCircle aria-hidden="true" className="size-4 text-critical" />;
    case "cancelled":
      return <Ban aria-hidden="true" className="size-4 text-text-muted" />;
    case "skipped":
    case "pending":
      return <Clock aria-hidden="true" className="size-4 text-text-muted" />;
  }
}

export function ScanDetailView({
  initialScan,
  initialEvents,
  domain,
  findings,
  initialDiff = null,
  usage = null,
}: ScanDetailViewProps) {
  const router = useRouter();
  const [scan, setScan] = useState<ScanOut>(initialScan);
  const [events, setEvents] = useState<ScanEventOut[]>(initialEvents);
  const [diff, setDiff] = useState<ScanDiffOut | null>(initialDiff);
  const [cancelling, setCancelling] = useState(false);
  const [retesting, setRetesting] = useState(false);
  const [downloadingFormat, setDownloadingFormat] = useState<"pdf" | "sarif" | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [showRawLogs, setShowRawLogs] = useState(false);
  const [actionError, setActionError] = useState<{
    message: string;
    requestId?: string;
  } | null>(null);
  const retestIdempotencyRef = useRef<string | null>(null);

  const isLive = !isTerminalScanStatus(scan.status);

  const refreshScan = useCallback(async () => {
    setRefreshing(true);
    try {
      const [latestScan, latestEvents] = await Promise.all([
        browserApiClient.getScan(scan.id),
        browserApiClient.listScanEvents(scan.id, { limit: 100 }),
      ]);
      setScan(latestScan);
      setEvents(latestEvents.items);
      if (isTerminalScanStatus(latestScan.status)) {
        try {
          const latestDiff = await browserApiClient.getScanDiff(scan.id);
          setDiff(latestDiff);
        } catch {
          // Leave existing diff intact if diff reload fails transiently
        }
      }
      setActionError(null);
    } catch (err) {
      if (isApiClientError(err)) {
        setActionError({ message: err.message, requestId: err.requestId });
      } else {
        setActionError({ message: "Could not refresh scan status. Please retry." });
      }
    } finally {
      setRefreshing(false);
    }
  }, [scan.id]);

  useEffect(() => {
    if (!isLive) return;
    const timer = setInterval(() => {
      void refreshScan();
    }, POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [isLive, refreshScan]);

  async function handleCancel() {
    if (cancelling || !isLive) return;
    setCancelling(true);
    setActionError(null);
    try {
      const updated = await browserApiClient.cancelScan(scan.id);
      setScan(updated);
      const latestEvents = await browserApiClient.listScanEvents(scan.id, { limit: 100 });
      setEvents(latestEvents.items);
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        setActionError({ message: err.message, requestId: err.requestId });
      } else {
        setActionError({ message: "Could not cancel scan. Please retry." });
      }
    } finally {
      setCancelling(false);
    }
  }

  const retestGate = domain ? checkScanPreconditions(domain, usage) : { allowed: true, code: null, reason: null };

  async function handleRetest() {
    if (retesting || isLive || !retestGate.allowed) return;
    setRetesting(true);
    setActionError(null);
    const key = retestIdempotencyRef.current ?? crypto.randomUUID();
    retestIdempotencyRef.current = key;
    try {
      const created = await browserApiClient.retestScan(scan.id, undefined, {
        idempotencyKey: key,
      });
      retestIdempotencyRef.current = null;
      router.push(`/pentests/${created.scan_id}`);
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        setActionError({ message: err.message, requestId: err.requestId });
      } else {
        setActionError({ message: "Could not queue retest scan. Please retry." });
      }
    } finally {
      setRetesting(false);
    }
  }

  async function handleDownload(format: "pdf" | "sarif") {
    if (downloadingFormat !== null || isLive) return;
    setDownloadingFormat(format);
    setActionError(null);
    try {
      const { blob, filename } = await browserApiClient.downloadScanReport(scan.id, format);
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    } catch (err) {
      if (isApiClientError(err)) {
        setActionError({ message: err.message, requestId: err.requestId });
      } else {
        setActionError({
          message: `Could not download ${format.toUpperCase()} report. Please retry.`,
        });
      }
    } finally {
      setDownloadingFormat(null);
    }
  }

  const parsedCoverage = parseCoverageReceipt(scan.coverage);
  const phases = buildPhaseTimeline(scan, events);
  const activePhase = phases.find((p) => p.state === "running") ?? phases[phases.length - 1];
  const diffFindingIds = new Set(
    diff
      ? [...diff.new, ...diff.persistent, ...diff.regression]
          .map((item) => item.finding_id)
          .filter((id): id is string => Boolean(id))
      : [],
  );
  const scanFindings = findings.filter(
    (f) =>
      f.first_seen_scan_id === scan.id ||
      f.last_seen_scan_id === scan.id ||
      diffFindingIds.has(f.id),
  );

  return (
    <div className="flex flex-col gap-6" data-testid="scan-detail">
      <div>
        <Link
          href="/pentests"
          className="inline-flex items-center gap-1.5 text-xs text-text-muted hover:text-text"
        >
          <ArrowLeft aria-hidden="true" className="size-3.5" />
          Back to pentests
        </Link>
      </div>

      <header className="flex flex-col gap-4 border-b border-border pb-6 sm:flex-row sm:items-start sm:justify-between">
        <div className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="font-display text-2xl font-semibold text-text sm:text-3xl">
              {domain ? domain.name : "Scan episode"}
            </h1>
            <ScanStatusPill status={scan.status} testId="scan-status" />
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
            <EnvironmentBadge environment={scan.environment} />
            <PolicyModeBadge policyMode={scan.policy_mode} />
            <span className="capitalize">Trigger: {scan.trigger}</span>
            <span className="tabular-nums">
              Created: {formatLocalTimestamp(scan.created_at)}
            </span>
            <span className="tabular-nums">
              Duration: {formatScanDuration(scan.started_at, scan.finished_at)}
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="secondary"
            onClick={() => void refreshScan()}
            disabled={refreshing}
            aria-busy={refreshing}
          >
            <RefreshCw
              aria-hidden="true"
              className={`size-4 ${refreshing ? "animate-spin" : ""}`}
            />
            Refresh
          </Button>
          {isLive ? (
            <Button
              type="button"
              variant="destructive"
              onClick={handleCancel}
              disabled={cancelling}
              aria-busy={cancelling}
              data-testid="cancel-scan"
            >
              {cancelling ? (
                <>
                  <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                  Cancelling…
                </>
              ) : (
                "Cancel scan"
              )}
            </Button>
          ) : (
            <>
              <Button
                type="button"
                variant="secondary"
                onClick={() => void handleDownload("sarif")}
                disabled={downloadingFormat !== null}
                aria-busy={downloadingFormat === "sarif"}
                data-testid="report-download-sarif"
              >
                {downloadingFormat === "sarif" ? (
                  <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                ) : (
                  <FileCode2 aria-hidden="true" className="size-4" />
                )}
                Download SARIF
              </Button>
              <Button
                type="button"
                variant="secondary"
                onClick={() => void handleDownload("pdf")}
                disabled={downloadingFormat !== null}
                aria-busy={downloadingFormat === "pdf"}
                data-testid="report-download"
              >
                {downloadingFormat === "pdf" ? (
                  <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                ) : (
                  <Download aria-hidden="true" className="size-4" />
                )}
                Download PDF
              </Button>
              <Button
                type="button"
                variant="primary"
                onClick={() => void handleRetest()}
                disabled={retesting || !retestGate.allowed}
                aria-busy={retesting}
                title={retestGate.reason ?? "Run a retest scan and compare results"}
                data-testid="retest-scan"
              >
                {retesting ? (
                  <>
                    <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                    Queuing retest…
                  </>
                ) : (
                  <>
                    <RotateCw aria-hidden="true" className="size-4" />
                    Retest
                  </>
                )}
              </Button>
            </>
          )}
        </div>
      </header>

      {isLive ? (
        <Alert variant="info" title="Live scan monitoring active">
          Polling scan status and events automatically while {scan.status}. You can safely
          navigate away and return to this URL anytime.
        </Alert>
      ) : null}

      {scan.status === "blocked" ? (
        <Alert variant="warning" title="WAF / Cloudflare blocked parts of the scan">
          A 403 or challenge blocked automated probing — this is not evidence of security.
          Review the Coverage Receipt below or{" "}
          <Link href="/domains" className="text-accent underline underline-offset-4">
            switch to a Staging domain
          </Link>
          .
        </Alert>
      ) : null}

      {scan.status === "failed" ? (
        <Alert variant="critical" title="Scan failed" role="alert">
          <p>{scan.error_message ?? "The worker encountered an error during execution."}</p>
          {scan.error_code ? (
            <p className="mt-1 font-mono text-xs">Error code: {scan.error_code}</p>
          ) : null}
        </Alert>
      ) : null}

      {actionError ? (
        <Alert variant="critical" title="Action failed" role="alert">
          <p>{actionError.message}</p>
          {actionError.requestId ? (
            <p className="mt-1 font-mono text-xs">Request ID: {actionError.requestId}</p>
          ) : null}
        </Alert>
      ) : null}

      {/* Phase Timeline (design.md §6.8, §10) */}
      <section
        aria-labelledby="phase-timeline-heading"
        data-testid="phase-timeline"
        className="rounded-lg border border-border bg-surface-1 p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="phase-timeline-heading" className="text-lg font-semibold text-text">
            Phase timeline
          </h2>
          <p aria-live="polite" className="text-xs text-text-muted">
            Current stage: {activePhase?.label} — {activePhase?.detail}
          </p>
        </div>

        <ol className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          {phases.map((step) => (
            <li
              key={step.id}
              aria-current={step.state === "running" ? "step" : undefined}
              className={`flex flex-col gap-1.5 rounded-md border p-3.5 ${
                step.state === "running"
                  ? "border-accent/60 bg-surface-2"
                  : "border-border bg-bg"
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-text">
                <PhaseStateIcon state={step.state} />
                <span>{step.label}</span>
              </div>
              <p className="text-xs text-text-muted">{step.detail}</p>
            </li>
          ))}
        </ol>
      </section>

      {/* Telemetry & counters */}
      <section
        aria-labelledby="scan-counters-heading"
        className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
      >
        <h2 id="scan-counters-heading" className="sr-only">
          Scan telemetry counters
        </h2>
        <div className="rounded-lg border border-border bg-surface-1 p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-text-muted">
            Endpoints scanned
          </p>
          <p className="mt-2 font-display text-2xl font-semibold text-text tabular-nums">
            {parsedCoverage
              ? `${parsedCoverage.endpoints_scanned} / ${parsedCoverage.endpoints_discovered}`
              : "—"}
          </p>
        </div>
        <div className="rounded-lg border border-border bg-surface-1 p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-text-muted">
            Findings in episode
          </p>
          <p className="mt-2 font-display text-2xl font-semibold text-text tabular-nums">
            {scanFindings.length}
          </p>
        </div>
        <div className="rounded-lg border border-border bg-surface-1 p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-text-muted">
            LLM tokens / calls
          </p>
          <p className="mt-2 font-display text-2xl font-semibold text-text tabular-nums">
            {scan.llm_tokens.toLocaleString()} / {scan.llm_calls}
          </p>
          <p className="mt-1 text-xs text-text-muted tabular-nums">
            Est. ${scan.cost_estimate_usd.toFixed(4)}
          </p>
        </div>
        <div className="rounded-lg border border-border bg-surface-1 p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-text-muted">
            Deterministic ratio
          </p>
          <p className="mt-2 font-display text-2xl font-semibold text-text tabular-nums">
            {scan.deterministic_ratio !== null && scan.deterministic_ratio !== undefined
              ? `${Math.round(scan.deterministic_ratio * 100)}%`
              : "—"}
          </p>
        </div>
      </section>

      {/* Structured CoverageReceipt */}
      <CoverageReceiptPanel
        domainId={scan.domain_id}
        scanStatus={scan.status}
        receipt={parsedCoverage}
        findingsCount={scanFindings.length}
      />

      {/* Scan-to-Scan Comparison */}
      <ScanDiffPanel diff={diff} />

      {/* Episode findings */}
      <section
        aria-labelledby="scan-findings-heading"
        className="flex flex-col gap-3 rounded-lg border border-border bg-surface-1 p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="scan-findings-heading" className="text-lg font-semibold text-text">
            Findings observed ({scanFindings.length})
          </h2>
          <Link
            href={`/issues?domain=${encodeURIComponent(scan.domain_id)}`}
            className="text-xs text-accent underline-offset-4 hover:underline"
          >
            Open Issues workspace
          </Link>
        </div>
        {scanFindings.length === 0 ? (
          <p className="text-sm text-text-muted">
            {isLive
              ? "Findings appear after probing and triage complete."
              : "No findings were recorded for this scan episode."}
          </p>
        ) : (
          <ul className="flex flex-col gap-2.5">
            {scanFindings.map((finding) => (
              <li
                key={finding.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-bg p-4"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={finding.severity} />
                  <ConfidenceBadge confidence={finding.confidence} />
                  <FindingStatusPill status={finding.status} />
                  <span className="text-sm font-medium text-text">{finding.title}</span>
                  {finding.endpoint_path ? (
                    <code className="font-mono text-xs text-text-muted">
                      {finding.http_method ?? "GET"} {finding.endpoint_path}
                    </code>
                  ) : null}
                </div>
                <Link
                  href={`/issues/${finding.id}`}
                  className="text-xs font-medium text-accent underline-offset-4 hover:underline"
                >
                  Inspect evidence
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Scan events & raw technical logs */}
      <section
        aria-labelledby="scan-events-heading"
        className="flex flex-col gap-4 rounded-lg border border-border bg-surface-1 p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 id="scan-events-heading" className="text-lg font-semibold text-text">
            Scan events ({events.length})
          </h2>
          <button
            type="button"
            onClick={() => setShowRawLogs((prev) => !prev)}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-border-strong bg-surface-2 px-3 text-xs font-medium text-text hover:bg-bg"
          >
            <Terminal aria-hidden="true" className="size-3.5 text-accent" />
            {showRawLogs ? "Hide raw technical logs" : "Show raw technical logs"}
          </button>
        </div>

        {events.length === 0 ? (
          <p className="text-sm text-text-muted">No scan events emitted yet.</p>
        ) : showRawLogs ? (
          <div
            data-testid="raw-scan-logs"
            tabIndex={0}
            role="region"
            aria-label="Raw technical scan logs"
            className="max-h-96 overflow-auto rounded-md border border-border bg-bg p-4 font-mono text-xs text-text"
          >
            {[...events].reverse().map((event) => (
              <div key={event.id} className="border-b border-border/50 py-1.5 last:border-b-0">
                <span className="text-text-muted">
                  [{formatUtcTimestamp(event.created_at)}]
                </span>{" "}
                <span className="text-accent">[{event.phase ?? "scan"}]</span>{" "}
                <span className="uppercase text-text-muted">[{event.level}]</span>{" "}
                <span>{event.message}</span>
                {event.metadata && Object.keys(event.metadata).length > 0 ? (
                  <pre tabIndex={0} className="mt-1 overflow-x-auto text-[11px] text-text-muted">
                    {JSON.stringify(event.metadata)}
                  </pre>
                ) : null}
              </div>
            ))}
          </div>
        ) : (
          <ul className="flex flex-col gap-2">
            {events.map((event) => (
              <li
                key={event.id}
                data-testid="scan-event-row"
                className="flex flex-wrap items-baseline justify-between gap-2 rounded-md border border-border bg-bg px-3.5 py-2.5 text-xs"
              >
                <div className="flex flex-wrap items-baseline gap-2">
                  <span className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-accent">
                    {event.phase ?? "scan"}
                  </span>
                  <span
                    className={
                      event.level === "warn"
                        ? "text-warning"
                        : event.level === "error"
                          ? "text-critical"
                          : "text-text"
                    }
                  >
                    {event.message}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-text-muted tabular-nums">
                  {formatUtcTimestamp(event.created_at)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
