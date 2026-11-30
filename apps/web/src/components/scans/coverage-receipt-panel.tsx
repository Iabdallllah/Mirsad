"use client";

import { useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Info,
  ShieldAlert,
  ShieldCheck,
  SkipForward,
  XCircle,
} from "lucide-react";
import type { ScanStatus } from "@/lib/api/types";
import {
  describeSkipReason,
  type CoverageOutcome,
  type ParsedCoverageReceipt,
} from "@/lib/coverage";
import { Alert } from "@/components/ui/alert";
import { ButtonLink } from "@/components/ui/button";

type CoverageReceiptPanelProps = {
  domainId: string;
  scanStatus: ScanStatus;
  receipt: ParsedCoverageReceipt | null;
  findingsCount: number;
};

type OutcomeFilter = "all" | CoverageOutcome;

function OutcomeBadge({ outcome }: { outcome: CoverageOutcome }) {
  switch (outcome) {
    case "scanned":
      return (
        <span className="inline-flex items-center gap-1 rounded-full border border-success/40 bg-success/10 px-2 py-0.5 text-xs font-medium text-success">
          <CheckCircle2 aria-hidden="true" className="size-3" />
          Scanned
        </span>
      );
    case "skipped":
      return (
        <span className="inline-flex items-center gap-1 rounded-full border border-info/40 bg-info/10 px-2 py-0.5 text-xs font-medium text-info">
          <SkipForward aria-hidden="true" className="size-3" />
          Skipped
        </span>
      );
    case "capped":
      return (
        <span className="inline-flex items-center gap-1 rounded-full border border-warning/40 bg-warning/10 px-2 py-0.5 text-xs font-medium text-warning">
          <AlertTriangle aria-hidden="true" className="size-3" />
          Capped
        </span>
      );
    case "failed":
      return (
        <span className="inline-flex items-center gap-1 rounded-full border border-critical/40 bg-critical/10 px-2 py-0.5 text-xs font-medium text-critical">
          <XCircle aria-hidden="true" className="size-3" />
          Failed
        </span>
      );
  }
}

export function CoverageReceiptPanel({
  domainId,
  scanStatus,
  receipt,
  findingsCount,
}: CoverageReceiptPanelProps) {
  const [outcomeFilter, setOutcomeFilter] = useState<OutcomeFilter>("all");

  if (!receipt) {
    return (
      <section
        aria-labelledby="coverage-receipt-heading"
        data-testid="coverage-receipt"
        className="rounded-lg border border-border bg-surface-1 p-6"
      >
        <h2 id="coverage-receipt-heading" className="text-lg font-semibold text-text">
          Coverage Receipt
        </h2>
        <p className="mt-2 text-sm text-text-muted">
          {scanStatus === "queued" || scanStatus === "running"
            ? "The Coverage Receipt will be populated once recon and probing finish (or hit a safety/budget cap)."
            : "No Coverage Receipt was recorded for this scan."}
        </p>
      </section>
    );
  }

  const filteredEntries =
    outcomeFilter === "all"
      ? receipt.entries
      : receipt.entries.filter((entry) => entry.outcome === outcomeFilter);

  const skippedEntries = Object.entries(receipt.skipped_by_reason);
  const refusalEntries = Object.entries(receipt.refusals_by_reason);
  const hasAuthRequired = (receipt.skipped_by_reason.auth_required ?? 0) > 0;
  const zeroFindingsCompleted =
    (scanStatus === "completed" || scanStatus === "partial") && findingsCount === 0;

  return (
    <section
      aria-labelledby="coverage-receipt-heading"
      data-testid="coverage-receipt"
      className="flex flex-col gap-6 rounded-lg border border-border bg-surface-1 p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="coverage-receipt-heading" className="text-lg font-semibold text-text">
            Coverage Receipt
          </h2>
          <p className="mt-1 text-sm text-text-muted">
            Honest accounting of what{" "}
            <span className="font-mono text-text">{receipt.target || "this scan"}</span>{" "}
            discovered, scanned, skipped, capped, or failed to test.
          </p>
        </div>
        <span className="rounded-full border border-border-strong bg-surface-2 px-3 py-1 text-xs font-medium text-text tabular-nums">
          {receipt.requests_used} / {receipt.request_budget} requests used
        </span>
      </div>

      {zeroFindingsCompleted ? (
        <Alert variant="info" title="No vulnerabilities detected within tested scope.">
          <p>
            Zero findings does not guarantee safety — review skipped, auth-gated, capped, or
            failed endpoints below to understand blind spots.
          </p>
          {hasAuthRequired ? (
            <div className="mt-3">
              <ButtonLink
                href={`/domains/${domainId}?tab=auth-config`}
                variant="secondary"
              >
                Add optional test credentials
              </ButtonLink>
            </div>
          ) : null}
        </Alert>
      ) : null}

      {!receipt.reachable ? (
        <Alert variant="critical" title="Target unreachable">
          The scanner could not connect to the target during this episode (
          {receipt.endpoints_scanned} scanned).
        </Alert>
      ) : null}

      {receipt.capped ? (
        <Alert variant="warning" title="Coverage capped before completing all endpoints">
          Cap reason:{" "}
          <strong className="text-text">{describeSkipReason(receipt.cap_reason)}</strong>{" "}
          {receipt.cap_reason ? (
            <code className="ml-1 font-mono text-xs">({receipt.cap_reason})</code>
          ) : null}
        </Alert>
      ) : null}

      {/* Outcome breakdown summary */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-md border border-success/40 bg-bg p-4">
          <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-success">
            <ShieldCheck aria-hidden="true" className="size-4" />
            Scanned
          </div>
          <p
            data-testid="coverage-scanned-count"
            className="mt-2 font-display text-2xl font-semibold text-text tabular-nums"
          >
            {receipt.endpoints_scanned}
          </p>
          <p className="mt-1 text-xs text-text-muted tabular-nums">
            of {receipt.endpoints_discovered} discovered
          </p>
        </div>

        <div className="rounded-md border border-info/40 bg-bg p-4">
          <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-info">
            <SkipForward aria-hidden="true" className="size-4" />
            Skipped
          </div>
          <p
            data-testid="coverage-skipped-count"
            className="mt-2 font-display text-2xl font-semibold text-text tabular-nums"
          >
            {receipt.endpoints_skipped}
          </p>
          <p className="mt-1 text-xs text-text-muted">Explicit policy/auth skips</p>
        </div>

        <div className="rounded-md border border-warning/40 bg-bg p-4">
          <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-warning">
            <AlertTriangle aria-hidden="true" className="size-4" />
            Capped
          </div>
          <p
            data-testid="coverage-capped-count"
            className="mt-2 font-display text-2xl font-semibold text-text tabular-nums"
          >
            {receipt.endpoints_capped}
          </p>
          <p className="mt-1 text-xs text-text-muted">Budget or time cap reached</p>
        </div>

        <div className="rounded-md border border-critical/40 bg-bg p-4">
          <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-critical">
            <ShieldAlert aria-hidden="true" className="size-4" />
            Failed
          </div>
          <p
            data-testid="coverage-failed-count"
            className="mt-2 font-display text-2xl font-semibold text-text tabular-nums"
          >
            {receipt.endpoints_failed}
          </p>
          <p className="mt-1 text-xs text-text-muted">Request or baseline errors</p>
        </div>
      </div>

      {/* Budget detail row */}
      <div className="grid gap-3 rounded-md border border-border bg-bg p-4 text-xs text-text-muted sm:grid-cols-3">
        <div>
          <span className="font-medium text-text">Recon requests:</span>{" "}
          <span className="tabular-nums">
            {receipt.recon_requests_used} / {receipt.recon_request_budget}
          </span>
        </div>
        <div>
          <span className="font-medium text-text">Playbook requests:</span>{" "}
          <span className="tabular-nums">{receipt.playbook_requests_used}</span>
        </div>
        <div>
          <span className="font-medium text-text">Endpoint budget:</span>{" "}
          <span className="tabular-nums">
            {receipt.endpoints_discovered} / {receipt.endpoint_budget}
          </span>
        </div>
      </div>

      {/* Skipped and refused reasons */}
      {skippedEntries.length > 0 || refusalEntries.length > 0 ? (
        <div className="grid gap-4 md:grid-cols-2">
          {skippedEntries.length > 0 ? (
            <div className="rounded-md border border-border bg-bg p-4">
              <h3 className="flex items-center gap-2 text-sm font-semibold text-text">
                <Info aria-hidden="true" className="size-4 text-info" />
                Skipped reasons
              </h3>
              <ul className="mt-3 flex flex-col gap-2 text-xs">
                {skippedEntries.map(([reason, count]) => (
                  <li key={reason} className="flex items-start justify-between gap-3">
                    <span>
                      <span className="text-text">{describeSkipReason(reason)}</span>{" "}
                      <code className="font-mono text-text-muted">({reason})</code>
                    </span>
                    <span className="shrink-0 font-mono font-semibold text-text tabular-nums">
                      {count}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {refusalEntries.length > 0 ? (
            <div className="rounded-md border border-border bg-bg p-4">
              <h3 className="flex items-center gap-2 text-sm font-semibold text-text">
                <Ban aria-hidden="true" className="size-4 text-warning" />
                Safety guardrail refusals
              </h3>
              <ul className="mt-3 flex flex-col gap-2 text-xs">
                {refusalEntries.map(([reason, count]) => (
                  <li key={reason} className="flex items-start justify-between gap-3">
                    <span>
                      <span className="text-text">{describeSkipReason(reason)}</span>{" "}
                      <code className="font-mono text-text-muted">({reason})</code>
                    </span>
                    <span className="shrink-0 font-mono font-semibold text-text tabular-nums">
                      {count}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      ) : null}

      {/* Discovery sources */}
      {receipt.discovery.length > 0 ? (
        <div>
          <h3 className="text-sm font-semibold text-text">Discovery sources</h3>
          <div
            tabIndex={0}
            role="region"
            aria-label="Endpoint discovery sources"
            className="mt-2 overflow-x-auto rounded-md border border-border bg-bg"
          >
            <table className="w-full text-left text-xs">
              <caption className="sr-only">Endpoint discovery sources</caption>
              <thead className="bg-surface-2 uppercase tracking-wide text-text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Source
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Path
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Status
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Detail
                  </th>
                </tr>
              </thead>
              <tbody>
                {receipt.discovery.map((rec, idx) => (
                  <tr key={`${rec.kind}-${rec.path}-${idx}`} className="border-t border-border">
                    <td className="px-3 py-2 font-medium text-text">{rec.kind}</td>
                    <td className="px-3 py-2 font-mono text-text-muted">{rec.path}</td>
                    <td className="px-3 py-2 capitalize text-text">{rec.status}</td>
                    <td className="px-3 py-2 text-text-muted">{rec.detail || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {/* Per-endpoint coverage entries */}
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-text">
            Endpoint breakdown ({filteredEntries.length})
          </h3>
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter endpoint coverage">
            {(
              [
                { id: "all", label: `All (${receipt.entries.length})` },
                { id: "scanned", label: `Scanned (${receipt.endpoints_scanned})` },
                { id: "skipped", label: `Skipped (${receipt.endpoints_skipped})` },
                { id: "capped", label: `Capped (${receipt.endpoints_capped})` },
                { id: "failed", label: `Failed (${receipt.endpoints_failed})` },
              ] as const
            ).map((filterItem) => (
              <button
                key={filterItem.id}
                type="button"
                aria-pressed={outcomeFilter === filterItem.id}
                onClick={() => setOutcomeFilter(filterItem.id)}
                className={`min-h-9 rounded-md px-3 text-xs font-medium transition-colors ${
                  outcomeFilter === filterItem.id
                    ? "border border-accent/60 bg-surface-2 text-text"
                    : "border border-border bg-bg text-text-muted hover:text-text"
                }`}
              >
                {filterItem.label}
              </button>
            ))}
          </div>
        </div>

        {filteredEntries.length === 0 ? (
          <p className="rounded-md border border-border bg-bg px-4 py-3 text-xs text-text-muted">
            No endpoints in this category.
          </p>
        ) : (
          <>
            <div className="hidden overflow-x-auto rounded-md border border-border bg-bg md:block">
              <table className="w-full text-left text-xs">
                <caption className="sr-only">Per-endpoint coverage entries</caption>
                <thead className="bg-surface-2 uppercase tracking-wide text-text-muted">
                  <tr>
                    <th scope="col" className="px-3 py-2.5 font-medium">
                      Endpoint
                    </th>
                    <th scope="col" className="px-3 py-2.5 font-medium">
                      Source
                    </th>
                    <th scope="col" className="px-3 py-2.5 font-medium">
                      Outcome
                    </th>
                    <th scope="col" className="px-3 py-2.5 font-medium">
                      Reason / Status
                    </th>
                    <th scope="col" className="px-3 py-2.5 text-right font-medium">
                      Tests
                    </th>
                    <th scope="col" className="px-3 py-2.5 text-right font-medium">
                      Findings
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {filteredEntries.map((entry, idx) => (
                    <tr
                      key={`${entry.method}-${entry.path}-${idx}`}
                      data-testid="coverage-entry-row"
                      className="border-t border-border"
                    >
                      <td className="px-3 py-2.5 font-mono text-text">
                        <span className="mr-1.5 font-semibold text-accent">
                          {entry.method}
                        </span>
                        {entry.path}
                      </td>
                      <td className="px-3 py-2.5 text-text-muted">{entry.source}</td>
                      <td className="px-3 py-2.5">
                        <OutcomeBadge outcome={entry.outcome} />
                      </td>
                      <td className="px-3 py-2.5 text-text-muted">
                        {entry.reason ? (
                          <span>
                            {describeSkipReason(entry.reason)}{" "}
                            <code className="font-mono text-[11px]">
                              ({entry.reason})
                            </code>
                          </span>
                        ) : entry.status_code !== null ? (
                          <span className="font-mono tabular-nums">
                            HTTP {entry.status_code}
                          </span>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-text tabular-nums">
                        {entry.tests_run}
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-text tabular-nums">
                        {entry.findings}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <ul className="flex flex-col gap-2.5 md:hidden">
              {filteredEntries.map((entry, idx) => (
                <li
                  key={`${entry.method}-${entry.path}-${idx}`}
                  className="flex flex-col gap-2 rounded-md border border-border bg-bg p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="break-all font-mono text-text">
                      <span className="mr-1.5 font-semibold text-accent">
                        {entry.method}
                      </span>
                      {entry.path}
                    </span>
                    <OutcomeBadge outcome={entry.outcome} />
                  </div>
                  {entry.reason ? (
                    <p className="text-text-muted">
                      Reason: {describeSkipReason(entry.reason)}{" "}
                      <code className="font-mono">({entry.reason})</code>
                    </p>
                  ) : null}
                  <div className="flex flex-wrap gap-4 text-text-muted tabular-nums">
                    <span>Source: {entry.source}</span>
                    {entry.status_code !== null ? <span>HTTP {entry.status_code}</span> : null}
                    <span>Tests: {entry.tests_run}</span>
                    <span>Findings: {entry.findings}</span>
                  </div>
                </li>
              ))}
            </ul>
          </>
        )}
      </div>

      {receipt.notes.length > 0 ? (
        <div className="border-t border-border pt-4 text-xs text-text-muted">
          <h3 className="font-semibold text-text">Notes</h3>
          <ul className="mt-1.5 list-disc space-y-1 pl-4 font-mono">
            {receipt.notes.map((note, idx) => (
              <li key={`${note}-${idx}`}>{note}</li>
            ))}
          </ul>
        </div>
      ) : null}

      <p className="text-xs text-text-muted">
        Need to inspect{" "}
        <Link
          href={`/issues?domain=${encodeURIComponent(domainId)}`}
          className="text-accent underline underline-offset-4 hover:opacity-90"
        >
          all issues for this domain
        </Link>
        ?
      </p>
    </section>
  );
}
