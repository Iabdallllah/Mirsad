"use client";

import Link from "next/link";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  GitCompareArrows,
  HelpCircle,
  PlusCircle,
  Repeat,
} from "lucide-react";
import type {
  DiffCategory,
  ScanDiffItemOut,
  ScanDiffOut,
} from "@/lib/api/types";
import { formatLocalTimestamp } from "@/lib/domains";
import { Alert } from "@/components/ui/alert";
import {
  ConfidenceBadge,
  FindingStatusPill,
  PolicyModeBadge,
  ScanStatusPill,
  SeverityBadge,
} from "@/components/ui/badges";

type ScanDiffPanelProps = {
  diff: ScanDiffOut | null;
};

const CATEGORY_META: Record<
  DiffCategory,
  { label: string; style: string; Icon: typeof PlusCircle }
> = {
  new: {
    label: "New",
    style: "border-warning/45 bg-warning/10 text-warning",
    Icon: PlusCircle,
  },
  persistent: {
    label: "Persistent",
    style: "border-info/45 bg-info/10 text-info",
    Icon: Repeat,
  },
  verified_fixed: {
    label: "Verified fixed",
    style: "border-success/45 bg-success/10 text-success",
    Icon: CheckCircle2,
  },
  regression: {
    label: "Regression",
    style: "border-critical/45 bg-critical/10 text-critical",
    Icon: AlertTriangle,
  },
  not_observed: {
    label: "Not observed (unverified)",
    style: "border-border-strong bg-surface-2 text-text-muted",
    Icon: HelpCircle,
  },
};

function CategoryBadge({ category }: { category: DiffCategory }) {
  const meta = CATEGORY_META[category];
  const Icon = meta.Icon;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium whitespace-nowrap ${meta.style}`}
    >
      <Icon aria-hidden="true" className="size-3.5" />
      {meta.label}
    </span>
  );
}

function DiffItemRow({ item }: { item: ScanDiffItemOut }) {
  return (
    <li
      data-testid="diff-item-row"
      className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-bg p-3.5"
    >
      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
        <CategoryBadge category={item.category} />
        <SeverityBadge severity={item.severity} />
        <ConfidenceBadge confidence={item.confidence} />
        <FindingStatusPill status={item.status} />
        <span className="text-sm font-medium text-text">{item.title}</span>
        {item.endpoint_path ? (
          <code className="break-all font-mono text-xs text-text-muted">
            {item.http_method ?? "GET"} {item.endpoint_path}
          </code>
        ) : null}
        <code className="break-all font-mono text-[11px] text-text-muted">
          {item.fingerprint.slice(0, 16)}
        </code>
      </div>
      {item.finding_id ? (
        <Link
          href={`/issues/${item.finding_id}`}
          className="shrink-0 text-xs font-medium text-accent underline-offset-4 hover:underline"
        >
          Inspect issue
        </Link>
      ) : null}
    </li>
  );
}

export function ScanDiffPanel({ diff }: ScanDiffPanelProps) {
  if (!diff) {
    return (
      <section
        aria-labelledby="scan-diff-heading"
        data-testid="scan-diff"
        className="rounded-lg border border-border bg-surface-1 p-6"
      >
        <h2 id="scan-diff-heading" className="flex items-center gap-2 text-lg font-semibold text-text">
          <GitCompareArrows aria-hidden="true" className="size-5 text-accent" />
          Scan comparison
        </h2>
        <p className="mt-2 text-sm text-text-muted">
          Scan comparison details could not be loaded for this episode.
        </p>
      </section>
    );
  }

  const orderedItems: ScanDiffItemOut[] = [
    ...diff.regression,
    ...diff.new,
    ...diff.persistent,
    ...diff.verified_fixed,
    ...diff.not_observed,
  ];

  return (
    <section
      aria-labelledby="scan-diff-heading"
      data-testid="scan-diff"
      className="flex flex-col gap-5 rounded-lg border border-border bg-surface-1 p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="scan-diff-heading" className="flex items-center gap-2 text-lg font-semibold text-text">
            <GitCompareArrows aria-hidden="true" className="size-5 text-accent" />
            Scan-to-scan comparison
          </h2>
          <p className="mt-1 text-sm text-text-muted">
            Deterministic comparison by stable finding fingerprint.
          </p>
        </div>

        {diff.baseline_scan ? (
          <div className="flex flex-wrap items-center gap-2 rounded-md border border-border bg-bg px-3 py-2 text-xs text-text-muted">
            <span>Baseline:</span>
            <Link
              href={`/pentests/${diff.baseline_scan.id}`}
              className="font-mono text-accent underline-offset-4 hover:underline"
            >
              {diff.baseline_scan.id.slice(0, 8)}
            </Link>
            <ScanStatusPill status={diff.baseline_scan.status} />
            <PolicyModeBadge policyMode={diff.baseline_scan.policy_mode} />
            <span className="tabular-nums">
              {formatLocalTimestamp(diff.baseline_scan.created_at)}
            </span>
          </div>
        ) : null}
      </div>

      {!diff.comparison_ready ? (
        <div className="flex items-center gap-2 rounded-md border border-border bg-bg px-4 py-3 text-sm text-text-muted">
          <Clock aria-hidden="true" className="size-4 shrink-0 text-accent" />
          <span>
            {diff.honesty_note ??
              "Scan is still in progress; diff comparison populates once execution completes."}
          </span>
        </div>
      ) : !diff.has_baseline ? (
        <Alert variant="info" title="Baseline episode established">
          {diff.honesty_note ??
            "No earlier completed scan exists for this domain yet. Run Retest later to compare new, persistent, verified fixed, and regression findings."}
        </Alert>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-md border border-warning/40 bg-bg p-4">
              <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-warning">
                <PlusCircle aria-hidden="true" className="size-4" />
                New
              </div>
              <p
                data-testid="diff-new-count"
                className="mt-2 font-display text-2xl font-semibold text-text tabular-nums"
              >
                {diff.summary.new_count}
              </p>
              <p className="mt-1 text-xs text-text-muted tabular-nums">
                {diff.summary.confirmed_new_count} confirmed,{" "}
                {diff.summary.suspected_new_count} suspected
              </p>
            </div>

            <div className="rounded-md border border-info/40 bg-bg p-4">
              <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-info">
                <Repeat aria-hidden="true" className="size-4" />
                Persistent
              </div>
              <p
                data-testid="diff-persistent-count"
                className="mt-2 font-display text-2xl font-semibold text-text tabular-nums"
              >
                {diff.summary.persistent_count}
              </p>
              <p className="mt-1 text-xs text-text-muted">Observed in both scans</p>
            </div>

            <div className="rounded-md border border-success/40 bg-bg p-4">
              <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-success">
                <CheckCircle2 aria-hidden="true" className="size-4" />
                Verified fixed
              </div>
              <p
                data-testid="diff-verified-fixed-count"
                className="mt-2 font-display text-2xl font-semibold text-text tabular-nums"
              >
                {diff.summary.verified_fixed_count}
              </p>
              <p className="mt-1 text-xs text-text-muted">Confirmed resolved by re-attack</p>
            </div>

            <div className="rounded-md border border-critical/40 bg-bg p-4">
              <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-critical">
                <AlertTriangle aria-hidden="true" className="size-4" />
                Regression
              </div>
              <p
                data-testid="diff-regression-count"
                className="mt-2 font-display text-2xl font-semibold text-text tabular-nums"
              >
                {diff.summary.regression_count}
              </p>
              <p className="mt-1 text-xs text-text-muted">Previously fixed, re-detected</p>
            </div>
          </div>

          {diff.summary.not_observed_count > 0 ? (
            <Alert variant="info" title="Unverified absent findings">
              <span data-testid="diff-not-observed-count" className="font-semibold tabular-nums">
                {diff.summary.not_observed_count}
              </span>{" "}
              baseline finding(s) were not observed in this scan, but remain unverified
              until confirmed by a focused re-attack.
            </Alert>
          ) : diff.honesty_note ? (
            <p className="text-xs text-text-muted">{diff.honesty_note}</p>
          ) : null}

          {orderedItems.length === 0 ? (
            <p className="text-sm text-text-muted">
              No findings were observed in either the baseline or target scan.
            </p>
          ) : (
            <ul className="flex flex-col gap-2.5">
              {orderedItems.map((item) => (
                <DiffItemRow key={`${item.category}-${item.fingerprint}`} item={item} />
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  );
}
