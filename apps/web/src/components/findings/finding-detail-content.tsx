"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Ban,
  CheckCircle2,
  Clock,
  Info,
  Loader2,
  RotateCcw,
  ShieldCheck,
} from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type { DomainOut, FindingOut, PatchOut } from "@/lib/api/types";
import { formatLocalTimestamp } from "@/lib/domains";
import {
  buildFindingLifecycleSteps,
  describeVulnType,
  extractEvidenceFacts,
} from "@/lib/findings";
import { FindingPatchPanel } from "@/components/patches/finding-patch-panel";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { CopyField } from "@/components/ui/copy-field";
import {
  ConfidenceBadge,
  EnvironmentBadge,
  FindingStatusPill,
  SeverityBadge,
} from "@/components/ui/badges";

type TriageStatus = "open" | "false_positive" | "wont_fix";

type FindingDetailContentProps = {
  finding: FindingOut;
  domain?: DomainOut | null;
  initialPatches?: PatchOut[];
  isDrawer?: boolean;
  onUpdated?: (updated: FindingOut) => void;
};

export function FindingDetailContent({
  finding: initialFinding,
  domain = null,
  initialPatches = [],
  isDrawer = false,
  onUpdated,
}: FindingDetailContentProps) {
  const router = useRouter();
  const [finding, setFinding] = useState<FindingOut>(initialFinding);
  const [confirming, setConfirming] = useState<TriageStatus | null>(null);
  const [updating, setUpdating] = useState(false);
  const [error, setError] = useState<{ message: string; requestId?: string } | null>(null);

  const facts = extractEvidenceFacts(finding.evidence);
  const steps = buildFindingLifecycleSteps(finding.status);
  const evidenceJson = JSON.stringify(finding.evidence ?? {}, null, 2);

  async function applyStatus(nextStatus: TriageStatus) {
    if (updating) return;
    setUpdating(true);
    setError(null);
    try {
      const updated = await browserApiClient.updateFindingStatus(finding.id, {
        status: nextStatus,
      });
      setFinding(updated);
      setConfirming(null);
      onUpdated?.(updated);
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        setError({ message: err.message, requestId: err.requestId });
      } else {
        setError({ message: "Could not update finding status. Please retry." });
      }
    } finally {
      setUpdating(false);
    }
  }

  return (
    <div className="flex flex-col gap-6" data-testid="issue-detail">
      <div className="flex flex-col gap-3 border-b border-border pb-5">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={finding.severity} />
          <ConfidenceBadge confidence={finding.confidence} />
          <FindingStatusPill status={finding.status} />
          {domain ? <EnvironmentBadge environment={domain.environment} /> : null}
        </div>

        {isDrawer ? (
          <h2 className="font-display text-2xl font-semibold text-text">
            {finding.title}
          </h2>
        ) : (
          <h1 className="font-display text-2xl font-semibold text-text sm:text-3xl">
            {finding.title}
          </h1>
        )}

        <div className="flex flex-wrap items-center gap-3 text-xs text-text-muted">
          {finding.endpoint_path ? (
            <code className="rounded bg-surface-2 px-2 py-1 font-mono text-text">
              {finding.http_method ?? "GET"} {finding.endpoint_path}
            </code>
          ) : null}
          {finding.parameter ? (
            <span>
              Parameter: <code className="font-mono text-text">{finding.parameter}</code>
            </span>
          ) : null}
          {domain ? (
            <Link
              href={`/domains/${domain.id}`}
              className="font-mono text-accent underline-offset-4 hover:underline"
            >
              {domain.name}
            </Link>
          ) : null}
          <span className="tabular-nums">
            Last seen: {formatLocalTimestamp(finding.updated_at)}
          </span>
        </div>

        {isDrawer ? (
          <div>
            <Link
              href={`/issues/${finding.id}`}
              className="text-xs font-medium text-accent underline-offset-4 hover:underline"
            >
              Open full issue page
            </Link>
          </div>
        ) : null}
      </div>

      {finding.confidence === "suspected" ? (
        <Alert variant="info" title="Informational — not scored; no automatic PR">
          This finding is marked <strong>Suspected</strong>. It requires additional
          verification (such as a second tenant context or deeper staging inspection) before
          being scored or patched.
        </Alert>
      ) : null}

      {/* Lifecycle stepper (design.md §6.10, §13.4) */}
      <section
        aria-labelledby="issue-stepper-heading"
        data-testid="issue-stepper"
        className="rounded-lg border border-border bg-surface-1 p-5"
      >
        <h2 id="issue-stepper-heading" className="text-sm font-semibold text-text">
          Remediation lifecycle
        </h2>
        <ol className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {steps.map((step) => (
            <li
              key={step.id}
              aria-current={step.state === "current" ? "step" : undefined}
              className={`flex flex-col gap-1 rounded-md border p-3 ${
                step.state === "current"
                  ? "border-accent/60 bg-surface-2"
                  : "border-border bg-bg"
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-text">
                {step.state === "done" ? (
                  <CheckCircle2 aria-hidden="true" className="size-4 text-success" />
                ) : step.state === "current" ? (
                  <ShieldCheck aria-hidden="true" className="size-4 text-accent" />
                ) : step.state === "closed" ? (
                  <Ban aria-hidden="true" className="size-4 text-text-muted" />
                ) : (
                  <Clock aria-hidden="true" className="size-4 text-text-muted" />
                )}
                <span>{step.label}</span>
              </div>
              <p className="text-xs text-text-muted">{step.detail}</p>
            </li>
          ))}
        </ol>
      </section>

      {/* Summary metadata & fingerprint */}
      <section
        aria-labelledby="issue-summary-heading"
        className="flex flex-col gap-4 rounded-lg border border-border bg-surface-1 p-5"
      >
        <h2 id="issue-summary-heading" className="text-base font-semibold text-text">
          Finding summary
        </h2>

        {finding.description ? (
          <div>
            <h3 className="text-xs font-medium uppercase tracking-wide text-text-muted">
              Description
            </h3>
            <p className="mt-1 text-sm text-text">{finding.description}</p>
          </div>
        ) : null}

        {finding.impact ? (
          <div>
            <h3 className="text-xs font-medium uppercase tracking-wide text-text-muted">
              Impact
            </h3>
            <p className="mt-1 text-sm text-text-muted">{finding.impact}</p>
          </div>
        ) : null}

        <dl className="grid gap-3 rounded-md border border-border bg-bg p-4 text-xs sm:grid-cols-2">
          <div>
            <dt className="text-text-muted">Vulnerability type</dt>
            <dd className="mt-1 font-medium text-text">
              {describeVulnType(finding.vuln_type)}
            </dd>
          </div>
          <div>
            <dt className="text-text-muted">OWASP category</dt>
            <dd className="mt-1 font-medium text-text">
              {finding.owasp_category ?? "—"}
            </dd>
          </div>
          <div>
            <dt className="text-text-muted">First seen scan</dt>
            <dd className="mt-1">
              {finding.first_seen_scan_id ? (
                <Link
                  href={`/pentests/${finding.first_seen_scan_id}`}
                  className="font-mono text-accent underline-offset-4 hover:underline"
                >
                  {finding.first_seen_scan_id}
                </Link>
              ) : (
                "—"
              )}
            </dd>
          </div>
          <div>
            <dt className="text-text-muted">Last seen scan</dt>
            <dd className="mt-1">
              {finding.last_seen_scan_id ? (
                <Link
                  href={`/pentests/${finding.last_seen_scan_id}`}
                  className="font-mono text-accent underline-offset-4 hover:underline"
                >
                  {finding.last_seen_scan_id}
                </Link>
              ) : (
                "—"
              )}
            </dd>
          </div>
        </dl>

        <CopyField
          label="Deduplication fingerprint"
          value={finding.fingerprint}
          testId="finding-fingerprint"
        />

        {!domain?.repo_connection || domain.repo_connection.status !== "connected" ? (
          <div className="rounded-md border border-border bg-bg px-4 py-3 text-xs text-text-muted">
            <span className="font-medium text-text">Automated PR patching:</span>{" "}
            <Link
              href={domain ? `/domains/${domain.id}?tab=repo` : "/settings?tab=github"}
              className="font-medium text-accent underline-offset-4 hover:underline"
            >
              Connect GitHub to fix automatically
            </Link>{" "}
            once a verified repository is linked.
          </div>
        ) : null}
      </section>

      <FindingPatchPanel
        findingId={finding.id}
        confidence={finding.confidence}
        findingStatus={finding.status}
        domain={domain}
        initialPatches={initialPatches}
        onFindingUpdated={(nextStatus) => {
          const updated = { ...finding, status: nextStatus };
          setFinding(updated);
          onUpdated?.(updated);
        }}
      />

      {/* Sanitized evidence */}
      <section
        aria-labelledby="issue-evidence-heading"
        data-testid="finding-evidence"
        className="flex flex-col gap-4 rounded-lg border border-border bg-surface-1 p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="issue-evidence-heading" className="text-base font-semibold text-text">
            Sanitized proof & evidence
          </h2>
          <span className="inline-flex items-center gap-1.5 text-xs text-text-muted">
            <Info aria-hidden="true" className="size-3.5 text-accent" />
            Tokens, cookies, PII, and raw bodies are redacted
          </span>
        </div>

        {facts.length > 0 ? (
          <dl className="grid gap-3 rounded-md border border-border bg-bg p-4 text-xs sm:grid-cols-2">
            {facts.map((fact) => (
              <div key={fact.label}>
                <dt className="text-text-muted">{fact.label}</dt>
                <dd
                  className={`mt-1 break-all text-text ${
                    fact.monospace ? "font-mono" : ""
                  }`}
                >
                  {fact.value}
                </dd>
              </div>
            ))}
          </dl>
        ) : null}

        <div>
          <h3 className="text-xs font-medium uppercase tracking-wide text-text-muted">
            Sanitized evidence payload
          </h3>
          <pre
            tabIndex={0}
            className="mt-2 max-h-80 overflow-auto rounded-md border border-border bg-bg p-4 font-mono text-xs text-text"
          >
            {evidenceJson}
          </pre>
        </div>

        <CopyField label="Copy sanitized evidence JSON" value={evidenceJson} />
      </section>

      {/* Status triage (PATCH /api/v1/findings/{id}) */}
      <section
        aria-labelledby="issue-triage-heading"
        className="flex flex-col gap-4 rounded-lg border border-border bg-surface-1 p-5"
      >
        <div>
          <h2 id="issue-triage-heading" className="text-base font-semibold text-text">
            Status triage
          </h2>
          <p className="mt-1 text-xs text-text-muted">
            Suppress noise as False Positive or Won&apos;t Fix, or reopen an issue for
            remediation. Triage changes are recorded in the workspace audit log.
          </p>
        </div>

        {error ? (
          <Alert variant="critical" title="Could not update finding status" role="alert">
            <p>{error.message}</p>
            {error.requestId ? (
              <p className="mt-1 font-mono text-xs">Request ID: {error.requestId}</p>
            ) : null}
          </Alert>
        ) : null}

        {confirming ? (
          <div
            role="region"
            aria-label="Confirm status change"
            className="flex flex-col gap-3 rounded-md border border-warning/50 bg-warning/10 p-4 text-sm"
          >
            <p className="font-medium text-text">
              {confirming === "false_positive"
                ? "Confirm marking this issue as False Positive? It will be excluded from active open issues until reopened."
                : "Confirm marking this issue as Won't Fix? It will be excluded from active open issues until reopened."}
            </p>
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                variant="destructive"
                disabled={updating}
                aria-busy={updating}
                data-testid="confirm-triage-submit"
                onClick={() => applyStatus(confirming)}
              >
                {updating ? (
                  <>
                    <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                    Saving…
                  </>
                ) : (
                  "Confirm status update"
                )}
              </Button>
              <Button
                type="button"
                variant="secondary"
                disabled={updating}
                onClick={() => setConfirming(null)}
              >
                Cancel
              </Button>
            </div>
          </div>
        ) : (
          <div className="flex flex-wrap gap-2">
            {finding.status !== "open" ? (
              <Button
                type="button"
                variant="secondary"
                disabled={updating}
                data-testid="triage-reopen"
                onClick={() => applyStatus("open")}
              >
                <RotateCcw aria-hidden="true" className="size-4" />
                Reopen issue
              </Button>
            ) : null}

            {finding.status !== "false_positive" ? (
              <Button
                type="button"
                variant="secondary"
                disabled={updating}
                data-testid="triage-false-positive"
                onClick={() => setConfirming("false_positive")}
              >
                Mark False Positive
              </Button>
            ) : null}

            {finding.status !== "wont_fix" ? (
              <Button
                type="button"
                variant="secondary"
                disabled={updating}
                data-testid="triage-wont-fix"
                onClick={() => setConfirming("wont_fix")}
              >
                Mark Won&apos;t Fix
              </Button>
            ) : null}
          </div>
        )}
      </section>
    </div>
  );
}
