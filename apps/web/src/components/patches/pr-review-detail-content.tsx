"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  CheckCircle2,
  ExternalLink,
  GitBranch,
  GitPullRequest,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type { PatchOut } from "@/lib/api/types";
import { formatLocalTimestamp } from "@/lib/domains";
import { describeVulnType } from "@/lib/findings";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { CopyField } from "@/components/ui/copy-field";
import {
  ConfidenceBadge,
  FindingStatusPill,
  PatchStatusBadge,
  SeverityBadge,
} from "@/components/ui/badges";
import { DiffViewer } from "@/components/patches/diff-viewer";

export function PrReviewDetailContent({ initialPatch }: { initialPatch: PatchOut }) {
  const router = useRouter();
  const [patch, setPatch] = useState<PatchOut>(initialPatch);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<"regenerate" | "reverify" | null>(null);
  const [feedback, setFeedback] = useState<
    | { kind: "success"; message: string; scanId?: string; nextPatchId?: string }
    | { kind: "error"; message: string; requestId?: string }
    | null
  >(null);

  const isGenerating =
    patch.generation_status === "queued" || patch.generation_status === "running";

  async function handleRegenerateFix() {
    setBusy("regenerate");
    setFeedback(null);
    const idempotencyKey =
      typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `regen-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    const cleanNote = note.trim() ? note.trim() : undefined;

    try {
      const res = await browserApiClient.regenerateFindingFix(
        patch.finding_id,
        cleanNote ? { note: cleanNote } : {},
        { idempotencyKey },
      );
      setPatch(res.patch);
      setNote("");
      setFeedback({
        kind: "success",
        message: "New Draft fix PR generation queued for Blue Agent.",
        nextPatchId: res.patch.id,
      });
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        setFeedback({ kind: "error", message: err.message, requestId: err.requestId });
      } else {
        setFeedback({ kind: "error", message: "Could not enqueue fix regeneration." });
      }
    } finally {
      setBusy(null);
    }
  }

  async function handleReverifyNow() {
    setBusy("reverify");
    setFeedback(null);
    const idempotencyKey =
      typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `reverify-${Date.now()}-${Math.random().toString(16).slice(2)}`;

    try {
      const scan = await browserApiClient.reverifyFinding(patch.finding_id, { idempotencyKey });
      setPatch((prev) =>
        prev.finding
          ? { ...prev, finding: { ...prev.finding, status: "verifying" } }
          : prev,
      );
      setFeedback({
        kind: "success",
        message: "Focused re-attack queued to confirm the fix in your target environment.",
        scanId: scan.scan_id,
      });
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        setFeedback({ kind: "error", message: err.message, requestId: err.requestId });
      } else {
        setFeedback({ kind: "error", message: "Could not start re-verification scan." });
      }
    } finally {
      setBusy(null);
    }
  }

  return (
    <div data-testid="pr-detail" className="flex flex-col gap-6">
      <section className="flex flex-col gap-4 rounded-lg border border-border bg-surface-1 p-5">
        <div className="flex flex-wrap items-center gap-2">
          <PatchStatusBadge
            status={patch.status}
            generationStatus={patch.generation_status}
            isDraft={patch.is_draft}
          />
          {patch.ci_status ? (
            <span className="rounded-full border border-border-strong bg-surface-2 px-2.5 py-0.5 text-xs font-medium text-text-muted">
              CI: {patch.ci_status}
            </span>
          ) : null}
          {patch.is_draft ? (
            <span className="rounded-full border border-info/40 bg-info/10 px-2.5 py-0.5 text-xs font-medium text-info">
              Draft PR · human merge required
            </span>
          ) : null}
        </div>

        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex flex-col gap-1">
            <h1 className="inline-flex items-center gap-2 text-2xl font-semibold tracking-tight text-text">
              <GitPullRequest aria-hidden="true" className="size-6 shrink-0 text-accent" />
              {patch.pr_title ?? patch.finding?.title ?? patch.branch_name}
            </h1>
            <p className="text-xs text-text-muted">
              {patch.repo_full_name ?? "Repository"} · updated {formatLocalTimestamp(patch.updated_at)}
            </p>
          </div>

          {patch.pr_url ? (
            <a
              href={patch.pr_url}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex min-h-11 items-center gap-2 rounded-md bg-secondary px-4 text-sm font-medium text-text hover:bg-secondary/90"
            >
              Open PR #{patch.pr_number ?? ""} on GitHub
              <ExternalLink aria-hidden="true" className="size-4" />
            </a>
          ) : null}
        </div>

        <dl className="grid gap-3 rounded-md border border-border bg-bg p-4 text-xs sm:grid-cols-3">
          <div>
            <dt className="text-text-muted">Head branch</dt>
            <dd className="mt-1 flex items-center gap-1 font-mono text-text">
              <GitBranch aria-hidden="true" className="size-3.5 text-text-muted" />
              {patch.branch_name}
            </dd>
          </div>
          <div>
            <dt className="text-text-muted">Base branch</dt>
            <dd className="mt-1 font-mono text-text">{patch.base_branch ?? "main"}</dd>
          </div>
          <div>
            <dt className="text-text-muted">LLM telemetry</dt>
            <dd className="mt-1 font-mono text-text">
              {patch.llm_model ?? "offline"} ({patch.llm_calls} calls, {patch.llm_tokens} tok)
            </dd>
          </div>
        </dl>

        {patch.head_sha ? (
          <CopyField label="Head commit SHA" value={patch.head_sha} />
        ) : null}

        {feedback ? (
          <Alert
            variant={feedback.kind === "success" ? "info" : "critical"}
            title={feedback.kind === "success" ? "Updated" : "Action failed"}
            role={feedback.kind === "error" ? "alert" : "status"}
          >
            <span>{feedback.message}</span>
            {feedback.kind === "error" && feedback.requestId ? (
              <span className="mt-1 block font-mono text-xs">
                Request ID: {feedback.requestId}
              </span>
            ) : null}
            {feedback.kind === "success" && feedback.scanId ? (
              <>
                {" "}
                <Link
                  href={`/pentests/${encodeURIComponent(feedback.scanId)}`}
                  className="font-medium underline underline-offset-4"
                >
                  View re-verify scan
                </Link>
              </>
            ) : null}
          </Alert>
        ) : null}

        {patch.generation_status === "failed" && patch.error_message ? (
          <Alert variant="warning" title="Blue Agent guardrail or generation error">
            <span>{patch.error_message}</span>
          </Alert>
        ) : null}
      </section>

      {patch.finding ? (
        <section
          aria-labelledby="linked-finding-heading"
          className="flex flex-col gap-3 rounded-lg border border-border bg-surface-1 p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2
              id="linked-finding-heading"
              className="inline-flex items-center gap-2 text-base font-semibold text-text"
            >
              <ShieldAlert aria-hidden="true" className="size-4 text-accent" />
              Linked security issue
            </h2>
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={patch.finding.severity} />
              <ConfidenceBadge confidence={patch.finding.confidence} />
              <FindingStatusPill status={patch.finding.status} />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 text-sm">
            <div className="flex flex-col gap-1">
              <Link
                href={`/issues/${encodeURIComponent(patch.finding.id)}`}
                className="font-medium text-text hover:text-accent"
              >
                {patch.finding.title}
              </Link>
              <p className="text-xs text-text-muted">
                {describeVulnType(patch.finding.vuln_type)}
                {patch.finding.endpoint_path
                  ? ` · ${patch.finding.http_method ?? "ANY"} ${patch.finding.endpoint_path}`
                  : ""}
              </p>
            </div>

            <Link
              href={`/issues/${encodeURIComponent(patch.finding.id)}`}
              className="text-xs font-medium text-accent underline-offset-4 hover:underline"
            >
              Open issue detail
            </Link>
          </div>
        </section>
      ) : null}

      <section
        aria-labelledby="pr-diff-heading"
        className="flex flex-col gap-4 rounded-lg border border-border bg-surface-1 p-5"
      >
        <h2 id="pr-diff-heading" className="text-base font-semibold text-text">
          Remediation explanation &amp; unified diff
        </h2>

        {patch.explanation ? (
          <div className="rounded-md border border-border bg-bg p-4 text-sm text-text">
            <p className="whitespace-pre-wrap">{patch.explanation}</p>
          </div>
        ) : null}

        {patch.testing_instructions ? (
          <div className="rounded-md border border-border bg-bg p-4 text-xs text-text-muted">
            <h3 className="mb-1 inline-flex items-center gap-1.5 font-semibold text-text">
              <CheckCircle2 aria-hidden="true" className="size-3.5 text-success" />
              Suggested verification checks
            </h3>
            <p className="whitespace-pre-wrap">{patch.testing_instructions}</p>
          </div>
        ) : null}

        <DiffViewer diffText={patch.diff_text} filesChanged={patch.files_changed} />
      </section>

      <section
        aria-labelledby="pr-actions-heading"
        className="flex flex-col gap-4 rounded-lg border border-border bg-surface-1 p-5"
      >
        <h2 id="pr-actions-heading" className="text-base font-semibold text-text">
          Actions
        </h2>

        <div className="flex flex-col gap-1.5">
          <label
            htmlFor="pr-regen-note"
            className="text-xs font-medium text-text-muted"
          >
            Optional guidance note before regenerating fix
          </label>
          <input
            id="pr-regen-note"
            type="text"
            value={note}
            maxLength={1000}
            onChange={(e) => setNote(e.target.value)}
            placeholder="e.g., Also escape sort query parameters"
            className="min-h-11 rounded-md border border-border-strong bg-bg px-3 text-sm text-text placeholder:text-text-muted"
          />
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button
            type="button"
            variant="secondary"
            disabled={busy !== null || isGenerating || patch.status === "merged"}
            onClick={handleRegenerateFix}
            data-testid="regenerate-fix"
          >
            {busy === "regenerate" ? (
              <Loader2 aria-hidden="true" className="size-4 animate-spin" />
            ) : (
              <RefreshCw aria-hidden="true" className="size-4" />
            )}
            {isGenerating ? "Generation in progress…" : "Regenerate Fix"}
          </Button>

          <Button
            type="button"
            variant="primary"
            disabled={busy !== null || patch.finding?.status === "verified_fixed"}
            onClick={handleReverifyNow}
            data-testid="reverify-now"
          >
            {busy === "reverify" ? (
              <Loader2 aria-hidden="true" className="size-4 animate-spin" />
            ) : (
              <ShieldCheck aria-hidden="true" className="size-4" />
            )}
            Re-verify Now
          </Button>
        </div>
      </section>
    </div>
  );
}
