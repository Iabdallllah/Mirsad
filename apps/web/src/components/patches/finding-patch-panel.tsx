"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  ExternalLink,
  GitPullRequest,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type { DomainOut, FindingOut, PatchOut } from "@/lib/api/types";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { PatchStatusBadge } from "@/components/ui/badges";
import { DiffViewer } from "@/components/patches/diff-viewer";

type FindingPatchPanelProps = {
  findingId: string;
  confidence: FindingOut["confidence"];
  findingStatus: FindingOut["status"];
  domain?: DomainOut | null;
  initialPatches?: PatchOut[];
  onFindingUpdated?: (nextStatus: FindingOut["status"]) => void;
  showPrDetailLink?: boolean;
};

export function FindingPatchPanel({
  findingId,
  confidence,
  findingStatus,
  domain = null,
  initialPatches = [],
  onFindingUpdated,
  showPrDetailLink = true,
}: FindingPatchPanelProps) {
  const router = useRouter();
  const [patches, setPatches] = useState<PatchOut[]>(initialPatches);
  const [note, setNote] = useState("");
  const [busyAction, setBusyAction] = useState<"fix" | "regenerate" | "reverify" | null>(null);
  const [feedback, setFeedback] = useState<
    | { kind: "success"; message: string; scanId?: string }
    | { kind: "error"; message: string; requestId?: string }
    | null
  >(null);

  const latestPatch = patches[0] ?? null;
  const repoConnected = domain ? domain.repo_connection?.status === "connected" : true;
  const domainVerified = domain ? domain.verification_status === "verified" : true;
  const isDismissed =
    findingStatus === "false_positive" ||
    findingStatus === "wont_fix" ||
    findingStatus === "verified_fixed";
  const isGenerating =
    latestPatch?.generation_status === "queued" || latestPatch?.generation_status === "running";
  const canGenerate =
    confidence === "confirmed" && !isDismissed && repoConnected && domainVerified && !isGenerating;

  async function handleGenerateFix(regenerate: boolean) {
    setBusyAction(regenerate ? "regenerate" : "fix");
    setFeedback(null);
    const idempotencyKey =
      typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `fix-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    const cleanNote = note.trim() ? note.trim() : undefined;

    try {
      const res = regenerate
        ? await browserApiClient.regenerateFindingFix(
            findingId,
            cleanNote ? { note: cleanNote } : {},
            { idempotencyKey },
          )
        : await browserApiClient.generateFindingFix(
            findingId,
            cleanNote ? { note: cleanNote } : {},
            { idempotencyKey },
          );
      setPatches((prev) => [res.patch, ...prev.filter((p) => p.id !== res.patch.id)]);
      setNote("");
      setFeedback({
        kind: "success",
        message: regenerate
          ? "Fix regeneration queued for Blue Agent. A new Draft PR will be prepared shortly."
          : "Automated Draft PR generation queued for Blue Agent.",
      });
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        setFeedback({ kind: "error", message: err.message, requestId: err.requestId });
      } else {
        setFeedback({ kind: "error", message: "Could not enqueue Blue Agent fix generation." });
      }
    } finally {
      setBusyAction(null);
    }
  }

  async function handleReverifyNow() {
    setBusyAction("reverify");
    setFeedback(null);
    const idempotencyKey =
      typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `reverify-${Date.now()}-${Math.random().toString(16).slice(2)}`;

    try {
      const scan = await browserApiClient.reverifyFinding(findingId, { idempotencyKey });
      onFindingUpdated?.("verifying");
      setFeedback({
        kind: "success",
        message: "Focused re-attack scan queued to verify this finding.",
        scanId: scan.scan_id,
      });
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        setFeedback({ kind: "error", message: err.message, requestId: err.requestId });
      } else {
        setFeedback({ kind: "error", message: "Could not queue focused re-verification scan." });
      }
    } finally {
      setBusyAction(null);
    }
  }

  const inputId = `fix-note-${findingId}`;

  return (
    <section
      aria-labelledby={`patch-section-heading-${findingId}`}
      data-testid="finding-patch-panel"
      className="flex flex-col gap-4 rounded-lg border border-border bg-surface-1 p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h2
            id={`patch-section-heading-${findingId}`}
            className="inline-flex items-center gap-2 text-base font-semibold text-text"
          >
            <GitPullRequest aria-hidden="true" className="size-4 text-accent" />
            Patch &amp; Draft PR
          </h2>
          <p className="text-xs text-text-muted">
            Mirsad always opens Draft PRs for human review and never auto-merges code.
          </p>
        </div>

        {latestPatch ? (
          <PatchStatusBadge
            status={latestPatch.status}
            generationStatus={latestPatch.generation_status}
            isDraft={latestPatch.is_draft}
          />
        ) : null}
      </div>

      {feedback ? (
        <Alert
          variant={feedback.kind === "success" ? "info" : "critical"}
          title={feedback.kind === "success" ? "Queued" : "Request blocked"}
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
                Track re-verify scan
              </Link>
            </>
          ) : null}
        </Alert>
      ) : null}

      {confidence !== "confirmed" ? (
        <p className="rounded-md border border-border bg-bg px-4 py-3 text-xs text-text-muted">
          Automated PR patches are generated only for <strong className="text-text">Confirmed</strong>{" "}
          issues so false-positive diffs never open noisy pull requests.
        </p>
      ) : null}

      {confidence === "confirmed" && domain && !repoConnected ? (
        <div className="rounded-md border border-border bg-bg px-4 py-3 text-xs text-text-muted">
          <span className="font-medium text-text">Repository not linked:</span>{" "}
          <Link
            href={`/domains/${encodeURIComponent(domain.id)}?tab=repo`}
            className="font-medium text-accent underline-offset-4 hover:underline"
          >
            Connect a GitHub repository
          </Link>{" "}
          on this domain to generate automated Draft fix PRs.
        </div>
      ) : null}

      {latestPatch?.generation_status === "failed" && latestPatch.error_message ? (
        <Alert variant="warning" title="Last patch attempt could not be opened">
          <span>{latestPatch.error_message}</span>
        </Alert>
      ) : null}

      {latestPatch ? (
        <div className="flex flex-col gap-3 rounded-md border border-border bg-bg p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono font-medium text-text">{latestPatch.branch_name}</span>
              {latestPatch.ci_status ? (
                <span className="rounded-full border border-border-strong bg-surface-2 px-2 py-0.5 text-text-muted">
                  CI: {latestPatch.ci_status}
                </span>
              ) : null}
              {latestPatch.is_draft && latestPatch.status === "pr_open" ? (
                <span className="rounded-full border border-info/40 bg-info/10 px-2 py-0.5 font-medium text-info">
                  Draft — review required
                </span>
              ) : null}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {showPrDetailLink ? (
                <Link
                  href={`/pr-reviews/${encodeURIComponent(latestPatch.id)}`}
                  className="font-medium text-accent underline-offset-4 hover:underline"
                >
                  Inspect PR review
                </Link>
              ) : null}
              {latestPatch.pr_url ? (
                <a
                  href={latestPatch.pr_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-border-strong bg-surface-1 px-3 py-1.5 text-xs font-medium text-text hover:bg-surface-2"
                >
                  Open PR #{latestPatch.pr_number ?? ""} on GitHub
                  <ExternalLink aria-hidden="true" className="size-3.5" />
                </a>
              ) : null}
            </div>
          </div>

          {latestPatch.explanation ? (
            <p className="whitespace-pre-wrap text-text-muted">{latestPatch.explanation}</p>
          ) : null}

          <DiffViewer
            diffText={latestPatch.diff_text}
            filesChanged={latestPatch.files_changed}
          />
        </div>
      ) : null}

      {confidence === "confirmed" && !isDismissed && repoConnected ? (
        <div className="flex flex-col gap-3 border-t border-border pt-3">
          <div className="flex flex-col gap-1.5">
            <label htmlFor={inputId} className="text-xs font-medium text-text-muted">
              Optional remediation note for Blue Agent
            </label>
            <input
              id={inputId}
              type="text"
              value={note}
              maxLength={1000}
              onChange={(e) => setNote(e.target.value)}
              placeholder="e.g., Preserve existing JSON field names and return 400 on invalid input"
              className="min-h-11 rounded-md border border-border-strong bg-bg px-3 text-sm text-text placeholder:text-text-muted"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {latestPatch ? (
              <Button
                type="button"
                variant="secondary"
                disabled={!canGenerate || busyAction !== null}
                onClick={() => handleGenerateFix(true)}
                data-testid="regenerate-fix"
              >
                {busyAction === "regenerate" ? (
                  <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                ) : (
                  <RefreshCw aria-hidden="true" className="size-4" />
                )}
                {isGenerating ? "Patch queued…" : "Regenerate Fix"}
              </Button>
            ) : (
              <Button
                type="button"
                variant="primary"
                disabled={!canGenerate || busyAction !== null}
                onClick={() => handleGenerateFix(false)}
                data-testid="generate-fix"
              >
                {busyAction === "fix" ? (
                  <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                ) : (
                  <Sparkles aria-hidden="true" className="size-4" />
                )}
                Generate Draft Fix PR
              </Button>
            )}

            <Button
              type="button"
              variant="secondary"
              disabled={busyAction !== null}
              onClick={handleReverifyNow}
              data-testid="reverify-now"
            >
              {busyAction === "reverify" ? (
                <Loader2 aria-hidden="true" className="size-4 animate-spin" />
              ) : (
                <ShieldCheck aria-hidden="true" className="size-4" />
              )}
              Re-verify Now
            </Button>
          </div>
        </div>
      ) : null}
    </section>
  );
}
