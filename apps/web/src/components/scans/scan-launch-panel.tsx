"use client";

import { useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { FlaskConical, Loader2, Lock, Radar, ShieldCheck } from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type { DomainOut, PolicyMode, UsageOut } from "@/lib/api/types";
import {
  checkScanPreconditions,
  defaultPolicyMode,
  isDeepModeLocked,
} from "@/lib/domains";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { EnvironmentBadge } from "@/components/ui/badges";

type ScanLaunchPanelProps = {
  domain: DomainOut;
  usage: UsageOut | null;
  title?: string;
};

/**
 * Safe / Deep scan launcher (AGENTS.md §6, plan.md §10.3):
 * - Production domains are explicitly locked to Safe Mode.
 * - Sends an Idempotency-Key per attempt so retries/double-clicks never double-charge quota.
 */
export function ScanLaunchPanel({
  domain,
  usage,
  title = "Launch scan",
}: ScanLaunchPanelProps) {
  const router = useRouter();
  const deepLocked = isDeepModeLocked(domain.environment);
  const [policyMode, setPolicyMode] = useState<PolicyMode>(() =>
    defaultPolicyMode(domain.environment),
  );
  const [launching, setLaunching] = useState(false);
  const [error, setError] = useState<{
    message: string;
    requestId?: string;
    activeScanId?: string;
  } | null>(null);

  // Maintain one Idempotency-Key per distinct (domain, policyMode) launch attempt.
  const idempotencyRef = useRef<{ key: string; signature: string } | null>(null);
  function getIdempotencyKey(signature: string): string {
    if (idempotencyRef.current?.signature === signature) {
      return idempotencyRef.current.key;
    }
    const next = { key: crypto.randomUUID(), signature };
    idempotencyRef.current = next;
    return next.key;
  }

  const effectivePolicy: PolicyMode = deepLocked ? "safe" : policyMode;
  const gate = checkScanPreconditions(domain, usage);

  async function handleLaunch(event: React.FormEvent) {
    event.preventDefault();
    if (!gate.allowed || launching) return;

    setLaunching(true);
    setError(null);
    const signature = `${domain.id}:black_box:${effectivePolicy}`;
    const idempotencyKey = getIdempotencyKey(signature);

    try {
      const created = await browserApiClient.createScan(
        domain.id,
        {
          trigger: "manual",
          mode: "black_box",
          policy_mode: effectivePolicy,
        },
        { idempotencyKey },
      );
      idempotencyRef.current = null;
      router.push(`/pentests/${created.scan_id}`);
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        const activeScanId =
          typeof err.details.active_scan_id === "string"
            ? err.details.active_scan_id
            : undefined;
        setError({
          message: err.message,
          requestId: err.requestId,
          activeScanId,
        });
      } else {
        setError({ message: "Could not launch scan. Please retry." });
      }
    } finally {
      setLaunching(false);
    }
  }

  return (
    <form
      onSubmit={handleLaunch}
      data-testid="scan-launch-panel"
      className="flex flex-col gap-5 rounded-lg border border-border bg-surface-1 p-6"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-text">{title}</h2>
          <p className="mt-1 text-sm text-text-muted">
            Target: <span className="font-mono text-text">{domain.name}</span>
          </p>
        </div>
        <EnvironmentBadge environment={domain.environment} />
      </div>

      {!gate.allowed ? (
        <Alert variant="warning" title="Scan unavailable">
          {gate.reason}
        </Alert>
      ) : null}

      <fieldset className="flex flex-col gap-3">
        <legend className="text-sm font-medium text-text">Scan policy mode</legend>
        <div className="grid gap-3 sm:grid-cols-2">
          <label
            className={`flex cursor-pointer flex-col gap-1.5 rounded-lg border p-4 transition-colors ${
              effectivePolicy === "safe"
                ? "border-info/70 bg-surface-2"
                : "border-border bg-bg hover:border-border-strong"
            }`}
          >
            <span className="flex items-center gap-2 text-sm font-semibold text-text">
              <input
                type="radio"
                name={`policy-${domain.id}`}
                value="safe"
                checked={effectivePolicy === "safe"}
                onChange={() => setPolicyMode("safe")}
                data-testid="policy-safe"
                className="accent-accent"
              />
              <ShieldCheck aria-hidden="true" className="size-4 text-info" />
              Safe Mode
            </span>
            <span className="text-xs text-text-muted">
              Non-mutating GET/HEAD/OPTIONS requests only, &lt;= 2 req/s, up to 300
              requests. Required for production domains.
            </span>
          </label>

          <label
            className={`flex flex-col gap-1.5 rounded-lg border p-4 transition-colors ${
              deepLocked
                ? "cursor-not-allowed border-border bg-bg/60 opacity-75"
                : effectivePolicy === "deep"
                  ? "cursor-pointer border-accent/70 bg-surface-2"
                  : "cursor-pointer border-border bg-bg hover:border-border-strong"
            }`}
          >
            <span className="flex flex-wrap items-center gap-2 text-sm font-semibold text-text">
              <input
                type="radio"
                name={`policy-${domain.id}`}
                value="deep"
                checked={!deepLocked && effectivePolicy === "deep"}
                disabled={deepLocked}
                aria-disabled={deepLocked}
                onChange={() => {
                  if (!deepLocked) setPolicyMode("deep");
                }}
                data-testid="policy-deep"
                className="accent-accent"
              />
              {deepLocked ? (
                <Lock aria-hidden="true" className="size-4 text-warning" />
              ) : (
                <FlaskConical aria-hidden="true" className="size-4 text-accent" />
              )}
              Deep Mode
              {deepLocked ? (
                <span
                  data-testid="deep-mode-locked"
                  className="rounded-full border border-warning/40 bg-warning/10 px-2 py-0.5 text-[11px] font-medium text-warning"
                >
                  Locked on Production
                </span>
              ) : null}
            </span>
            <span className="text-xs text-text-muted">
              {deepLocked
                ? "Deep Mode is prevented on production domains. Switch to a staging domain to run active checks."
                : "Active non-destructive checks, <= 10 req/s, up to 600 requests. Staging only."}
            </span>
          </label>
        </div>
      </fieldset>

      <div className="rounded-md border border-border bg-bg px-4 py-3 text-xs text-text-muted">
        <span className="font-medium text-text">Scan mode:</span> Black Box (HTTP recon &
        deterministic playbooks). Grey-box repository scanning arrives with GitHub App
        integration.
      </div>

      {error ? (
        <Alert variant="critical" title="Could not queue scan" role="alert">
          <p>{error.message}</p>
          {error.activeScanId ? (
            <p className="mt-2">
              <Link
                href={`/pentests/${error.activeScanId}`}
                className="font-medium text-accent underline underline-offset-4"
              >
                View active scan
              </Link>
            </p>
          ) : null}
          {error.requestId ? (
            <p className="mt-1 font-mono text-xs">Request ID: {error.requestId}</p>
          ) : null}
        </Alert>
      ) : null}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs text-text-muted tabular-nums">
          {usage
            ? `Workspace quota: ${usage.scans_used} / ${usage.scans_per_month} scans used this period.`
            : "Manual scan triggers one queued job against this verified target."}
        </p>
        <Button
          type="submit"
          disabled={!gate.allowed || launching}
          aria-busy={launching}
          data-testid="run-scan"
        >
          {launching ? (
            <>
              <Loader2 aria-hidden="true" className="size-4 animate-spin" />
              Queuing scan…
            </>
          ) : (
            <>
              <Radar aria-hidden="true" className="size-4" />
              Run {effectivePolicy === "deep" ? "Deep" : "Safe"} scan
            </>
          )}
        </Button>
      </div>
    </form>
  );
}
