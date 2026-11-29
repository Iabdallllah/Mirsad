"use client";

import { useState } from "react";
import { KeyRound, Loader2, ShieldAlert, Trash2 } from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type {
  DomainAuthConfigSummaryOut,
  DomainEnvironment,
} from "@/lib/api/types";
import { formatLocalTimestamp } from "@/lib/domains";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { MaskedSecretInput } from "@/components/ui/masked-secret-input";

type DomainAuthConfigFormProps = {
  domainId: string;
  domainName: string;
  environment: DomainEnvironment;
  initialSummary: DomainAuthConfigSummaryOut | null | undefined;
  onUpdated?: (summary: DomainAuthConfigSummaryOut) => void;
};

/**
 * Write-only staging test credential configuration (plan.md §9.4, design.md §6.6).
 * Never displays or echoes stored credentials; only metadata (`configured`, `type`,
 * `updated_at`) comes back from FastAPI.
 */
export function DomainAuthConfigForm({
  domainId,
  domainName,
  environment,
  initialSummary,
  onUpdated,
}: DomainAuthConfigFormProps) {
  const [summary, setSummary] = useState<DomainAuthConfigSummaryOut>(
    initialSummary ?? { configured: false, type: null, updated_at: null },
  );
  const [type, setType] = useState<"bearer" | "cookie">(
    initialSummary?.type ?? "bearer",
  );
  const [secretValue, setSecretValue] = useState("");
  const [saving, setSaving] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<{ message: string; requestId?: string } | null>(null);

  async function handleSave(event: React.FormEvent) {
    event.preventDefault();
    const trimmed = secretValue.trim();
    if (!trimmed || saving) return;

    setSaving(true);
    setError(null);
    setFeedback(null);
    try {
      const updated = await browserApiClient.setDomainAuthConfig(domainId, {
        type,
        value: trimmed,
      });
      setSummary(updated);
      // Clear local secret buffer immediately after save; stored secrets are write-only.
      setSecretValue("");
      setFeedback(
        `Encrypted ${updated.type === "cookie" ? "cookie" : "Bearer token"} credentials saved for ${domainName}. Stored secrets are never echoed back.`,
      );
      onUpdated?.(updated);
    } catch (err) {
      if (isApiClientError(err)) {
        setError({ message: err.message, requestId: err.requestId });
      } else {
        setError({ message: "Could not save test credentials. Please retry." });
      }
    } finally {
      setSaving(false);
    }
  }

  async function handleClear() {
    if (clearing) return;
    setClearing(true);
    setError(null);
    setFeedback(null);
    try {
      await browserApiClient.deleteDomainAuthConfig(domainId);
      const cleared: DomainAuthConfigSummaryOut = {
        configured: false,
        type: null,
        updated_at: null,
      };
      setSummary(cleared);
      setSecretValue("");
      setFeedback("Stored test credentials cleared. Subsequent scans run unauthenticated.");
      onUpdated?.(cleared);
    } catch (err) {
      if (isApiClientError(err)) {
        setError({ message: err.message, requestId: err.requestId });
      } else {
        setError({ message: "Could not clear test credentials. Please retry." });
      }
    } finally {
      setClearing(false);
    }
  }

  return (
    <section
      aria-labelledby="auth-config-heading"
      className="flex flex-col gap-5 rounded-lg border border-border bg-surface-1 p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="auth-config-heading" className="text-lg font-semibold text-text">
            Authenticated scan credentials (optional)
          </h2>
          <p className="mt-1 text-sm text-text-muted">
            Provide a dedicated non-privileged test cookie or Bearer token so scans can
            exercise authenticated endpoints without blind spots.
          </p>
        </div>
        <span
          data-testid="auth-config-status"
          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
            summary.configured
              ? "border-success/40 bg-success/10 text-success"
              : "border-border-strong bg-surface-2 text-text-muted"
          }`}
        >
          <KeyRound aria-hidden="true" className="size-3.5" />
          {summary.configured
            ? `Configured (${summary.type === "cookie" ? "Cookie" : "Bearer"})`
            : "Not configured"}
        </span>
      </div>

      {environment === "production" ? (
        <Alert variant="warning" title="Staging recommended for authenticated credentials">
          <p className="flex items-start gap-2">
            <ShieldAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
            <span>
              This is a production domain. Avoid entering real customer or admin credentials;
              use a dedicated low-privilege staging account wherever possible.
            </span>
          </p>
        </Alert>
      ) : null}

      <div className="rounded-md border border-border bg-bg p-3.5 text-xs text-text-muted">
        <p>
          Credentials are encrypted server-side using AES-256-GCM bound to this workspace
          and domain. They are <strong className="text-text">write-only</strong> and never
          returned to the browser, logged, or included in evidence. Scans alert if an
          authenticated request receives HTTP 401.
        </p>
        {summary.configured && summary.updated_at ? (
          <p className="mt-2 text-text">
            Last updated: {formatLocalTimestamp(summary.updated_at)}
          </p>
        ) : null}
      </div>

      <form onSubmit={handleSave} className="flex flex-col gap-4">
        <fieldset className="flex flex-col gap-2">
          <legend className="text-sm font-medium text-text">Credential type</legend>
          <div className="flex flex-wrap gap-3">
            <label className="flex min-h-11 cursor-pointer items-center gap-2 rounded-md border border-border-strong bg-bg px-3.5 text-sm text-text">
              <input
                type="radio"
                name="auth-config-type"
                value="bearer"
                checked={type === "bearer"}
                onChange={() => setType("bearer")}
                className="accent-accent"
              />
              Bearer token
            </label>
            <label className="flex min-h-11 cursor-pointer items-center gap-2 rounded-md border border-border-strong bg-bg px-3.5 text-sm text-text">
              <input
                type="radio"
                name="auth-config-type"
                value="cookie"
                checked={type === "cookie"}
                onChange={() => setType("cookie")}
                className="accent-accent"
              />
              Session cookie header
            </label>
          </div>
        </fieldset>

        <MaskedSecretInput
          id="auth-config-secret"
          testId="auth-config-input"
          label={type === "bearer" ? "New Bearer token" : "New Cookie header value"}
          value={secretValue}
          onChange={setSecretValue}
          placeholder={
            summary.configured
              ? "Paste a new value to rotate stored credentials"
              : type === "bearer"
                ? "Paste test Bearer token (without 'Bearer ' prefix)"
                : "session=test-value; theme=dark"
          }
          helperText="Write-only: submitting replaces any previous credential for this domain."
          disabled={saving || clearing}
        />

        {feedback ? (
          <Alert variant="info" title="Credentials updated">
            {feedback}
          </Alert>
        ) : null}

        {error ? (
          <Alert variant="critical" title="Failed to update credentials" role="alert">
            <p>{error.message}</p>
            {error.requestId ? (
              <p className="mt-1 font-mono text-xs">Request ID: {error.requestId}</p>
            ) : null}
          </Alert>
        ) : null}

        <div className="flex flex-wrap items-center gap-3">
          <Button
            type="submit"
            disabled={!secretValue.trim() || saving || clearing}
            aria-busy={saving}
            data-testid="auth-config-save"
          >
            {saving ? (
              <>
                <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                Encrypting & saving…
              </>
            ) : summary.configured ? (
              "Rotate encrypted credentials"
            ) : (
              "Save encrypted credentials"
            )}
          </Button>

          {summary.configured ? (
            <Button
              type="button"
              variant="destructive"
              onClick={handleClear}
              disabled={saving || clearing}
              aria-busy={clearing}
              data-testid="auth-config-clear"
            >
              <Trash2 aria-hidden="true" className="size-4" />
              {clearing ? "Clearing…" : "Clear credentials"}
            </Button>
          ) : null}
        </div>
      </form>
    </section>
  );
}
