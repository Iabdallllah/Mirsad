"use client";

import { useState } from "react";
import { AlertTriangle, CheckCircle2, Download, Loader2, RefreshCw } from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type {
  DomainVerifyOut,
  VerificationDetailOut,
  VerificationMethod,
} from "@/lib/api/types";
import { describeVerificationFailure, formatLocalTimestamp } from "@/lib/domains";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { CopyField } from "@/components/ui/copy-field";
import { VerificationBadge } from "@/components/ui/badges";

type DomainVerificationPanelProps = {
  verification: VerificationDetailOut;
  onVerified?: (result: DomainVerifyOut) => void;
};

export function DomainVerificationPanel({
  verification,
  onVerified,
}: DomainVerificationPanelProps) {
  const [detail, setDetail] = useState<VerificationDetailOut>(verification);
  const [method, setMethod] = useState<VerificationMethod>(
    verification.verification_method ?? "dns_txt",
  );
  const [checking, setChecking] = useState(false);
  const [lastFailure, setLastFailure] = useState<{
    reason: string | null;
    method: VerificationMethod;
  } | null>(() => {
    const latest = verification.attempts[0];
    if (
      verification.verification_status === "failed" &&
      latest?.status === "failed"
    ) {
      return {
        reason: latest.failure_reason ?? null,
        method: latest.method,
      };
    }
    return null;
  });
  const [requestError, setRequestError] = useState<{
    message: string;
    requestId?: string;
  } | null>(null);

  const isVerified = detail.verification_status === "verified";
  const alternativeMethod: VerificationMethod =
    method === "dns_txt" ? "well_known_file" : "dns_txt";

  async function runCheck(selectedMethod: VerificationMethod = method) {
    setChecking(true);
    setRequestError(null);
    try {
      const result = await browserApiClient.verifyDomain(detail.domain_id, {
        method: selectedMethod,
      });
      const refreshed = await browserApiClient.getDomainVerification(detail.domain_id);
      setDetail(refreshed);
      if (result.verified) {
        setLastFailure(null);
        onVerified?.(result);
      } else {
        setLastFailure({
          reason: result.failure_reason ?? null,
          method: selectedMethod,
        });
      }
    } catch (err) {
      if (isApiClientError(err)) {
        setRequestError({ message: err.message, requestId: err.requestId });
      } else {
        setRequestError({
          message: "Could not reach the verification service. Please retry.",
        });
      }
    } finally {
      setChecking(false);
    }
  }

  function downloadVerifyFile() {
    const content = detail.well_known_file.file_content;
    const blob = new Blob([`${content}\n`], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "verify.txt";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  const failureInfo = lastFailure
    ? describeVerificationFailure(lastFailure.reason, detail.domain_name)
    : null;

  return (
    <section
      aria-labelledby="verification-heading"
      className="flex flex-col gap-5 rounded-lg border border-border bg-surface-1 p-6"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="verification-heading" className="text-lg font-semibold text-text">
            Verify domain ownership
          </h2>
          <p className="mt-1 text-sm text-text-muted">
            Prove control of{" "}
            <span className="font-mono text-text">{detail.domain_name}</span> using a DNS
            TXT record or a static file over HTTPS.
          </p>
        </div>
        <VerificationBadge status={detail.verification_status} />
      </div>

      {isVerified ? (
        <Alert variant="info" title="Ownership verified">
          <p className="flex items-center gap-2">
            <CheckCircle2 aria-hidden="true" className="size-4 text-success" />
            Verified via{" "}
            <span className="font-medium text-text">
              {detail.verification_method === "well_known_file"
                ? "/.well-known/verify.txt"
                : "DNS TXT"}
            </span>
            {detail.verified_at ? ` on ${formatLocalTimestamp(detail.verified_at)}.` : "."}
          </p>
        </Alert>
      ) : null}

      <div
        role="tablist"
        aria-label="Verification method"
        className="flex flex-wrap gap-2 border-b border-border pb-3"
      >
        <button
          type="button"
          role="tab"
          id="tab-dns-txt"
          aria-selected={method === "dns_txt"}
          aria-controls="panel-dns-txt"
          data-testid="verify-method-dns"
          onClick={() => setMethod("dns_txt")}
          className={`min-h-11 rounded-md px-4 text-sm font-medium transition-colors ${
            method === "dns_txt"
              ? "border border-accent/60 bg-surface-2 text-text"
              : "border border-border bg-bg text-text-muted hover:text-text"
          }`}
        >
          DNS TXT record
        </button>
        <button
          type="button"
          role="tab"
          id="tab-well-known"
          aria-selected={method === "well_known_file"}
          aria-controls="panel-well-known"
          data-testid="verify-method-file"
          onClick={() => setMethod("well_known_file")}
          className={`min-h-11 rounded-md px-4 text-sm font-medium transition-colors ${
            method === "well_known_file"
              ? "border border-accent/60 bg-surface-2 text-text"
              : "border border-border bg-bg text-text-muted hover:text-text"
          }`}
        >
          /.well-known/verify.txt file
        </button>
      </div>

      {method === "dns_txt" ? (
        <div
          role="tabpanel"
          id="panel-dns-txt"
          aria-labelledby="tab-dns-txt"
          className="flex flex-col gap-4"
        >
          <p className="text-sm text-text-muted">
            Add a <strong className="text-text">TXT</strong> record in your DNS provider with
            the exact host and value below. TTL propagation usually takes 1–5 minutes.
          </p>
          <CopyField
            label="TXT record name"
            value={detail.dns_txt.record_name}
            testId="dns-record-name"
          />
          <CopyField
            label="TXT record value"
            value={detail.dns_txt.record_value}
            testId="dns-record-value"
          />
        </div>
      ) : (
        <div
          role="tabpanel"
          id="panel-well-known"
          aria-labelledby="tab-well-known"
          className="flex flex-col gap-4"
        >
          <p className="text-sm text-text-muted">
            Host a plain-text file at the exact HTTPS URL below on{" "}
            <span className="font-mono text-text">{detail.domain_name}</span> without
            cross-domain redirects.
          </p>
          <CopyField
            label="Verification URL"
            value={detail.well_known_file.file_url}
            testId="well-known-url"
          />
          <CopyField
            label="File content (verify.txt)"
            value={detail.well_known_file.file_content}
            testId="well-known-content"
          />
          <div>
            <Button type="button" variant="secondary" onClick={downloadVerifyFile}>
              <Download aria-hidden="true" className="size-4" />
              Download verify.txt
            </Button>
          </div>
        </div>
      )}

      {failureInfo ? (
        <div
          role="alert"
          data-testid="verification-failure"
          className="flex flex-col gap-3 rounded-md border border-critical/50 bg-critical/10 p-4 text-sm"
        >
          <div className="flex items-start gap-2.5 text-critical">
            <AlertTriangle aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
            <div>
              <p className="font-semibold">{failureInfo.title}</p>
              <p className="mt-1 text-text">{failureInfo.detail}</p>
              <p className="mt-1 text-xs text-text-muted">{failureInfo.suggestedAction}</p>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={checking}
              onClick={() => runCheck(method)}
              data-testid="verify-retry"
            >
              <RefreshCw aria-hidden="true" className="size-4" />
              Retry
            </Button>
            <Button
              type="button"
              variant="ghost"
              disabled={checking}
              onClick={() => {
                setMethod(alternativeMethod);
                setLastFailure(null);
              }}
              data-testid="verify-alternative"
            >
              Try{" "}
              {alternativeMethod === "well_known_file"
                ? "/.well-known/verify.txt"
                : "DNS TXT"}{" "}
              instead
            </Button>
          </div>
        </div>
      ) : null}

      {requestError ? (
        <Alert variant="critical" title="Verification request failed" role="alert">
          <p>{requestError.message}</p>
          {requestError.requestId ? (
            <p className="mt-1 font-mono text-xs">Request ID: {requestError.requestId}</p>
          ) : null}
        </Alert>
      ) : null}

      <div className="flex flex-wrap items-center gap-3">
        <Button
          type="button"
          onClick={() => runCheck(method)}
          disabled={checking}
          aria-busy={checking}
          data-testid="verify-domain"
        >
          {checking ? (
            <>
              <Loader2 aria-hidden="true" className="size-4 animate-spin" />
              Checking verification…
            </>
          ) : isVerified ? (
            "Re-check verification"
          ) : (
            "Check verification"
          )}
        </Button>
      </div>

      {detail.attempts.length > 0 ? (
        <div className="border-t border-border pt-4">
          <h3 className="text-xs font-medium uppercase tracking-wide text-text-muted">
            Recent verification attempts
          </h3>
          <ul className="mt-2 flex flex-col gap-2 text-xs">
            {detail.attempts.slice(0, 5).map((attempt) => (
              <li
                key={attempt.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-bg px-3 py-2"
              >
                <span className="font-mono text-text">
                  {attempt.method === "well_known_file"
                    ? "/.well-known/verify.txt"
                    : "DNS TXT"}
                </span>
                <span className="text-text-muted">
                  {attempt.status}
                  {attempt.failure_reason ? ` (${attempt.failure_reason})` : ""}
                </span>
                <span className="text-text-muted tabular-nums">
                  {formatLocalTimestamp(attempt.checked_at ?? attempt.created_at)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}
