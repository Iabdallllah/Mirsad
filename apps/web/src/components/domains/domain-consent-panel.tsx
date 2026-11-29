"use client";

import { useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { FileCheck2, Loader2, ShieldCheck, X } from "lucide-react";
import {
  ACTIVE_CONSENT_VERSION,
  browserApiClient,
  isApiClientError,
} from "@/lib/api/client";
import type { DomainConsentOut, DomainEnvironment } from "@/lib/api/types";
import { formatLocalTimestamp } from "@/lib/domains";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { ConsentBadge } from "@/components/ui/badges";

type ConsentFormBodyProps = {
  domainId: string;
  domainName: string;
  environment: DomainEnvironment;
  consentRecorded: boolean;
  consentVersion?: string | null;
  consentAt?: string | null;
  onConsentRecorded?: (result: DomainConsentOut) => void;
  onClose?: () => void;
};

function ConsentFormBody({
  domainId,
  domainName,
  environment,
  consentRecorded,
  consentVersion,
  consentAt,
  onConsentRecorded,
  onClose,
}: ConsentFormBodyProps) {
  const [accepted, setAccepted] = useState(consentRecorded);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<{ message: string; requestId?: string } | null>(null);

  async function submitConsent(event: React.FormEvent) {
    event.preventDefault();
    if (!accepted || submitting) return;
    setSubmitting(true);
    setError(null);
    try {
      const result = await browserApiClient.recordDomainConsent(domainId, {
        accepted: true,
        consent_version: ACTIVE_CONSENT_VERSION,
      });
      onConsentRecorded?.(result);
      onClose?.();
    } catch (err) {
      if (isApiClientError(err)) {
        setError({ message: err.message, requestId: err.requestId });
      } else {
        setError({ message: "Could not record consent. Please retry." });
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="rounded-md border border-border bg-bg p-4 text-xs text-text-muted">
        <p className="font-semibold text-text">
          Rules of Engagement ({ACTIVE_CONSENT_VERSION})
        </p>
        <ul className="mt-2 list-disc space-y-1.5 pl-4">
          <li>
            Scanning is strictly scoped to{" "}
            <span className="font-mono text-text">{domainName}</span> through the egress
            guard (private IPs and cross-domain redirects blocked).
          </li>
          <li>
            {environment === "production"
              ? "Production domains run in Safe Mode only: non-mutating GET/HEAD/OPTIONS requests capped at <= 2 req/s and 300 requests."
              : "Staging domains support Safe Mode or non-destructive Deep Mode (<= 10 req/s and 600 requests)."}
          </li>
          <li>
            Destructive payloads (SQL DROP/DELETE/UPDATE/TRUNCATE/ALTER, DoS/stress,
            credential stuffing, reverse shells, or DB dumps) are hard-refused.
          </li>
          <li>
            Acceptance is logged with consent version, timestamp, and client IP in the
            immutable workspace audit log.
          </li>
        </ul>
      </div>

      {consentRecorded ? (
        <Alert variant="info" title="Consent recorded">
          <p className="flex items-center gap-2">
            <FileCheck2 aria-hidden="true" className="size-4 text-success" />
            Accepted version{" "}
            <code className="font-mono text-text">
              {consentVersion ?? ACTIVE_CONSENT_VERSION}
            </code>
            {consentAt ? ` on ${formatLocalTimestamp(consentAt)}.` : "."}
          </p>
        </Alert>
      ) : (
        <form onSubmit={submitConsent} className="flex flex-col gap-4">
          <label className="flex cursor-pointer items-start gap-3 rounded-md border border-border-strong bg-bg p-3.5 text-sm text-text">
            <input
              type="checkbox"
              data-testid="consent-checkbox"
              checked={accepted}
              onChange={(event) => setAccepted(event.target.checked)}
              className="mt-0.5 size-4 shrink-0 accent-accent"
            />
            <span>
              I confirm I own or have explicit written authorization to test{" "}
              <span className="font-mono text-accent">{domainName}</span> under Rules of
              Engagement <span className="font-mono">{ACTIVE_CONSENT_VERSION}</span>.
            </span>
          </label>

          {error ? (
            <Alert variant="critical" title="Could not record consent" role="alert">
              <p>{error.message}</p>
              {error.requestId ? (
                <p className="mt-1 font-mono text-xs">Request ID: {error.requestId}</p>
              ) : null}
            </Alert>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="submit"
              disabled={!accepted || submitting}
              aria-busy={submitting}
              data-testid="consent-submit"
            >
              {submitting ? (
                <>
                  <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                  Recording consent…
                </>
              ) : (
                <>
                  <ShieldCheck aria-hidden="true" className="size-4" />
                  Accept Rules of Engagement
                </>
              )}
            </Button>
            {onClose ? (
              <Button
                type="button"
                variant="secondary"
                onClick={onClose}
                disabled={submitting}
              >
                Cancel
              </Button>
            ) : null}
          </div>
        </form>
      )}
    </div>
  );
}

export function DomainConsentCard(props: Omit<ConsentFormBodyProps, "onClose">) {
  return (
    <section
      aria-labelledby="consent-heading"
      className="flex flex-col gap-4 rounded-lg border border-border bg-surface-1 p-6"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="consent-heading" className="text-lg font-semibold text-text">
            Authorized testing consent
          </h2>
          <p className="mt-1 text-sm text-text-muted">
            Explicit authorization is required before any scan can be queued.
          </p>
        </div>
        <ConsentBadge recorded={props.consentRecorded} />
      </div>
      <ConsentFormBody {...props} />
    </section>
  );
}

type DomainConsentModalProps = Omit<ConsentFormBodyProps, "onClose"> & {
  triggerLabel?: string;
  triggerTestId?: string;
};

export function DomainConsentModal({
  triggerLabel = "Review & accept consent",
  triggerTestId = "open-consent-modal",
  ...props
}: DomainConsentModalProps) {
  const [open, setOpen] = useState(false);

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Trigger asChild>
        <Button type="button" variant="secondary" data-testid={triggerTestId}>
          <ShieldCheck aria-hidden="true" className="size-4" />
          {triggerLabel}
        </Button>
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-bg/80" />
        <Dialog.Content className="fixed left-1/2 top-1/2 z-50 max-h-[90dvh] w-[92vw] max-w-lg -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-lg border border-border-strong bg-surface-1 p-6">
          <div className="flex items-start justify-between gap-4">
            <Dialog.Title className="font-display text-lg font-semibold text-text">
              Rules of Engagement consent
            </Dialog.Title>
            <Dialog.Close asChild>
              <button
                type="button"
                aria-label="Close consent dialog"
                className="inline-flex size-9 items-center justify-center rounded-md text-text-muted hover:bg-surface-2"
              >
                <X aria-hidden="true" className="size-4" />
              </button>
            </Dialog.Close>
          </div>
          <Dialog.Description className="mt-2 text-sm text-text-muted">
            Confirm explicit authorization to scan{" "}
            <span className="font-mono text-text">{props.domainName}</span>.
          </Dialog.Description>
          <div className="mt-4">
            <ConsentFormBody {...props} onClose={() => setOpen(false)} />
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
