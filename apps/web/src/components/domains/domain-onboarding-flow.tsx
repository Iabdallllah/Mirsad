"use client";

import { useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  ArrowRight,
  CheckCircle2,
  FlaskConical,
  Loader2,
  ShieldCheck,
} from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type {
  DomainEnvironment,
  DomainOut,
  UsageOut,
  VerificationDetailOut,
} from "@/lib/api/types";
import {
  normalizeDomainPreview,
  validateDomainInput,
} from "@/lib/domains";
import { Alert } from "@/components/ui/alert";
import { Button, ButtonLink } from "@/components/ui/button";
import { EnvironmentBadge } from "@/components/ui/badges";
import { DomainConsentCard } from "@/components/domains/domain-consent-panel";
import { DomainVerificationPanel } from "@/components/domains/domain-verification-panel";

type DomainOnboardingFlowProps = {
  initialDomain?: DomainOut | null;
  initialVerification?: VerificationDetailOut | null;
  usage?: UsageOut | null;
  mode?: "onboarding" | "new-domain";
};

export function DomainOnboardingFlow({
  initialDomain = null,
  initialVerification = null,
  usage = null,
  mode = "new-domain",
}: DomainOnboardingFlowProps) {
  const router = useRouter();
  const pathname = usePathname();

  const [domain, setDomain] = useState<DomainOut | null>(initialDomain);
  const [verification, setVerification] = useState<VerificationDetailOut | null>(
    initialVerification,
  );
  const [rawName, setRawName] = useState("");
  const [environment, setEnvironment] = useState<DomainEnvironment>("staging");
  const [submitting, setSubmitting] = useState(false);
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<{
    message: string;
    requestId?: string;
  } | null>(null);

  const normalizedPreview = normalizeDomainPreview(rawName);
  const domainLimitReached =
    !domain && usage !== null && usage.domains_used >= usage.domains_limit;

  const isVerified = domain?.verification_status === "verified";
  const isConsented = domain?.consent_recorded === true;
  const activeStep = !domain ? 1 : isVerified && isConsented ? 3 : 2;

  async function handleCreateDomain(event: React.FormEvent) {
    event.preventDefault();
    const validationError = validateDomainInput(rawName);
    if (validationError) {
      setFieldError(validationError);
      return;
    }

    setSubmitting(true);
    setFieldError(null);
    setApiError(null);
    try {
      const created = await browserApiClient.createDomain({
        name: rawName.trim(),
        environment,
      });
      const detail = await browserApiClient.getDomainVerification(created.id);
      setDomain(created);
      setVerification(detail);
      // Persist domainId in URL so reloading mid-flow resumes at Step 2 (design.md §13.2).
      router.replace(`${pathname}?domainId=${encodeURIComponent(created.id)}`);
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        setApiError({ message: err.message, requestId: err.requestId });
      } else {
        setApiError({ message: "Could not register domain. Please retry." });
      }
    } finally {
      setSubmitting(false);
    }
  }

  const steps = [
    { number: 1, label: "Add domain" },
    { number: 2, label: "Verify & consent" },
    { number: 3, label: "Ready to scan" },
  ];

  return (
    <div className="flex flex-col gap-6" data-testid="add-domain-form">
      <nav aria-label="Onboarding progress">
        <ol className="grid gap-3 sm:grid-cols-3">
          {steps.map((step) => {
            const done = activeStep > step.number;
            const current = activeStep === step.number;
            return (
              <li
                key={step.number}
                aria-current={current ? "step" : undefined}
                className={`flex items-center gap-3 rounded-lg border px-4 py-3 text-sm ${
                  current
                    ? "border-accent/60 bg-surface-2 text-text"
                    : done
                      ? "border-success/40 bg-surface-1 text-text"
                      : "border-border bg-surface-1 text-text-muted"
                }`}
              >
                <span
                  className={`flex size-7 shrink-0 items-center justify-center rounded-full text-xs font-semibold tabular-nums ${
                    done
                      ? "bg-success/20 text-success"
                      : current
                        ? "bg-secondary text-text"
                        : "bg-surface-2 text-text-muted"
                  }`}
                >
                  {done ? (
                    <CheckCircle2 aria-hidden="true" className="size-4" />
                  ) : (
                    step.number
                  )}
                </span>
                <span className="font-medium">{step.label}</span>
              </li>
            );
          })}
        </ol>
      </nav>

      {activeStep === 1 ? (
        <div className="grid gap-6 lg:grid-cols-3">
          <form
            onSubmit={handleCreateDomain}
            className="flex flex-col gap-5 rounded-lg border border-border bg-surface-1 p-6 lg:col-span-2"
            noValidate
          >
            <div>
              <h2 className="text-lg font-semibold text-text">
                1. Register target domain
              </h2>
              <p className="mt-1 text-sm text-text-muted">
                Enter the hostname of an application you own or are authorized to test.
              </p>
            </div>

            {domainLimitReached && usage ? (
              <Alert variant="warning" title="Workspace domain limit reached">
                Your workspace is using {usage.domains_used} of {usage.domains_limit}{" "}
                beta domains. Remove an existing domain on the{" "}
                <Link href="/domains" className="text-accent underline underline-offset-4">
                  Domains page
                </Link>{" "}
                to register a new one.
              </Alert>
            ) : null}

            <div className="flex flex-col gap-1.5">
              <label htmlFor="domain-name-input" className="text-sm font-medium text-text">
                Domain name
              </label>
              <input
                id="domain-name-input"
                data-testid="domain-name-input"
                type="text"
                value={rawName}
                onChange={(event) => {
                  setRawName(event.target.value);
                  if (fieldError) setFieldError(null);
                }}
                placeholder="staging.example.com"
                disabled={submitting || domainLimitReached}
                aria-invalid={fieldError ? "true" : "false"}
                aria-describedby="domain-name-help domain-name-error"
                className="min-h-11 rounded-md border border-border-strong bg-bg px-3 font-mono text-sm text-text placeholder:text-text-muted"
              />
              <p id="domain-name-help" className="text-xs text-text-muted">
                {normalizedPreview
                  ? `Normalized host: ${normalizedPreview}`
                  : "Protocols and paths are stripped automatically (e.g. https://app.example.com/login -> app.example.com)."}
              </p>
              {fieldError ? (
                <p id="domain-name-error" role="alert" className="text-xs text-critical">
                  {fieldError}
                </p>
              ) : null}
            </div>

            <fieldset className="flex flex-col gap-3">
              <legend className="text-sm font-medium text-text">Environment</legend>
              <div className="grid gap-3 sm:grid-cols-2">
                <label
                  className={`flex cursor-pointer flex-col gap-1.5 rounded-lg border p-4 transition-colors ${
                    environment === "staging"
                      ? "border-accent/70 bg-surface-2"
                      : "border-border bg-bg hover:border-border-strong"
                  }`}
                >
                  <span className="flex items-center gap-2 text-sm font-semibold text-text">
                    <input
                      type="radio"
                      name="environment"
                      value="staging"
                      checked={environment === "staging"}
                      onChange={() => setEnvironment("staging")}
                      data-testid="env-staging"
                      className="accent-accent"
                    />
                    <FlaskConical aria-hidden="true" className="size-4 text-accent" />
                    Staging (Recommended)
                  </span>
                  <span className="text-xs text-text-muted">
                    Supports Safe Mode and non-destructive Deep Mode (up to 10 req/s, 600
                    requests) without touching production.
                  </span>
                </label>

                <label
                  className={`flex cursor-pointer flex-col gap-1.5 rounded-lg border p-4 transition-colors ${
                    environment === "production"
                      ? "border-info/70 bg-surface-2"
                      : "border-border bg-bg hover:border-border-strong"
                  }`}
                >
                  <span className="flex items-center gap-2 text-sm font-semibold text-text">
                    <input
                      type="radio"
                      name="environment"
                      value="production"
                      checked={environment === "production"}
                      onChange={() => setEnvironment("production")}
                      data-testid="env-production"
                      className="accent-accent"
                    />
                    <ShieldCheck aria-hidden="true" className="size-4 text-info" />
                    Production
                  </span>
                  <span className="text-xs text-text-muted">
                    Locked to Safe Mode only (non-mutating GET/HEAD/OPTIONS, &lt;= 2 req/s).
                    Deep Mode is disabled.
                  </span>
                </label>
              </div>
            </fieldset>

            {apiError ? (
              <Alert variant="critical" title="Could not add domain" role="alert">
                <p>{apiError.message}</p>
                {apiError.requestId ? (
                  <p className="mt-1 font-mono text-xs">
                    Request ID: {apiError.requestId}
                  </p>
                ) : null}
              </Alert>
            ) : null}

            <div className="flex flex-wrap items-center gap-3">
              <Button
                type="submit"
                disabled={submitting || domainLimitReached}
                aria-busy={submitting}
                data-testid="submit-add-domain"
              >
                {submitting ? (
                  <>
                    <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                    Registering domain…
                  </>
                ) : (
                  <>
                    Continue to verification
                    <ArrowRight aria-hidden="true" className="size-4" />
                  </>
                )}
              </Button>
              <ButtonLink href="/domains" variant="ghost">
                Cancel
              </ButtonLink>
            </div>
          </form>

          <aside className="flex flex-col gap-3 rounded-lg border border-border bg-surface-1 p-6">
            <h2 className="text-base font-semibold text-text">
              What Mirsad will and will not do
            </h2>
            <div className="text-xs text-text-muted">
              <p className="font-semibold text-text">Mirsad will:</p>
              <ul className="mt-1.5 list-disc space-y-1 pl-4">
                <li>Verify domain ownership before scanning.</li>
                <li>Enforce exact host matching and block private/internal IPs.</li>
                <li>Sanitize tokens, cookies, and PII before storage.</li>
                <li>Publish a Coverage Receipt showing tested and skipped endpoints.</li>
              </ul>
            </div>
            <div className="border-t border-border pt-3 text-xs text-text-muted">
              <p className="font-semibold text-text">Mirsad will never:</p>
              <ul className="mt-1.5 list-disc space-y-1 pl-4">
                <li>Run destructive SQL (DROP, DELETE, UPDATE, ALTER, TRUNCATE).</li>
                <li>Run DoS/stress floods, brute-force logins, or DB dumps.</li>
                <li>Scan third-party redirects or store raw HTTP traffic.</li>
              </ul>
            </div>
          </aside>
        </div>
      ) : null}

      {activeStep >= 2 && domain && verification ? (
        <div className="flex flex-col gap-6">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-surface-1 px-5 py-4">
            <div className="flex flex-wrap items-center gap-3">
              <span className="font-mono text-base font-semibold text-text">
                {domain.name}
              </span>
              <EnvironmentBadge environment={domain.environment} />
            </div>
            <Link
              href={`/domains/${domain.id}`}
              className="text-sm text-accent underline-offset-4 hover:underline"
            >
              Open domain control room
            </Link>
          </div>

          <DomainVerificationPanel
            verification={verification}
            onVerified={(result) => {
              setDomain((prev) =>
                prev
                  ? {
                      ...prev,
                      verification_status: result.verification_status,
                      verified_at: result.verified_at,
                      verification_method: result.method,
                    }
                  : prev,
              );
              router.refresh();
            }}
          />

          <DomainConsentCard
            domainId={domain.id}
            domainName={domain.name}
            environment={domain.environment}
            consentRecorded={domain.consent_recorded}
            consentVersion={domain.consent_version}
            consentAt={domain.consent_at}
            onConsentRecorded={(consent) => {
              setDomain((prev) =>
                prev
                  ? {
                      ...prev,
                      consent_required: false,
                      consent_recorded: true,
                      consent_version: consent.consent_version,
                      consent_at: consent.consent_at,
                    }
                  : prev,
              );
              router.refresh();
            }}
          />

          {activeStep === 3 ? (
            <section
              aria-labelledby="onboarding-ready-heading"
              className="flex flex-col gap-4 rounded-lg border border-success/45 bg-surface-1 p-6"
              data-testid="onboarding-ready"
            >
              <div className="flex items-start gap-3">
                <CheckCircle2 aria-hidden="true" className="mt-0.5 size-5 text-success" />
                <div>
                  <h2 id="onboarding-ready-heading" className="text-lg font-semibold text-text">
                    Domain verified and authorized
                  </h2>
                  <p className="mt-1 text-sm text-text-muted">
                    {domain.name} is ready for{" "}
                    {domain.environment === "production"
                      ? "Safe Mode scanning"
                      : "Safe or Deep Mode scanning"}
                    .
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap gap-3">
                <ButtonLink
                  href={`/domains/${domain.id}?action=scan`}
                  data-testid="go-launch-scan"
                >
                  Continue to scan launch
                  <ArrowRight aria-hidden="true" className="size-4" />
                </ButtonLink>
                {mode === "onboarding" ? (
                  <ButtonLink href="/dashboard" variant="secondary">
                    Go to dashboard
                  </ButtonLink>
                ) : null}
              </div>
            </section>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
