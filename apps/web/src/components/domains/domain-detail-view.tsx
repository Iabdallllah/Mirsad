"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowLeft, CheckCircle2, Clock, ShieldAlert } from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type {
  DomainOut,
  FindingOut,
  RepoConnectionOut,
  ScanOut,
  UsageOut,
  VerificationDetailOut,
} from "@/lib/api/types";
import { checkScanPreconditions, formatLocalTimestamp } from "@/lib/domains";
import { Alert } from "@/components/ui/alert";
import { ConfirmByTyping } from "@/components/ui/confirm-by-typing";
import {
  ConsentBadge,
  EnvironmentBadge,
  FindingStatusPill,
  PolicyModeBadge,
  ScanStatusPill,
  SeverityBadge,
  VerificationBadge,
} from "@/components/ui/badges";
import { DomainAuthConfigForm } from "@/components/domains/domain-auth-config-form";
import {
  DomainConsentCard,
  DomainConsentModal,
} from "@/components/domains/domain-consent-panel";
import { DomainRepoPanel } from "@/components/domains/domain-repo-panel";
import { DomainVerificationPanel } from "@/components/domains/domain-verification-panel";
import { ScanLaunchPanel } from "@/components/scans/scan-launch-panel";

type TabId =
  | "overview"
  | "verification"
  | "scans"
  | "issues"
  | "auth-config"
  | "repo"
  | "danger";

type DomainDetailViewProps = {
  initialDomain: DomainOut;
  initialVerification: VerificationDetailOut;
  initialScans: ScanOut[];
  initialFindings: FindingOut[];
  initialRepos?: RepoConnectionOut[];
  usage: UsageOut | null;
  initialTab?: TabId;
  scanSection?: React.ReactNode;
};

export function DomainDetailView({
  initialDomain,
  initialVerification,
  initialScans,
  initialFindings,
  initialRepos = [],
  usage,
  initialTab = "overview",
  scanSection,
}: DomainDetailViewProps) {
  const router = useRouter();
  const [domain, setDomain] = useState<DomainOut>(initialDomain);
  const [tab, setTab] = useState<TabId>(initialTab);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const gate = checkScanPreconditions(domain, usage);

  const tabs: { id: TabId; label: string }[] = [
    { id: "overview", label: "Overview" },
    { id: "verification", label: "Verification & Consent" },
    { id: "scans", label: `Scans (${initialScans.length})` },
    { id: "issues", label: `Issues (${initialFindings.length})` },
    { id: "auth-config", label: "Auth config" },
    { id: "repo", label: "Repo" },
    { id: "danger", label: "Danger zone" },
  ];

  async function handleDeleteDomain() {
    setDeleteError(null);
    try {
      await browserApiClient.deleteDomain(domain.id);
      router.push("/domains");
      router.refresh();
    } catch (err) {
      const msg = isApiClientError(err)
        ? `${err.message} (Request ID: ${err.requestId})`
        : "Could not delete domain.";
      setDeleteError(msg);
      throw err;
    }
  }

  return (
    <div className="flex flex-col gap-6" data-testid="domain-detail">
      <div>
        <Link
          href="/domains"
          className="inline-flex items-center gap-1.5 text-xs text-text-muted hover:text-text"
        >
          <ArrowLeft aria-hidden="true" className="size-3.5" />
          Back to domains
        </Link>
      </div>

      <header className="flex flex-col gap-4 border-b border-border pb-6 sm:flex-row sm:items-start sm:justify-between">
        <div className="flex flex-col gap-2">
          <h1 className="font-mono text-2xl font-semibold tracking-tight text-text sm:text-3xl">
            {domain.name}
          </h1>
          <div className="flex flex-wrap items-center gap-2">
            <EnvironmentBadge environment={domain.environment} />
            <VerificationBadge status={domain.verification_status} />
            <ConsentBadge recorded={domain.consent_recorded} />
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {!domain.consent_recorded ? (
            <DomainConsentModal
              domainId={domain.id}
              domainName={domain.name}
              environment={domain.environment}
              consentRecorded={domain.consent_recorded}
              consentVersion={domain.consent_version}
              consentAt={domain.consent_at}
              onConsentRecorded={(consent) => {
                setDomain((prev) => ({
                  ...prev,
                  consent_required: false,
                  consent_recorded: true,
                  consent_version: consent.consent_version,
                  consent_at: consent.consent_at,
                }));
                router.refresh();
              }}
            />
          ) : null}
        </div>
      </header>

      <div
        role="tablist"
        aria-label="Domain sections"
        className="flex gap-2 overflow-x-auto border-b border-border pb-2"
      >
        {tabs.map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            id={`domain-tab-${item.id}`}
            aria-selected={tab === item.id}
            aria-controls={`domain-panel-${item.id}`}
            onClick={() => setTab(item.id)}
            className={`min-h-11 shrink-0 rounded-md px-4 text-sm font-medium transition-colors ${
              tab === item.id
                ? "border border-accent/60 bg-surface-2 text-text"
                : "border border-transparent text-text-muted hover:bg-surface-1 hover:text-text"
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      {tab === "overview" ? (
        <div
          role="tabpanel"
          id="domain-panel-overview"
          aria-labelledby="domain-tab-overview"
          className="flex flex-col gap-6"
        >
          {!gate.allowed ? (
            <Alert variant="warning" title="Scanning gated until requirements are met">
              <p>{gate.reason}</p>
              <div className="mt-3 flex flex-wrap gap-2">
                {gate.code === "unverified" ? (
                  <button
                    type="button"
                    onClick={() => setTab("verification")}
                    className="inline-flex min-h-10 items-center rounded-md border border-border-strong bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-1"
                  >
                    Open verification instructions
                  </button>
                ) : null}
                {gate.code === "consent_required" ? (
                  <DomainConsentModal
                    domainId={domain.id}
                    domainName={domain.name}
                    environment={domain.environment}
                    consentRecorded={domain.consent_recorded}
                    consentVersion={domain.consent_version}
                    consentAt={domain.consent_at}
                    onConsentRecorded={(consent) => {
                      setDomain((prev) => ({
                        ...prev,
                        consent_required: false,
                        consent_recorded: true,
                        consent_version: consent.consent_version,
                        consent_at: consent.consent_at,
                      }));
                      router.refresh();
                    }}
                  />
                ) : null}
              </div>
            </Alert>
          ) : null}

          {scanSection ?? <ScanLaunchPanel domain={domain} usage={usage} />}

          <div className="grid gap-4 md:grid-cols-2">
            <section className="rounded-lg border border-border bg-surface-1 p-5">
              <h2 className="text-sm font-semibold text-text">Verification & consent</h2>
              <ul className="mt-3 flex flex-col gap-2 text-xs text-text-muted">
                <li className="flex items-center gap-2">
                  {domain.verification_status === "verified" ? (
                    <CheckCircle2 aria-hidden="true" className="size-4 text-success" />
                  ) : (
                    <Clock aria-hidden="true" className="size-4 text-warning" />
                  )}
                  <span>
                    Ownership:{" "}
                    <strong className="text-text">{domain.verification_status}</strong>
                    {domain.verified_at
                      ? ` (${formatLocalTimestamp(domain.verified_at)})`
                      : ""}
                  </span>
                </li>
                <li className="flex items-center gap-2">
                  {domain.consent_recorded ? (
                    <CheckCircle2 aria-hidden="true" className="size-4 text-success" />
                  ) : (
                    <Clock aria-hidden="true" className="size-4 text-warning" />
                  )}
                  <span>
                    Rules of Engagement:{" "}
                    <strong className="text-text">
                      {domain.consent_recorded
                        ? `Accepted (${domain.consent_version})`
                        : "Required"}
                    </strong>
                  </span>
                </li>
              </ul>
            </section>

            <section className="rounded-lg border border-border bg-surface-1 p-5">
              <h2 className="text-sm font-semibold text-text">Scan environment policy</h2>
              <p className="mt-2 text-xs text-text-muted">
                {domain.environment === "production"
                  ? "Production domains are locked to Safe Mode: non-mutating GET/HEAD/OPTIONS requests only, <= 2 req/s, up to 300 requests."
                  : "Staging domains permit Safe Mode or non-destructive Deep Mode: up to 10 req/s and 600 requests."}
              </p>
              <p className="mt-2 text-xs text-text-muted">
                Auth credentials:{" "}
                <strong className="text-text">
                  {domain.auth_config?.configured
                    ? `Configured (${domain.auth_config.type === "cookie" ? "Cookie" : "Bearer"})`
                    : "Not configured"}
                </strong>
              </p>
              <p className="mt-2 text-xs text-text-muted">
                GitHub repository:{" "}
                <strong className="font-mono text-text">
                  {domain.repo_connection
                    ? `${domain.repo_connection.repo_full_name} (${domain.repo_connection.status})`
                    : "Not linked (Black Box only)"}
                </strong>
              </p>
              <div className="mt-3">
                <button
                  type="button"
                  onClick={() => setTab("repo")}
                  className="text-xs font-medium text-accent underline-offset-4 hover:underline"
                >
                  {domain.repo_connection ? "Manage repository link" : "Link GitHub repository"}
                </button>
              </div>
            </section>
          </div>
        </div>
      ) : null}

      {tab === "verification" ? (
        <div
          role="tabpanel"
          id="domain-panel-verification"
          aria-labelledby="domain-tab-verification"
          className="flex flex-col gap-6"
        >
          <DomainVerificationPanel
            verification={initialVerification}
            onVerified={(result) => {
              setDomain((prev) => ({
                ...prev,
                verification_status: result.verification_status,
                verified_at: result.verified_at,
                verification_method: result.method,
              }));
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
              setDomain((prev) => ({
                ...prev,
                consent_required: false,
                consent_recorded: true,
                consent_version: consent.consent_version,
                consent_at: consent.consent_at,
              }));
              router.refresh();
            }}
          />
        </div>
      ) : null}

      {tab === "scans" ? (
        <div
          role="tabpanel"
          id="domain-panel-scans"
          aria-labelledby="domain-tab-scans"
          className="flex flex-col gap-4"
        >
          {initialScans.length === 0 ? (
            <div className="rounded-lg border border-border bg-surface-1 p-6 text-sm text-text-muted">
              No scans recorded for {domain.name} yet.
            </div>
          ) : (
            <ul className="flex flex-col gap-3">
              {initialScans.map((scan) => (
                <li
                  key={scan.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-surface-1 p-4"
                >
                  <div className="flex flex-wrap items-center gap-2.5">
                    <ScanStatusPill status={scan.status} />
                    <PolicyModeBadge policyMode={scan.policy_mode} />
                    <span className="text-xs text-text-muted capitalize">
                      {scan.trigger}
                    </span>
                    <span className="text-xs text-text-muted tabular-nums">
                      {formatLocalTimestamp(scan.created_at)}
                    </span>
                  </div>
                  <Link
                    href={`/pentests/${scan.id}`}
                    className="text-sm font-medium text-accent underline-offset-4 hover:underline"
                  >
                    View scan & receipt
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </div>
      ) : null}

      {tab === "issues" ? (
        <div
          role="tabpanel"
          id="domain-panel-issues"
          aria-labelledby="domain-tab-issues"
          className="flex flex-col gap-4"
        >
          {initialFindings.length === 0 ? (
            <div className="rounded-lg border border-border bg-surface-1 p-6 text-sm text-text-muted">
              No issues recorded for {domain.name} yet.
            </div>
          ) : (
            <ul className="flex flex-col gap-3">
              {initialFindings.map((finding) => (
                <li
                  key={finding.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-surface-1 p-4"
                >
                  <div className="flex flex-wrap items-center gap-2.5">
                    <SeverityBadge severity={finding.severity} />
                    <FindingStatusPill status={finding.status} />
                    <span className="text-sm font-medium text-text">{finding.title}</span>
                    {finding.endpoint_path ? (
                      <code className="font-mono text-xs text-text-muted">
                        {finding.http_method ?? "GET"} {finding.endpoint_path}
                      </code>
                    ) : null}
                  </div>
                  <Link
                    href={`/issues/${finding.id}`}
                    className="text-sm font-medium text-accent underline-offset-4 hover:underline"
                  >
                    Inspect evidence
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </div>
      ) : null}

      {tab === "auth-config" ? (
        <div
          role="tabpanel"
          id="domain-panel-auth-config"
          aria-labelledby="domain-tab-auth-config"
        >
          <DomainAuthConfigForm
            domainId={domain.id}
            domainName={domain.name}
            environment={domain.environment}
            initialSummary={domain.auth_config}
            onUpdated={(summary) => {
              setDomain((prev) => ({ ...prev, auth_config: summary }));
              router.refresh();
            }}
          />
        </div>
      ) : null}

      {tab === "repo" ? (
        <div
          role="tabpanel"
          id="domain-panel-repo"
          aria-labelledby="domain-tab-repo"
        >
          <DomainRepoPanel
            domain={domain}
            repos={initialRepos}
            onUpdated={(updated) => {
              setDomain(updated);
              router.refresh();
            }}
          />
        </div>
      ) : null}

      {tab === "danger" ? (
        <div
          role="tabpanel"
          id="domain-panel-danger"
          aria-labelledby="domain-tab-danger"
          className="flex flex-col gap-4 rounded-lg border border-critical/45 bg-surface-1 p-6"
        >
          <div className="flex items-start gap-3">
            <ShieldAlert aria-hidden="true" className="mt-0.5 size-5 shrink-0 text-critical" />
            <div>
              <h2 className="text-lg font-semibold text-text">Delete domain</h2>
              <p className="mt-1 text-sm text-text-muted">
                Deleting <span className="font-mono text-text">{domain.name}</span>{" "}
                immediately cancels active scans and removes findings, sanitized evidence,
                verification attempts, and encrypted auth credentials. Minimal proof remains
                in the immutable audit log.
              </p>
            </div>
          </div>
          <div>
            <ConfirmByTyping
              triggerLabel="Delete domain"
              triggerTestId="delete-domain-detail"
              title={`Delete ${domain.name}?`}
              description="This action cannot be undone. Type the exact domain name below to permanently delete this domain and all of its findings and scan artifacts."
              expectedValue={domain.name}
              confirmLabel="Permanently delete domain"
              onConfirm={handleDeleteDomain}
              errorMessage={deleteError}
            />
          </div>
        </div>
      ) : null}
    </div>
  );
}
