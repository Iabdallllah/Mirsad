"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowRight, Globe, KeyRound } from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type { DomainOut } from "@/lib/api/types";
import { formatLocalTimestamp } from "@/lib/domains";
import { ButtonLink } from "@/components/ui/button";
import { ConfirmByTyping } from "@/components/ui/confirm-by-typing";
import {
  ConsentBadge,
  EnvironmentBadge,
  VerificationBadge,
} from "@/components/ui/badges";

type DomainsListViewProps = {
  domains: DomainOut[];
};

export function DomainsListView({ domains }: DomainsListViewProps) {
  const router = useRouter();
  const [deleteError, setDeleteError] = useState<string | null>(null);

  async function handleDelete(domainId: string) {
    setDeleteError(null);
    try {
      await browserApiClient.deleteDomain(domainId);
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
    <div className="flex flex-col gap-4">
      {/* Desktop table (design.md §6.4, §9.1) */}
      <div className="hidden overflow-x-auto rounded-lg border border-border md:block">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">Registered workspace domains</caption>
          <thead className="bg-surface-2 text-xs uppercase tracking-wide text-text-muted">
            <tr>
              <th scope="col" className="px-4 py-3 font-medium">
                Domain
              </th>
              <th scope="col" className="px-4 py-3 font-medium">
                Environment
              </th>
              <th scope="col" className="px-4 py-3 font-medium">
                Verification
              </th>
              <th scope="col" className="px-4 py-3 font-medium">
                Consent
              </th>
              <th scope="col" className="px-4 py-3 font-medium">
                Auth config
              </th>
              <th scope="col" className="px-4 py-3 font-medium">
                Repository
              </th>
              <th scope="col" className="px-4 py-3 font-medium">
                Next scan
              </th>
              <th scope="col" className="px-4 py-3 text-right font-medium">
                Actions
              </th>
            </tr>
          </thead>
          <tbody>
            {domains.map((domain) => (
              <tr
                key={domain.id}
                data-testid="domain-row"
                className="border-t border-border bg-surface-1 transition-colors hover:bg-surface-2/60"
              >
                <td className="px-4 py-3.5">
                  <Link
                    href={`/domains/${domain.id}`}
                    className="inline-flex items-center gap-2 font-mono text-xs font-semibold text-accent underline-offset-4 hover:underline"
                  >
                    <Globe aria-hidden="true" className="size-3.5 shrink-0" />
                    {domain.name}
                  </Link>
                </td>
                <td className="px-4 py-3.5">
                  <EnvironmentBadge environment={domain.environment} />
                </td>
                <td className="px-4 py-3.5">
                  <VerificationBadge status={domain.verification_status} />
                </td>
                <td className="px-4 py-3.5">
                  <ConsentBadge recorded={domain.consent_recorded} />
                </td>
                <td className="px-4 py-3.5 text-xs text-text-muted">
                  {domain.auth_config?.configured ? (
                    <span className="inline-flex items-center gap-1.5 text-text">
                      <KeyRound aria-hidden="true" className="size-3.5 text-accent" />
                      {domain.auth_config.type === "cookie" ? "Cookie" : "Bearer"}
                    </span>
                  ) : (
                    "None"
                  )}
                </td>
                <td className="px-4 py-3.5 text-xs text-text-muted">
                  {domain.repo_connection ? (
                    <Link
                      href={`/domains/${domain.id}?tab=repo`}
                      className="font-mono text-text underline-offset-4 hover:text-accent hover:underline"
                    >
                      {domain.repo_connection.repo_full_name}
                    </Link>
                  ) : (
                    "Scan-only"
                  )}
                </td>
                <td className="px-4 py-3.5 text-xs text-text-muted tabular-nums">
                  {domain.next_scan_at
                    ? formatLocalTimestamp(domain.next_scan_at)
                    : "Not scheduled"}
                </td>
                <td className="px-4 py-3.5 text-right">
                  <div className="inline-flex items-center justify-end gap-2">
                    <ButtonLink
                      href={`/domains/${domain.id}`}
                      variant="secondary"
                      className="px-3 text-xs"
                    >
                      Manage
                      <ArrowRight aria-hidden="true" className="size-3.5" />
                    </ButtonLink>
                    <ConfirmByTyping
                      triggerLabel="Delete"
                      triggerTestId={`delete-domain-${domain.id}`}
                      title={`Delete ${domain.name}?`}
                      description="Active scans for this domain stop immediately. Findings, sanitized evidence, verification attempts, and encrypted auth credentials are permanently deleted. Minimal legal proof remains in the immutable audit log."
                      expectedValue={domain.name}
                      confirmLabel="Delete domain"
                      onConfirm={() => handleDelete(domain.id)}
                      errorMessage={deleteError}
                    />
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Mobile stacked cards (< 768px, no horizontal page scroll) */}
      <ul className="flex flex-col gap-3 md:hidden">
        {domains.map((domain) => (
          <li
            key={domain.id}
            data-testid="domain-card"
            className="flex flex-col gap-3 rounded-lg border border-border bg-surface-1 p-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Link
                href={`/domains/${domain.id}`}
                className="font-mono text-sm font-semibold text-accent underline-offset-4 hover:underline"
              >
                {domain.name}
              </Link>
              <EnvironmentBadge environment={domain.environment} />
            </div>

            <div className="flex flex-wrap gap-2">
              <VerificationBadge status={domain.verification_status} />
              <ConsentBadge recorded={domain.consent_recorded} />
            </div>

            <p className="text-xs text-text-muted">
              Auth credentials:{" "}
              {domain.auth_config?.configured
                ? `Configured (${domain.auth_config.type === "cookie" ? "Cookie" : "Bearer"})`
                : "Not configured"}
            </p>
            <p className="text-xs text-text-muted">
              Repository:{" "}
              <span className="font-mono text-text">
                {domain.repo_connection
                  ? domain.repo_connection.repo_full_name
                  : "Scan-only (not linked)"}
              </span>
            </p>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <ButtonLink href={`/domains/${domain.id}`} variant="secondary">
                Manage domain
              </ButtonLink>
              <ConfirmByTyping
                triggerLabel="Delete"
                title={`Delete ${domain.name}?`}
                description="Active scans stop immediately and domain findings, evidence, and credentials are permanently removed."
                expectedValue={domain.name}
                confirmLabel="Delete domain"
                onConfirm={() => handleDelete(domain.id)}
                errorMessage={deleteError}
              />
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}
