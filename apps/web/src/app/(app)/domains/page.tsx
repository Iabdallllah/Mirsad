import { Globe } from "lucide-react";
import { redirect } from "next/navigation";
import { getServerApiClient } from "@/lib/api/server";
import { isApiClientError } from "@/lib/api/client";
import type { DomainOut, UsageOut } from "@/lib/api/types";
import { domainQuotaLabel } from "@/lib/quota";
import { PageHeader } from "@/components/ui/page-header";
import { EmptyState } from "@/components/ui/empty-state";
import { ErrorState } from "@/components/ui/error-state";
import { ButtonLink } from "@/components/ui/button";
import { DomainsListView } from "@/components/domains/domains-list-view";

export const metadata = { title: "Domains" };
export const dynamic = "force-dynamic";

export default async function DomainsPage() {
  const { api, userId } = await getServerApiClient();
  if (!userId) redirect("/sign-in");

  let domains: DomainOut[] = [];
  let usage: UsageOut | null = null;
  let loadError: { message: string; requestId?: string } | null = null;

  try {
    const [domainsRes, meRes] = await Promise.all([api.listDomains(), api.getMe()]);
    domains = domainsRes.items;
    usage = meRes.usage;
  } catch (err) {
    if (isApiClientError(err)) {
      loadError = { message: err.message, requestId: err.requestId };
    } else {
      loadError = { message: "Could not load workspace domains from the API." };
    }
  }

  const limit = usage?.domains_limit ?? 2;
  const limitReached = domains.length >= limit;

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Domains"
        subtitle={domainQuotaLabel(domains.length, limit)}
        actions={
          <ButtonLink
            href="/domains/new"
            data-testid="add-domain"
            aria-disabled={limitReached}
            title={
              limitReached
                ? `Beta workspace limit (${limit} domains) reached`
                : "Register a domain"
            }
            className={limitReached ? "pointer-events-none opacity-50" : undefined}
          >
            Add domain
          </ButtonLink>
        }
      />

      {loadError ? (
        <ErrorState
          title="Domains could not load"
          message={loadError.message}
          requestId={loadError.requestId}
          retryHref="/domains"
        />
      ) : domains.length === 0 ? (
        <EmptyState
          icon={Globe}
          title="Add your first domain"
          description="Beta workspaces can register two domains (for example, staging and production of the same project). Ownership and consent must be recorded before any scan runs."
          action={
            <ButtonLink href="/domains/new" data-testid="add-domain-empty">
              Add domain
            </ButtonLink>
          }
        />
      ) : (
        <DomainsListView domains={domains} />
      )}
    </div>
  );
}
