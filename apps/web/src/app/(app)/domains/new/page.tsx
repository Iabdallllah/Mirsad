import { redirect } from "next/navigation";
import { getServerApiClient } from "@/lib/api/server";
import { isApiClientError } from "@/lib/api/client";
import type { DomainOut, UsageOut, VerificationDetailOut } from "@/lib/api/types";
import { PageHeader } from "@/components/ui/page-header";
import { ErrorState } from "@/components/ui/error-state";
import { DomainOnboardingFlow } from "@/components/domains/domain-onboarding-flow";

export const metadata = { title: "Add domain" };
export const dynamic = "force-dynamic";

type NewDomainPageProps = {
  searchParams: Promise<{ domainId?: string }>;
};

export default async function NewDomainPage({ searchParams }: NewDomainPageProps) {
  const { domainId } = await searchParams;
  const { api, userId } = await getServerApiClient();
  if (!userId) redirect("/sign-in");

  let usage: UsageOut | null = null;
  let initialDomain: DomainOut | null = null;
  let initialVerification: VerificationDetailOut | null = null;
  let loadError: { message: string; requestId?: string } | null = null;

  try {
    const me = await api.getMe();
    usage = me.usage;

    if (domainId) {
      const [domainRes, verificationRes] = await Promise.all([
        api.getDomain(domainId),
        api.getDomainVerification(domainId),
      ]);
      initialDomain = domainRes;
      initialVerification = verificationRes;
    }
  } catch (err) {
    if (isApiClientError(err) && (err.status === 404 || err.status === 422)) {
      initialDomain = null;
      initialVerification = null;
    } else if (isApiClientError(err)) {
      loadError = { message: err.message, requestId: err.requestId };
    } else {
      loadError = { message: "Could not initialize domain onboarding." };
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Add domain"
        subtitle="Register a staging or production domain, verify ownership, and record Rules of Engagement consent."
      />

      {loadError ? (
        <ErrorState
          title="Could not load domain onboarding"
          message={loadError.message}
          requestId={loadError.requestId}
          retryHref="/domains/new"
        />
      ) : (
        <DomainOnboardingFlow
          initialDomain={initialDomain}
          initialVerification={initialVerification}
          usage={usage}
          mode="new-domain"
        />
      )}
    </div>
  );
}
