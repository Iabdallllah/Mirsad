import { redirect } from "next/navigation";
import { getServerApiClient } from "@/lib/api/server";
import { isApiClientError } from "@/lib/api/client";
import type { DomainOut, UsageOut, VerificationDetailOut } from "@/lib/api/types";
import { PageHeader } from "@/components/ui/page-header";
import { ErrorState } from "@/components/ui/error-state";
import { DomainOnboardingFlow } from "@/components/domains/domain-onboarding-flow";

export const metadata = { title: "Onboarding" };
export const dynamic = "force-dynamic";

type OnboardingPageProps = {
  searchParams: Promise<{ domainId?: string }>;
};

export default async function OnboardingPage({ searchParams }: OnboardingPageProps) {
  const { domainId } = await searchParams;
  const { api, userId } = await getServerApiClient();
  if (!userId) redirect("/sign-in");

  let usage: UsageOut | null = null;
  let initialDomain: DomainOut | null = null;
  let initialVerification: VerificationDetailOut | null = null;
  let loadError: { message: string; requestId?: string } | null = null;

  try {
    const [me, domainsRes] = await Promise.all([api.getMe(), api.listDomains()]);
    usage = me.usage;

    const resumeId = domainId ?? domainsRes.items[0]?.id ?? null;
    if (resumeId) {
      const [domainRes, verificationRes] = await Promise.all([
        api.getDomain(resumeId),
        api.getDomainVerification(resumeId),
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
      loadError = { message: "Could not load workspace onboarding state." };
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Workspace onboarding"
        subtitle="Add your target domain, verify ownership, accept Rules of Engagement, and run your first scan."
      />

      {loadError ? (
        <ErrorState
          title="Onboarding could not load"
          message={loadError.message}
          requestId={loadError.requestId}
          retryHref="/onboarding"
        />
      ) : (
        <DomainOnboardingFlow
          initialDomain={initialDomain}
          initialVerification={initialVerification}
          usage={usage}
          mode="onboarding"
        />
      )}
    </div>
  );
}
