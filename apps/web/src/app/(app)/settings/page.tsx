import { redirect } from "next/navigation";
import { getServerApiClient } from "@/lib/api/server";
import { isApiClientError } from "@/lib/api/client";
import type {
  DomainOut,
  GitHubInstallationListOut,
  GitHubInstallUrlOut,
  MeOut,
} from "@/lib/api/types";
import { ErrorState } from "@/components/ui/error-state";
import { PageHeader } from "@/components/ui/page-header";
import { SettingsView, type SettingsTab } from "@/components/settings/settings-view";

export const metadata = { title: "Settings" };
export const dynamic = "force-dynamic";

const VALID_TABS = new Set<SettingsTab>([
  "profile",
  "github",
  "notifications",
  "workspace",
  "danger",
]);

type SettingsPageProps = {
  searchParams: Promise<{
    tab?: string;
    installation_id?: string;
    setup_action?: string;
    state?: string;
    code?: string;
  }>;
};

export default async function SettingsPage({ searchParams }: SettingsPageProps) {
  const params = await searchParams;
  const { api, userId } = await getServerApiClient();
  if (!userId) redirect("/sign-in");

  let me: MeOut | null = null;
  let installations: GitHubInstallationListOut = {
    app_configured: false,
    app_slug: null,
    items: [],
  };
  let installUrl: GitHubInstallUrlOut = {
    configured: false,
    app_slug: null,
    install_url: null,
  };
  let domains: DomainOut[] = [];
  let loadError: { message: string; requestId?: string } | null = null;

  try {
    const [meRes, instRes, urlRes, domRes] = await Promise.all([
      api.getMe(),
      api.listGitHubInstallations(),
      api.getGitHubInstallUrl(),
      api.listDomains(),
    ]);
    me = meRes;
    installations = instRes;
    installUrl = urlRes;
    domains = domRes.items;
  } catch (err) {
    if (isApiClientError(err)) {
      loadError = { message: err.message, requestId: err.requestId };
    } else {
      loadError = { message: "Could not load workspace settings from the API." };
    }
  }

  const parsedInstId = params.installation_id
    ? Number.parseInt(params.installation_id, 10)
    : NaN;
  const callbackInstallationId =
    Number.isFinite(parsedInstId) && parsedInstId > 0 ? parsedInstId : null;

  const initialTab: SettingsTab =
    params.tab && VALID_TABS.has(params.tab as SettingsTab)
      ? (params.tab as SettingsTab)
      : callbackInstallationId
        ? "github"
        : "profile";

  if (loadError || !me) {
    return (
      <div className="flex flex-col gap-6">
        <PageHeader
          title="Settings"
          subtitle="Profile, GitHub App integration, notifications, workspace, and danger zone."
        />
        <ErrorState
          title="Settings could not load"
          message={loadError?.message ?? "Unable to fetch workspace settings."}
          requestId={loadError?.requestId}
          retryHref="/settings"
        />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Settings"
        subtitle="Profile, GitHub App integration, notifications, workspace, and danger zone."
      />
      <SettingsView
        initialMe={me}
        initialInstallations={installations}
        initialInstallUrl={installUrl}
        initialDomains={domains}
        initialTab={initialTab}
        callbackParams={
          callbackInstallationId
            ? {
                installationId: callbackInstallationId,
                setupAction: params.setup_action ?? null,
                state: params.state ?? null,
                code: params.code ?? null,
              }
            : undefined
        }
      />
    </div>
  );
}
