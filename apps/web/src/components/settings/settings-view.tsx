"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Bell,
  GitBranch,
  Loader2,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  User,
} from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type {
  DomainOut,
  GitHubInstallationListOut,
  GitHubInstallUrlOut,
  MeOut,
} from "@/lib/api/types";
import { formatLocalTimestamp } from "@/lib/domains";
import { Alert } from "@/components/ui/alert";
import {
  InstallationStatusBadge,
  RepoConnectionBadge,
} from "@/components/ui/badges";
import { Button, ButtonLink } from "@/components/ui/button";
import { ConfirmByTyping } from "@/components/ui/confirm-by-typing";
import { GitHubIcon } from "@/components/ui/github-icon";
import { SignOutButton } from "@/components/shell/sign-out-button";

export type SettingsTab =
  | "profile"
  | "github"
  | "notifications"
  | "workspace"
  | "danger";

type SettingsCallbackParams = {
  installationId?: number | null;
  setupAction?: string | null;
  state?: string | null;
  code?: string | null;
};

type SettingsViewProps = {
  initialMe: MeOut;
  initialInstallations: GitHubInstallationListOut;
  initialInstallUrl: GitHubInstallUrlOut;
  initialDomains: DomainOut[];
  initialTab: SettingsTab;
  callbackParams?: SettingsCallbackParams;
};

const TABS: { id: SettingsTab; label: string }[] = [
  { id: "profile", label: "Profile" },
  { id: "github", label: "GitHub" },
  { id: "notifications", label: "Notifications" },
  { id: "workspace", label: "Workspace" },
  { id: "danger", label: "Danger zone" },
];

const LEAST_PRIVILEGE_PERMS: { scope: string; level: string; purpose: string }[] = [
  {
    scope: "Contents",
    level: "Read & Write",
    purpose: "Read target routes and open fix branches (never pushes to main).",
  },
  {
    scope: "Pull requests",
    level: "Read & Write",
    purpose: "Open reviewable fix PRs (never auto-merges).",
  },
  {
    scope: "Metadata",
    level: "Read",
    purpose: "Identify linked repository default branch and installation state.",
  },
  {
    scope: "Deployments",
    level: "Read",
    purpose: "Trigger focused re-verification after deployment_status succeeds.",
  },
  {
    scope: "Checks",
    level: "Read",
    purpose: "Mirror CI check status for Mirsad-authored PRs.",
  },
];

export function SettingsView({
  initialMe,
  initialInstallations,
  initialInstallUrl,
  initialDomains,
  initialTab,
  callbackParams,
}: SettingsViewProps) {
  const router = useRouter();
  const [tab, setTab] = useState<SettingsTab>(initialTab);
  const [me, setMe] = useState<MeOut>(initialMe);
  const [installationsState, setInstallationsState] =
    useState<GitHubInstallationListOut>(initialInstallations);
  const [domains, setDomains] = useState<DomainOut[]>(initialDomains);

  // GitHub connect / sync / disconnect state
  const callbackHandledRef = useRef(false);
  const [connectingCallback, setConnectingCallback] = useState(false);
  const [syncingId, setSyncingId] = useState<string | null>(null);
  const [githubNotice, setGithubNotice] = useState<string | null>(null);
  const [githubError, setGithubError] = useState<{
    message: string;
    requestId?: string;
  } | null>(null);
  const [disconnectError, setDisconnectError] = useState<string | null>(null);

  // Workspace rename state
  const [workspaceName, setWorkspaceName] = useState(initialMe.workspace.name);
  const [savingWorkspace, setSavingWorkspace] = useState(false);
  const [workspaceNotice, setWorkspaceNotice] = useState<string | null>(null);
  const [workspaceError, setWorkspaceError] = useState<{
    message: string;
    requestId?: string;
  } | null>(null);

  // Danger zone domain delete state
  const [deleteDomainError, setDeleteDomainError] = useState<string | null>(null);

  const activeInstallations = installationsState.items.filter(
    (inst) => inst.status !== "disconnected",
  );
  const domainById = new Map(domains.map((d) => [d.id, d]));

  useEffect(() => {
    const instId = callbackParams?.installationId;
    if (!instId || callbackHandledRef.current) return;
    callbackHandledRef.current = true;

    const alreadyConnected = installationsState.items.some(
      (item) => item.installation_id === instId && item.status !== "disconnected",
    );
    if (alreadyConnected) {
      router.replace("/settings?tab=github");
      return;
    }

    async function completeCallback() {
      setConnectingCallback(true);
      setGithubError(null);
      setGithubNotice(null);
      try {
        const connected = await browserApiClient.connectGitHubInstallation({
          installation_id: instId!,
          state: callbackParams?.state ?? undefined,
          setup_action: callbackParams?.setupAction ?? undefined,
          code: callbackParams?.code ?? undefined,
        });
        setInstallationsState((prev) => ({
          ...prev,
          items: [
            connected,
            ...prev.items.filter((existing) => existing.id !== connected.id),
          ],
        }));
        setGithubNotice(
          `Connected GitHub installation for ${connected.account_login} (${connected.connected_repos_count} repositories synced).`,
        );
        router.replace("/settings?tab=github");
        router.refresh();
      } catch (err) {
        if (isApiClientError(err)) {
          setGithubError({ message: err.message, requestId: err.requestId });
        } else {
          setGithubError({ message: "Could not finish connecting GitHub App." });
        }
      } finally {
        setConnectingCallback(false);
      }
    }

    void completeCallback();
  }, [callbackParams, installationsState.items, router]);

  function selectTab(nextTab: SettingsTab) {
    setTab(nextTab);
    router.replace(`/settings?tab=${nextTab}`);
  }

  async function handleSyncInstallation(installationRecordId: string) {
    if (syncingId) return;
    setSyncingId(installationRecordId);
    setGithubError(null);
    setGithubNotice(null);
    try {
      const updated = await browserApiClient.syncGitHubInstallation(installationRecordId);
      setInstallationsState((prev) => ({
        ...prev,
        items: prev.items.map((item) => (item.id === updated.id ? updated : item)),
      }));
      setGithubNotice(
        `Synced ${updated.connected_repos_count} repositories for ${updated.account_login}.`,
      );
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        setGithubError({ message: err.message, requestId: err.requestId });
      } else {
        setGithubError({ message: "Could not sync repositories from GitHub." });
      }
    } finally {
      setSyncingId(null);
    }
  }

  async function handleDisconnectInstallation(installationRecordId: string) {
    setDisconnectError(null);
    setGithubError(null);
    setGithubNotice(null);
    try {
      await browserApiClient.disconnectGitHubInstallation(installationRecordId);
      setInstallationsState((prev) => ({
        ...prev,
        items: prev.items.map((item) =>
          item.id === installationRecordId
            ? {
                ...item,
                status: "disconnected",
                connected_repos_count: 0,
                repos: item.repos.map((repo) => ({
                  ...repo,
                  status: "disconnected",
                  linked_domain_ids: [],
                })),
              }
            : item,
        ),
      }));
      setDomains((prev) =>
        prev.map((dom) =>
          dom.repo_connection
            ? {
                ...dom,
                repo_connection: null,
              }
            : dom,
        ),
      );
      setGithubNotice(
        "GitHub installation disconnected. Repository links were removed and automated PR actions are paused.",
      );
      router.refresh();
    } catch (err) {
      const msg = isApiClientError(err)
        ? `${err.message} (Request ID: ${err.requestId})`
        : "Could not disconnect GitHub installation.";
      setDisconnectError(msg);
      throw err;
    }
  }

  async function handleWorkspaceRename(event: React.FormEvent) {
    event.preventDefault();
    const cleaned = workspaceName.trim();
    if (!cleaned) {
      setWorkspaceError({ message: "Workspace name cannot be blank." });
      return;
    }
    setSavingWorkspace(true);
    setWorkspaceError(null);
    setWorkspaceNotice(null);
    try {
      const updated = await browserApiClient.updateWorkspace({ name: cleaned });
      setMe((prev) => ({ ...prev, workspace: updated }));
      setWorkspaceName(updated.name);
      setWorkspaceNotice("Workspace name updated.");
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        setWorkspaceError({ message: err.message, requestId: err.requestId });
      } else {
        setWorkspaceError({ message: "Could not update workspace name." });
      }
    } finally {
      setSavingWorkspace(false);
    }
  }

  async function handleDeleteDomain(domainId: string) {
    setDeleteDomainError(null);
    try {
      await browserApiClient.deleteDomain(domainId);
      setDomains((prev) => prev.filter((item) => item.id !== domainId));
      router.refresh();
    } catch (err) {
      const msg = isApiClientError(err)
        ? `${err.message} (Request ID: ${err.requestId})`
        : "Could not delete domain.";
      setDeleteDomainError(msg);
      throw err;
    }
  }

  return (
    <div className="flex flex-col gap-6" data-testid="settings-view">
      <div
        role="tablist"
        aria-label="Settings sections"
        className="flex gap-2 overflow-x-auto border-b border-border pb-2"
      >
        {TABS.map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            id={`settings-tab-${item.id}`}
            data-testid={`settings-tab-${item.id}`}
            aria-selected={tab === item.id}
            aria-controls={`settings-panel-${item.id}`}
            onClick={() => selectTab(item.id)}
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

      {tab === "profile" ? (
        <section
          role="tabpanel"
          id="settings-panel-profile"
          aria-labelledby="settings-tab-profile"
          data-testid="settings-panel-profile"
          className="grid gap-6 lg:grid-cols-2"
        >
          <div className="flex flex-col gap-4 rounded-lg border border-border bg-surface-1 p-6">
            <div className="flex items-center gap-2 text-text">
              <User aria-hidden="true" className="size-4 text-accent" />
              <h2 className="text-lg font-semibold">GitHub identity</h2>
            </div>

            <dl className="grid gap-4 text-sm">
              <div>
                <dt className="text-xs uppercase tracking-wide text-text-muted">
                  GitHub handle
                </dt>
                <dd className="mt-1 font-mono text-text">
                  {me.user.github_username ? `@${me.user.github_username}` : me.user.id}
                </dd>
              </div>
              <div>
                <dt className="text-xs uppercase tracking-wide text-text-muted">
                  Email (read-only from GitHub)
                </dt>
                <dd className="mt-1 text-text">
                  {me.user.email ?? "No verified email exposed by GitHub"}
                </dd>
              </div>
              <div>
                <dt className="text-xs uppercase tracking-wide text-text-muted">
                  Authentication method
                </dt>
                <dd className="mt-1 text-text-muted">
                  GitHub OAuth only. Mirsad never creates or stores passwords.
                </dd>
              </div>
            </dl>
          </div>

          <div className="flex flex-col justify-between gap-4 rounded-lg border border-border bg-surface-1 p-6">
            <div>
              <h2 className="text-lg font-semibold text-text">Session</h2>
              <p className="mt-1 text-sm text-text-muted">
                Signing out ends your browser session and clears local auth cookies.
              </p>
            </div>
            <div className="max-w-xs">
              <SignOutButton />
            </div>
          </div>
        </section>
      ) : null}

      {tab === "github" ? (
        <section
          role="tabpanel"
          id="settings-panel-github"
          aria-labelledby="settings-tab-github"
          data-testid="settings-panel-github"
          className="flex flex-col gap-6"
        >
          {connectingCallback ? (
            <Alert variant="info" title="Finalizing GitHub App connection">
              <span className="inline-flex items-center gap-2">
                <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                Verifying installation and syncing authorized repositories…
              </span>
            </Alert>
          ) : null}

          {githubNotice ? (
            <Alert variant="info" title="GitHub App updated">
              {githubNotice}
            </Alert>
          ) : null}

          {githubError ? (
            <Alert variant="critical" title="GitHub App error" role="alert">
              <p>{githubError.message}</p>
              {githubError.requestId ? (
                <p className="mt-1 font-mono text-xs">Request ID: {githubError.requestId}</p>
              ) : null}
            </Alert>
          ) : null}

          {activeInstallations.length === 0 ? (
            <div
              data-testid="github-disconnected-state"
              className="flex flex-col gap-5 rounded-lg border border-border bg-surface-1 p-6"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex items-start gap-3">
                  <GitHubIcon className="mt-0.5 size-5 shrink-0 text-text-muted" />
                  <div>
                    <h2 className="text-lg font-semibold text-text">
                      No GitHub App installation connected
                    </h2>
                    <p className="mt-1 text-sm text-text-muted">
                      Install the Mirsad GitHub App with least-privilege permissions to enable
                      Grey Box scanning and webhook tracking. Scan-only (Black Box) mode
                      continues to work without repository access.
                    </p>
                  </div>
                </div>
                <InstallationStatusBadge status="disconnected" />
              </div>

              {initialInstallUrl.configured && initialInstallUrl.install_url ? (
                <div>
                  <a
                    href={initialInstallUrl.install_url}
                    data-testid="connect-github-app"
                    className="inline-flex min-h-11 items-center justify-center gap-2 rounded-md bg-secondary px-4 text-sm font-medium text-text transition-colors hover:bg-secondary/90"
                  >
                    <GitHubIcon className="size-4" />
                    Connect GitHub App
                  </a>
                </div>
              ) : (
                <Alert variant="info" title="GitHub App credentials not configured on server">
                  This deployment does not have GitHub App server credentials configured yet (
                  <code className="font-mono text-xs">GITHUB_APP_ID</code>,{" "}
                  <code className="font-mono text-xs">GITHUB_APP_SLUG</code>,{" "}
                  <code className="font-mono text-xs">GITHUB_APP_PRIVATE_KEY</code>). Black Box
                  domain verification and scanning remain fully operational.
                </Alert>
              )}
            </div>
          ) : (
            <div className="flex flex-col gap-5">
              {activeInstallations.map((inst) => (
                <article
                  key={inst.id}
                  data-testid={`github-installation-${inst.installation_id}`}
                  className="flex flex-col gap-5 rounded-lg border border-border bg-surface-1 p-6"
                >
                  <div className="flex flex-wrap items-start justify-between gap-4 border-b border-border pb-4">
                    <div className="flex flex-col gap-1.5">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <GitHubIcon className="size-5 text-text" />
                        <h2 className="font-mono text-lg font-semibold text-text">
                          {inst.account_login}
                        </h2>
                        <InstallationStatusBadge status={inst.status} />
                        <span className="rounded-full border border-border bg-surface-2 px-2.5 py-0.5 text-xs text-text-muted">
                          {inst.account_type}
                        </span>
                      </div>
                      <p className="text-xs text-text-muted tabular-nums">
                        Installation #{inst.installation_id} · Repository scope:{" "}
                        <strong className="text-text">{inst.repository_selection}</strong> ·
                        Last synced: {formatLocalTimestamp(inst.last_synced_at)}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        type="button"
                        variant="secondary"
                        disabled={syncingId === inst.id || inst.status === "disconnected"}
                        aria-busy={syncingId === inst.id}
                        data-testid={`sync-installation-${inst.id}`}
                        onClick={() => handleSyncInstallation(inst.id)}
                      >
                        <RefreshCw
                          aria-hidden="true"
                          className={`size-4 ${syncingId === inst.id ? "animate-spin" : ""}`}
                        />
                        Sync repositories
                      </Button>
                      <ConfirmByTyping
                        triggerLabel="Disconnect GitHub"
                        triggerTestId={`disconnect-installation-${inst.id}`}
                        title={`Disconnect ${inst.account_login}?`}
                        description="Disconnecting removes repository links from your workspace domains, clears installation access, and pauses automated PRs. Existing PRs remain on GitHub and historical scan data stays readable."
                        expectedValue={inst.account_login}
                        confirmLabel="Disconnect installation"
                        onConfirm={() => handleDisconnectInstallation(inst.id)}
                        errorMessage={disconnectError}
                      />
                    </div>
                  </div>

                  {Object.keys(inst.permissions).length > 0 ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-medium text-text-muted">
                        Granted permissions:
                      </span>
                      {Object.entries(inst.permissions).map(([scope, level]) => (
                        <span
                          key={scope}
                          className="rounded-full border border-border bg-bg px-2.5 py-0.5 font-mono text-xs text-text-muted"
                        >
                          {scope}: {level}
                        </span>
                      ))}
                    </div>
                  ) : null}

                  <div className="flex flex-col gap-3">
                    <h3 className="text-sm font-semibold text-text">
                      Authorized repositories ({inst.repos.length})
                    </h3>
                    {inst.repos.length === 0 ? (
                      <p className="rounded-md border border-border bg-bg p-4 text-xs text-text-muted">
                        No repositories are currently accessible under this installation. Update
                        repository selection on GitHub and click Sync repositories.
                      </p>
                    ) : (
                      <ul className="flex flex-col gap-2.5">
                        {inst.repos.map((repo) => (
                          <li
                            key={repo.id}
                            data-testid={`repo-row-${repo.repo_id}`}
                            className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-bg px-4 py-3"
                          >
                            <div className="flex flex-col gap-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-sm font-medium text-text">
                                  {repo.repo_full_name}
                                </span>
                                <span className="inline-flex items-center gap-1 rounded-full border border-border bg-surface-2 px-2 py-0.5 text-[11px] text-text-muted">
                                  <Lock aria-hidden="true" className="size-3" />
                                  {repo.is_private ? "Private" : "Public"}
                                </span>
                                <RepoConnectionBadge status={repo.status} />
                              </div>
                              <div className="flex flex-wrap items-center gap-3 text-xs text-text-muted">
                                <span className="inline-flex items-center gap-1">
                                  <GitBranch aria-hidden="true" className="size-3.5" />
                                  {repo.default_branch ?? "main"}
                                </span>
                                {(repo.linked_domain_ids ?? []).length > 0 ? (
                                  <span>
                                    Linked domains:{" "}
                                    {(repo.linked_domain_ids ?? []).map((domId, idx) => {
                                      const dom = domainById.get(domId);
                                      return (
                                        <span key={domId}>
                                          {idx > 0 ? ", " : ""}
                                          <Link
                                            href={`/domains/${domId}?tab=repo`}
                                            className="font-mono text-accent underline-offset-4 hover:underline"
                                          >
                                            {dom?.name ?? domId}
                                          </Link>
                                        </span>
                                      );
                                    })}
                                  </span>
                                ) : (
                                  <span>Not linked to a domain yet</span>
                                )}
                              </div>
                            </div>

                            {domains.length > 0 ? (
                              <ButtonLink
                                href={`/domains/${domains[0].id}?tab=repo`}
                                variant="secondary"
                                className="px-3 text-xs"
                              >
                                Configure domain link
                              </ButtonLink>
                            ) : (
                              <ButtonLink
                                href="/domains/new"
                                variant="secondary"
                                className="px-3 text-xs"
                              >
                                Add domain to link
                              </ButtonLink>
                            )}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </article>
              ))}
            </div>
          )}

          <div className="rounded-lg border border-border bg-surface-1 p-6">
            <h3 className="text-sm font-semibold text-text">
              Least-privilege GitHub App permissions
            </h3>
            <p className="mt-1 text-xs text-text-muted">
              Installation tokens are minted on demand in memory and never stored in the database.
            </p>
            <dl className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {LEAST_PRIVILEGE_PERMS.map((perm) => (
                <div
                  key={perm.scope}
                  className="rounded-md border border-border bg-bg p-3 text-xs"
                >
                  <dt className="font-semibold text-text">
                    {perm.scope} · <span className="font-mono text-accent">{perm.level}</span>
                  </dt>
                  <dd className="mt-1 text-text-muted">{perm.purpose}</dd>
                </div>
              ))}
            </dl>
          </div>
        </section>
      ) : null}

      {tab === "notifications" ? (
        <section
          role="tabpanel"
          id="settings-panel-notifications"
          aria-labelledby="settings-tab-notifications"
          data-testid="settings-panel-notifications"
          className="flex flex-col gap-4 rounded-lg border border-border bg-surface-1 p-6"
        >
          <div className="flex items-center gap-2 text-text">
            <Bell aria-hidden="true" className="size-4 text-accent" />
            <h2 className="text-lg font-semibold">Alerts & notifications</h2>
          </div>
          <p className="text-sm text-text-muted">
            Mirsad records workspace security notifications (critical/high findings, scan
            completion or WAF blocks, and GitHub App disconnection notices) without including raw
            secrets, cookies, or exploit payloads.
          </p>
          <Alert variant="info" title="Alert channels">
            In-app workspace notifications are active. Outbound Resend email and Android FCM push
            delivery settings become configurable once notification channel credentials are enabled
            on your deployment.
          </Alert>
        </section>
      ) : null}

      {tab === "workspace" ? (
        <section
          role="tabpanel"
          id="settings-panel-workspace"
          aria-labelledby="settings-tab-workspace"
          data-testid="settings-panel-workspace"
          className="flex flex-col gap-6"
        >
          <form
            onSubmit={handleWorkspaceRename}
            className="flex flex-col gap-4 rounded-lg border border-border bg-surface-1 p-6"
          >
            <h2 className="text-lg font-semibold text-text">Workspace details</h2>
            <div className="flex max-w-md flex-col gap-1.5">
              <label htmlFor="workspace-name-input" className="text-sm font-medium text-text">
                Workspace name
              </label>
              <input
                id="workspace-name-input"
                data-testid="workspace-name-input"
                type="text"
                maxLength={120}
                value={workspaceName}
                onChange={(event) => setWorkspaceName(event.target.value)}
                disabled={savingWorkspace}
                className="min-h-11 rounded-md border border-border-strong bg-bg px-3 text-sm text-text"
              />
            </div>

            {workspaceNotice ? (
              <Alert variant="info" title="Saved">
                {workspaceNotice}
              </Alert>
            ) : null}

            {workspaceError ? (
              <Alert variant="critical" title="Could not rename workspace" role="alert">
                <p>{workspaceError.message}</p>
                {workspaceError.requestId ? (
                  <p className="mt-1 font-mono text-xs">Request ID: {workspaceError.requestId}</p>
                ) : null}
              </Alert>
            ) : null}

            <div>
              <Button
                type="submit"
                disabled={savingWorkspace}
                aria-busy={savingWorkspace}
                data-testid="save-workspace-name"
              >
                {savingWorkspace ? "Saving…" : "Save workspace name"}
              </Button>
            </div>
          </form>

          <div className="grid gap-6 md:grid-cols-2">
            <div className="flex flex-col gap-3 rounded-lg border border-border bg-surface-1 p-6">
              <div className="flex items-center gap-2 text-text">
                <ShieldCheck aria-hidden="true" className="size-4 text-accent" />
                <h3 className="text-base font-semibold">Beta plan & usage</h3>
              </div>
              <dl className="grid gap-3 text-sm tabular-nums">
                <div className="flex items-center justify-between border-b border-border pb-2">
                  <dt className="text-text-muted">Plan tier</dt>
                  <dd className="font-medium capitalize text-text">{me.workspace.plan}</dd>
                </div>
                <div className="flex items-center justify-between border-b border-border pb-2">
                  <dt className="text-text-muted">Registered domains</dt>
                  <dd className="font-medium text-text">
                    {me.usage.domains_used} / {me.usage.domains_limit}
                  </dd>
                </div>
                <div className="flex items-center justify-between border-b border-border pb-2">
                  <dt className="text-text-muted">Monthly scans</dt>
                  <dd className="font-medium text-text">
                    {me.usage.scans_used} / {me.usage.scans_per_month}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-text-muted">Quota resets</dt>
                  <dd className="text-text">{formatLocalTimestamp(me.usage.period_end)}</dd>
                </div>
              </dl>
            </div>

            <div className="flex flex-col gap-3 rounded-lg border border-border bg-surface-1 p-6">
              <h3 className="text-base font-semibold text-text">
                Audit & data retention policy
              </h3>
              <ul className="list-disc space-y-1.5 pl-4 text-xs text-text-muted">
                <li>
                  <strong className="text-text">Scan events:</strong> retained 14 days; raw HTTP
                  traffic is never stored.
                </li>
                <li>
                  <strong className="text-text">Findings & PDFs:</strong> retained 90 days (or the
                  last 10 scans per domain in Beta).
                </li>
                <li>
                  <strong className="text-text">Webhook deliveries:</strong> deduplication metadata
                  retained 7 days.
                </li>
                <li>
                  <strong className="text-text">Audit logs:</strong> append-only immutable trail
                  retained 12 months.
                </li>
              </ul>
            </div>
          </div>
        </section>
      ) : null}

      {tab === "danger" ? (
        <section
          role="tabpanel"
          id="settings-panel-danger"
          aria-labelledby="settings-tab-danger"
          data-testid="settings-panel-danger"
          className="flex flex-col gap-6"
        >
          <div className="flex flex-col gap-4 rounded-lg border border-critical/45 bg-surface-1 p-6">
            <div className="flex items-start gap-3">
              <ShieldAlert aria-hidden="true" className="mt-0.5 size-5 shrink-0 text-critical" />
              <div>
                <h2 className="text-lg font-semibold text-text">Disconnect GitHub App</h2>
                <p className="mt-1 text-sm text-text-muted">
                  Revokes installation tokens, removes repository links from domains, and pauses
                  Blue Agent PR creation. Historical scan data remains readable.
                </p>
              </div>
            </div>
            {activeInstallations.length === 0 ? (
              <p className="text-xs text-text-muted">No active GitHub installations connected.</p>
            ) : (
              <div className="flex flex-wrap gap-3">
                {activeInstallations.map((inst) => (
                  <ConfirmByTyping
                    key={inst.id}
                    triggerLabel={`Disconnect ${inst.account_login}`}
                    triggerTestId={`danger-disconnect-${inst.id}`}
                    title={`Disconnect ${inst.account_login}?`}
                    description="All repository links from this installation will be removed immediately."
                    expectedValue={inst.account_login}
                    confirmLabel="Disconnect installation"
                    onConfirm={() => handleDisconnectInstallation(inst.id)}
                    errorMessage={disconnectError}
                  />
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-col gap-4 rounded-lg border border-critical/45 bg-surface-1 p-6">
            <div>
              <h2 className="text-lg font-semibold text-text">Delete registered domains</h2>
              <p className="mt-1 text-sm text-text-muted">
                Stops running scans immediately and deletes domain findings, evidence, test
                credentials, and reports. Minimal legal proof stays in the immutable audit log.
              </p>
            </div>
            {domains.length === 0 ? (
              <p className="text-xs text-text-muted">No domains registered in this workspace.</p>
            ) : (
              <ul className="flex flex-col gap-3">
                {domains.map((dom) => (
                  <li
                    key={dom.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-bg px-4 py-3"
                  >
                    <span className="font-mono text-sm text-text">{dom.name}</span>
                    <ConfirmByTyping
                      triggerLabel="Delete domain"
                      triggerTestId={`settings-delete-domain-${dom.id}`}
                      title={`Delete ${dom.name}?`}
                      description="Type the exact domain name to permanently delete this target and all associated findings and credentials."
                      expectedValue={dom.name}
                      confirmLabel="Permanently delete domain"
                      onConfirm={() => handleDeleteDomain(dom.id)}
                      errorMessage={deleteDomainError}
                    />
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="flex flex-col gap-2 rounded-lg border border-border bg-surface-1 p-6">
            <h2 className="text-base font-semibold text-text">Workspace deletion</h2>
            <p className="text-xs text-text-muted">
              Full workspace GDPR erasure with immutable audit-log anonymization is part of Phase 4
              hardening. You can immediately delete all registered domains and disconnect GitHub
              above.
            </p>
          </div>
        </section>
      ) : null}
    </div>
  );
}
