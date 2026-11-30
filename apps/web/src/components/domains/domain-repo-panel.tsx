"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { GitBranch, Link2, Loader2, Unlink } from "lucide-react";
import { browserApiClient, isApiClientError } from "@/lib/api/client";
import type { DomainOut, RepoConnectionOut } from "@/lib/api/types";
import { Alert } from "@/components/ui/alert";
import { RepoConnectionBadge } from "@/components/ui/badges";
import { Button, ButtonLink } from "@/components/ui/button";
import { GitHubIcon } from "@/components/ui/github-icon";

type DomainRepoPanelProps = {
  domain: DomainOut;
  repos: RepoConnectionOut[];
  onUpdated?: (domain: DomainOut) => void;
};

/**
 * Domain repository linking control (design.md §6.6, plan.md §10.2).
 * Enforces ownership verification before linking and fails honestly when no
 * GitHub App repository is connected.
 */
export function DomainRepoPanel({ domain, repos, onUpdated }: DomainRepoPanelProps) {
  const router = useRouter();
  const connectedRepos = repos.filter((repo) => repo.status === "connected");
  const [selectedRepoId, setSelectedRepoId] = useState<string>(
    () => domain.repo_connection?.id ?? connectedRepos[0]?.id ?? "",
  );
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<{ message: string; requestId?: string } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const isVerified = domain.verification_status === "verified";
  const linked = domain.repo_connection;

  async function handleLink(event: React.FormEvent) {
    event.preventDefault();
    if (!selectedRepoId || saving || !isVerified) return;

    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await browserApiClient.linkDomainRepo(domain.id, {
        repo_connection_id: selectedRepoId,
      });
      setNotice(
        `Linked ${updated.repo_connection?.repo_full_name ?? "repository"} to ${domain.name}.`,
      );
      onUpdated?.(updated);
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        setError({ message: err.message, requestId: err.requestId });
      } else {
        setError({ message: "Could not link repository. Please retry." });
      }
    } finally {
      setSaving(false);
    }
  }

  async function handleUnlink() {
    if (saving) return;
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      await browserApiClient.unlinkDomainRepo(domain.id);
      const updated: DomainOut = { ...domain, repo_connection: null };
      setNotice(`Disconnected repository from ${domain.name}. Domain reverted to scan-only mode.`);
      onUpdated?.(updated);
      router.refresh();
    } catch (err) {
      if (isApiClientError(err)) {
        setError({ message: err.message, requestId: err.requestId });
      } else {
        setError({ message: "Could not disconnect repository. Please retry." });
      }
    } finally {
      setSaving(false);
    }
  }

  return (
    <section
      data-testid="domain-repo-panel"
      className="flex flex-col gap-5 rounded-lg border border-border bg-surface-1 p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-text">GitHub repository</h2>
          <p className="mt-1 text-sm text-text-muted">
            Link a repository from your connected GitHub App to enable Grey Box scans and
            automated PR tracking for <span className="font-mono text-text">{domain.name}</span>.
          </p>
        </div>
        {linked ? <RepoConnectionBadge status={linked.status} /> : null}
      </div>

      {!isVerified ? (
        <Alert variant="warning" title="Domain verification required">
          Verify ownership of <span className="font-mono">{domain.name}</span> before linking
          a GitHub repository. Black-box scan-only mode remains available once verified.
        </Alert>
      ) : null}

      {notice ? (
        <Alert variant="info" title="Repository updated">
          {notice}
        </Alert>
      ) : null}

      {error ? (
        <Alert variant="critical" title="Repository update failed" role="alert">
          <p>{error.message}</p>
          {error.requestId ? (
            <p className="mt-1 font-mono text-xs">Request ID: {error.requestId}</p>
          ) : null}
        </Alert>
      ) : null}

      {linked ? (
        <div
          data-testid="linked-repo-card"
          className="flex flex-col gap-4 rounded-md border border-border bg-bg p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-col gap-1">
              <span className="inline-flex items-center gap-2 font-mono text-sm font-semibold text-text">
                <GitHubIcon className="size-4 text-text-muted" />
                {linked.repo_full_name}
              </span>
              <span className="inline-flex items-center gap-1.5 text-xs text-text-muted">
                <GitBranch aria-hidden="true" className="size-3.5" />
                Default branch:{" "}
                <code className="font-mono text-text">{linked.default_branch ?? "main"}</code>
              </span>
            </div>
            <RepoConnectionBadge status={linked.status} />
          </div>

          {linked.status === "disconnected" ? (
            <Alert variant="warning" title="GitHub connection paused">
              The linked GitHub App installation is disconnected or suspended. Reconnect it in{" "}
              <ButtonLink href="/settings?tab=github" variant="ghost" className="px-1 py-0 text-xs">
                Settings
              </ButtonLink>{" "}
              or unlink this repository to run Black Box scans.
            </Alert>
          ) : (
            <p className="text-xs text-text-muted">
              Push webhooks on <code className="font-mono text-text">{linked.default_branch ?? "main"}</code>{" "}
              can trigger Grey Box scans within your workspace quota. Mirsad never pushes to{" "}
              <code className="font-mono text-text">main</code> or auto-merges pull requests.
            </p>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <Button
              type="button"
              variant="destructive"
              disabled={saving}
              aria-busy={saving}
              data-testid="unlink-repo-submit"
              onClick={handleUnlink}
            >
              {saving ? (
                <>
                  <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                  Disconnecting…
                </>
              ) : (
                <>
                  <Unlink aria-hidden="true" className="size-4" />
                  Disconnect repository
                </>
              )}
            </Button>
          </div>
        </div>
      ) : connectedRepos.length > 0 ? (
        <form onSubmit={handleLink} className="flex flex-col gap-4">
          <div className="flex flex-col gap-1.5">
            <label htmlFor="domain-repo-select" className="text-sm font-medium text-text">
              Select repository
            </label>
            <select
              id="domain-repo-select"
              data-testid="domain-repo-select"
              value={selectedRepoId}
              onChange={(event) => setSelectedRepoId(event.target.value)}
              disabled={!isVerified || saving}
              aria-describedby="domain-repo-help"
              className="min-h-11 rounded-md border border-border-strong bg-bg px-3 text-sm text-text disabled:opacity-50"
            >
              {connectedRepos.map((repo) => (
                <option key={repo.id} value={repo.id}>
                  {repo.repo_full_name} ({repo.default_branch ?? "main"})
                </option>
              ))}
            </select>
            <p id="domain-repo-help" className="text-xs text-text-muted">
              Only repositories authorized through your workspace&apos;s GitHub App installation are
              listed.
            </p>
          </div>

          <div>
            <Button
              type="submit"
              disabled={!isVerified || !selectedRepoId || saving}
              aria-busy={saving}
              data-testid="link-repo-submit"
            >
              {saving ? (
                <>
                  <Loader2 aria-hidden="true" className="size-4 animate-spin" />
                  Linking repository…
                </>
              ) : (
                <>
                  <Link2 aria-hidden="true" className="size-4" />
                  Link repository
                </>
              )}
            </Button>
          </div>
        </form>
      ) : (
        <div
          data-testid="domain-repo-empty"
          className="flex flex-col gap-3 rounded-md border border-border bg-bg p-5"
        >
          <div className="flex items-center gap-2 text-sm font-semibold text-text">
            <GitHubIcon className="size-4 text-text-muted" />
            No GitHub repositories connected yet
          </div>
          <p className="text-xs text-text-muted">
            Connect the Mirsad GitHub App in Settings to select a repository for Grey Box
            scanning. Scan-only (Black Box) mode continues to work without code access.
          </p>
          <div>
            <ButtonLink href="/settings?tab=github" variant="secondary">
              Manage GitHub App in Settings
            </ButtonLink>
          </div>
        </div>
      )}
    </section>
  );
}
