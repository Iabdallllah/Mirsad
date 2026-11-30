import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: vi.fn(),
    replace: vi.fn(),
    refresh: vi.fn(),
  }),
}));

vi.mock("@/lib/supabase/client", () => ({
  createClient: () => ({
    auth: { signOut: vi.fn() },
  }),
}));

import { SettingsView } from "@/components/settings/settings-view";
import type {
  DomainOut,
  GitHubInstallationListOut,
  GitHubInstallUrlOut,
  MeOut,
} from "@/lib/api/types";

const ME: MeOut = {
  user: {
    id: "user-1",
    email: "alice@example.com",
    github_username: "alice-sec",
    avatar_url: null,
  },
  workspace: {
    id: "ws-1",
    name: "Alice's workspace",
    plan: "beta",
    role: "owner",
    suspended_at: null,
  },
  usage: {
    domains_used: 1,
    domains_limit: 2,
    scans_used: 2,
    scans_per_month: 5,
    period_start: "2026-11-01T00:00:00Z",
    period_end: "2026-12-01T00:00:00Z",
  },
};

const DOMAIN: DomainOut = {
  id: "dom-1",
  name: "staging.example.com",
  environment: "staging",
  verification_status: "verified",
  verified_at: "2026-11-29T10:00:00Z",
  verification_method: "dns_txt",
  verification: null,
  consent_required: false,
  consent_recorded: true,
  consent_version: "2026-11-v1",
  consent_at: "2026-11-29T10:05:00Z",
  next_scan_at: null,
  auth_config: { configured: false },
  repo_connection: null,
  created_at: "2026-11-29T09:50:00Z",
  updated_at: "2026-11-29T10:05:00Z",
};

describe("SettingsView", () => {
  it("renders honest disconnected GitHub state with install link when configured", () => {
    const html = renderToStaticMarkup(
      <SettingsView
        initialMe={ME}
        initialInstallations={{ app_configured: true, app_slug: "mirsad-app", items: [] }}
        initialInstallUrl={{
          configured: true,
          app_slug: "mirsad-app",
          install_url: "https://github.com/apps/mirsad-app/installations/new?state=v1.abc",
        }}
        initialDomains={[DOMAIN]}
        initialTab="github"
      />,
    );

    expect(html).toContain("data-testid=\"github-disconnected-state\"");
    expect(html).toContain("data-testid=\"connect-github-app\"");
    expect(html).toContain("Least-privilege GitHub App permissions");
    expect(html).not.toContain("type=\"password\"");
  });

  it("renders honest unconfigured GitHub state without broken install link", () => {
    const html = renderToStaticMarkup(
      <SettingsView
        initialMe={ME}
        initialInstallations={{ app_configured: false, app_slug: null, items: [] }}
        initialInstallUrl={{ configured: false, app_slug: null, install_url: null }}
        initialDomains={[DOMAIN]}
        initialTab="github"
      />,
    );

    expect(html).toContain("GitHub App credentials not configured on server");
    expect(html).not.toContain("data-testid=\"connect-github-app\"");
  });

  it("renders connected installation, synced repos, permissions, and workspace retention", () => {
    const installations: GitHubInstallationListOut = {
      app_configured: true,
      app_slug: "mirsad-app",
      items: [
        {
          id: "gi-1",
          installation_id: 9001,
          account_id: 42,
          account_login: "acme-org",
          account_type: "Organization",
          repository_selection: "selected",
          permissions: { contents: "write", pull_requests: "write", metadata: "read" },
          status: "connected",
          connected_repos_count: 1,
          repos: [
            {
              id: "rc-1",
              github_installation_id: "gi-1",
              installation_id: 9001,
              repo_id: 5001,
              repo_full_name: "acme-org/api",
              default_branch: "main",
              is_private: true,
              status: "connected",
              linked_domain_ids: ["dom-1"],
              created_at: "2026-11-29T10:00:00Z",
              updated_at: "2026-11-29T10:00:00Z",
            },
          ],
          last_synced_at: "2026-11-29T10:05:00Z",
          suspended_at: null,
          disconnected_at: null,
          created_at: "2026-11-29T10:00:00Z",
          updated_at: "2026-11-29T10:05:00Z",
        },
      ],
    };
    const installUrl: GitHubInstallUrlOut = {
      configured: true,
      app_slug: "mirsad-app",
      install_url: "https://github.com/apps/mirsad-app/installations/new?state=v1.abc",
    };

    const githubHtml = renderToStaticMarkup(
      <SettingsView
        initialMe={ME}
        initialInstallations={installations}
        initialInstallUrl={installUrl}
        initialDomains={[DOMAIN]}
        initialTab="github"
      />,
    );
    expect(githubHtml).toContain("data-testid=\"github-installation-9001\"");
    expect(githubHtml).toContain("acme-org/api");
    expect(githubHtml).toContain("staging.example.com");
    expect(githubHtml).toContain("data-testid=\"disconnect-installation-gi-1\"");

    const workspaceHtml = renderToStaticMarkup(
      <SettingsView
        initialMe={ME}
        initialInstallations={installations}
        initialInstallUrl={installUrl}
        initialDomains={[DOMAIN]}
        initialTab="workspace"
      />,
    );
    expect(workspaceHtml).toContain("Alice&#x27;s workspace");
    expect(workspaceHtml).toContain("1 / 2");
    expect(workspaceHtml).toContain("2 / 5");
    expect(workspaceHtml).toContain("retained 12 months");
  });
});
