import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: vi.fn(),
    replace: vi.fn(),
    refresh: vi.fn(),
  }),
  usePathname: () => "/domains/new",
}));

import { DomainAuthConfigForm } from "@/components/domains/domain-auth-config-form";
import { DomainConsentCard } from "@/components/domains/domain-consent-panel";
import { DomainOnboardingFlow } from "@/components/domains/domain-onboarding-flow";
import { DomainRepoPanel } from "@/components/domains/domain-repo-panel";
import { DomainVerificationPanel } from "@/components/domains/domain-verification-panel";
import type { DomainOut, RepoConnectionOut, VerificationDetailOut } from "@/lib/api/types";

const SAMPLE_VERIFICATION: VerificationDetailOut = {
  domain_id: "dom-1",
  domain_name: "staging.example.com",
  verification_status: "failed",
  verified_at: null,
  verification_method: null,
  dns_txt: {
    method: "dns_txt",
    record_name: "_mirsad-challenge.staging.example.com",
    record_value: "mirsad-verify=token123",
    file_url: "https://staging.example.com/.well-known/verify.txt",
    file_content: "mirsad-verify=token123",
  },
  well_known_file: {
    method: "well_known_file",
    record_name: "_mirsad-challenge.staging.example.com",
    record_value: "mirsad-verify=token123",
    file_url: "https://staging.example.com/.well-known/verify.txt",
    file_content: "mirsad-verify=token123",
  },
  attempts: [
    {
      id: "att-1",
      method: "dns_txt",
      status: "failed",
      checked_at: "2026-11-29T10:00:00Z",
      failure_reason: "dns_txt_not_found",
      created_at: "2026-11-29T10:00:00Z",
    },
  ],
};

describe("Domain onboarding and configuration components", () => {
  it("renders DNS TXT / well-known instructions and specific verification failure reasons", () => {
    const html = renderToStaticMarkup(
      <DomainVerificationPanel verification={SAMPLE_VERIFICATION} />,
    );
    expect(html).toContain("_mirsad-challenge.staging.example.com");
    expect(html).toContain("mirsad-verify=token123");
    expect(html).toContain("DNS TXT record not found");
    expect(html).toContain("data-testid=\"verify-domain\"");
    expect(html).toContain("data-testid=\"verify-alternative\"");
  });

  it("renders explicit consent gate with consent-checkbox and active version", () => {
    const html = renderToStaticMarkup(
      <DomainConsentCard
        domainId="dom-1"
        domainName="staging.example.com"
        environment="staging"
        consentRecorded={false}
      />,
    );
    expect(html).toContain("data-testid=\"consent-checkbox\"");
    expect(html).toContain("2026-11-v1");
    expect(html).toContain("staging.example.com");
  });

  it("keeps auth-config write-only without echoing stored secret values", () => {
    const html = renderToStaticMarkup(
      <DomainAuthConfigForm
        domainId="dom-1"
        domainName="staging.example.com"
        environment="staging"
        initialSummary={{
          configured: true,
          type: "bearer",
          updated_at: "2026-11-29T10:00:00Z",
        }}
      />,
    );
    expect(html).toContain("Configured (Bearer)");
    expect(html).toContain("write-only");
    expect(html).toContain("value=\"\"");
    expect(html).toContain("type=\"password\"");
  });

  it("renders honest Step 1 safety summary and production Safe Mode lock explanation", () => {
    const html = renderToStaticMarkup(
      <DomainOnboardingFlow
        usage={{
          domains_used: 0,
          domains_limit: 2,
          scans_used: 0,
          scans_per_month: 5,
          period_start: "2026-11-01T00:00:00Z",
          period_end: "2026-12-01T00:00:00Z",
        }}
      />,
    );
    expect(html).toContain("What Mirsad will and will not do");
    expect(html).toContain("Deep Mode is disabled.");
    expect(html).toContain("data-testid=\"domain-name-input\"");
  });

  it("renders DomainRepoPanel states for unverified, unlinked, and connected domains", () => {
    const baseDomain: DomainOut = {
      id: "dom-1",
      name: "staging.example.com",
      environment: "staging",
      verification_status: "pending",
      verified_at: null,
      verification_method: null,
      verification: null,
      consent_required: true,
      consent_recorded: false,
      consent_version: null,
      consent_at: null,
      next_scan_at: null,
      auth_config: { configured: false },
      repo_connection: null,
      created_at: "2026-11-29T10:00:00Z",
      updated_at: "2026-11-29T10:00:00Z",
    };

    const repo: RepoConnectionOut = {
      id: "rc-1",
      github_installation_id: "gi-1",
      installation_id: 9001,
      repo_id: 5001,
      repo_full_name: "acme/web",
      default_branch: "main",
      is_private: true,
      status: "connected",
      linked_domain_ids: [],
      created_at: "2026-11-29T10:00:00Z",
      updated_at: "2026-11-29T10:00:00Z",
    };

    const unverifiedHtml = renderToStaticMarkup(
      <DomainRepoPanel domain={baseDomain} repos={[repo]} />,
    );
    expect(unverifiedHtml).toContain("Domain verification required");
    expect(unverifiedHtml).toContain("disabled=\"\"");

    const verifiedEmptyHtml = renderToStaticMarkup(
      <DomainRepoPanel
        domain={{ ...baseDomain, verification_status: "verified" }}
        repos={[]}
      />,
    );
    expect(verifiedEmptyHtml).toContain("data-testid=\"domain-repo-empty\"");
    expect(verifiedEmptyHtml).toContain("/settings?tab=github");

    const verifiedReadyHtml = renderToStaticMarkup(
      <DomainRepoPanel
        domain={{ ...baseDomain, verification_status: "verified" }}
        repos={[repo]}
      />,
    );
    expect(verifiedReadyHtml).toContain("data-testid=\"domain-repo-select\"");
    expect(verifiedReadyHtml).toContain("acme/web");
    expect(verifiedReadyHtml).toContain("data-testid=\"link-repo-submit\"");

    const linkedHtml = renderToStaticMarkup(
      <DomainRepoPanel
        domain={{
          ...baseDomain,
          verification_status: "verified",
          repo_connection: {
            id: "rc-1",
            installation_id: 9001,
            repo_id: 5001,
            repo_full_name: "acme/web",
            default_branch: "main",
            status: "connected",
          },
        }}
        repos={[repo]}
      />,
    );
    expect(linkedHtml).toContain("data-testid=\"linked-repo-card\"");
    expect(linkedHtml).toContain("data-testid=\"unlink-repo-submit\"");
  });
});
