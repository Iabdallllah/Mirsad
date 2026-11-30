import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: vi.fn(),
    replace: vi.fn(),
    refresh: vi.fn(),
  }),
  usePathname: () => "/pr-reviews",
  useSearchParams: () => new URLSearchParams(),
}));

import { DiffViewer } from "@/components/patches/diff-viewer";
import { FindingPatchPanel } from "@/components/patches/finding-patch-panel";
import { PrReviewDetailContent } from "@/components/patches/pr-review-detail-content";
import { PrReviewsWorkspace } from "@/components/patches/pr-reviews-workspace";
import type { DomainOut, PatchOut } from "@/lib/api/types";

const SAMPLE_DOMAIN: DomainOut = {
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
  repo_connection: {
    id: "repo-1",
    installation_id: 4242,
    repo_id: 9999,
    repo_full_name: "acme/web-app",
    default_branch: "main",
    status: "connected",
  },
  created_at: "2026-11-29T09:50:00Z",
  updated_at: "2026-11-29T10:05:00Z",
};

const SAMPLE_PATCH: PatchOut = {
  id: "patch-1",
  finding_id: "find-1",
  domain_id: "dom-1",
  scan_id: "scan-1",
  repo_connection_id: "repo-1",
  repo_full_name: "acme/web-app",
  branch_name: "mirsad/fix-12345678-sql-injection",
  base_branch: "main",
  base_sha: "base-sha-1",
  head_sha: "head-sha-2",
  commit_sha: "head-sha-2",
  pr_number: 42,
  pr_url: "https://github.com/acme/web-app/pull/42",
  pr_title: "[Mirsad Fix] Parameterize /api/items SQL query",
  status: "pr_open",
  generation_status: "completed",
  is_draft: true,
  ci_status: "pending",
  diff_text:
    "diff --git a/app/items.py b/app/items.py\n--- a/app/items.py\n+++ b/app/items.py\n@@ -1,2 +1,2 @@\n-cur.execute(f'SELECT * FROM items WHERE q={q}')\n+cur.execute('SELECT * FROM items WHERE q=%s', (q,))",
  files_changed: ["app/items.py"],
  explanation: "Uses parameterized query bindings instead of string interpolation.",
  testing_instructions: "Run pytest against /api/items with SQL quote characters.",
  llm_provider: "mock",
  llm_model: "mock/deterministic",
  llm_tokens: 420,
  llm_calls: 1,
  cost_estimate_usd: 0,
  user_note: null,
  error_code: null,
  error_message: null,
  merged_at: null,
  created_at: "2026-11-30T11:00:00Z",
  updated_at: "2026-11-30T11:05:00Z",
  finding: {
    id: "find-1",
    domain_id: "dom-1",
    domain_name: "staging.example.com",
    title: "SQL injection in /api/items",
    vuln_type: "sql_injection",
    severity: "critical",
    confidence: "confirmed",
    status: "pr_open",
    endpoint_path: "/api/items",
    http_method: "GET",
  },
};

describe("PR Reviews & Diff components", () => {
  it("renders honest empty state when no pull requests exist", () => {
    const html = renderToStaticMarkup(
      <PrReviewsWorkspace initialItems={[]} initialNextCursor={null} />,
    );
    expect(html).toContain('data-testid="pr-reviews-empty"');
    expect(html).toContain("No pull requests yet");
  });

  it("renders Draft PR status badge, repository metadata, and external GitHub link", () => {
    const html = renderToStaticMarkup(
      <PrReviewsWorkspace initialItems={[SAMPLE_PATCH]} initialNextCursor={null} />,
    );
    expect(html).toContain('data-testid="pr-reviews-list"');
    expect(html).toContain('data-testid="pr-status"');
    expect(html).toContain("PR open · Draft PR");
    expect(html).toContain("acme/web-app");
    expect(html).toContain("https://github.com/acme/web-app/pull/42");
  });

  it("renders PR review detail with diff viewer, regenerate-fix, and reverify-now controls", () => {
    const html = renderToStaticMarkup(<PrReviewDetailContent initialPatch={SAMPLE_PATCH} />);
    expect(html).toContain('data-testid="pr-detail"');
    expect(html).toContain('data-testid="pr-status"');
    expect(html).toContain('data-testid="patch-diff-viewer"');
    expect(html).toContain('data-testid="regenerate-fix"');
    expect(html).toContain('data-testid="reverify-now"');
    expect(html).toContain("Draft PR · human merge required");
  });

  it("renders FindingPatchPanel in both initial generate and active PR states", () => {
    const emptyPatchHtml = renderToStaticMarkup(
      <FindingPatchPanel
        findingId="find-1"
        confidence="confirmed"
        findingStatus="open"
        domain={SAMPLE_DOMAIN}
      />,
    );
    expect(emptyPatchHtml).toContain('data-testid="generate-fix"');
    expect(emptyPatchHtml).toContain('data-testid="reverify-now"');

    const withPatchHtml = renderToStaticMarkup(
      <FindingPatchPanel
        findingId="find-1"
        confidence="confirmed"
        findingStatus="pr_open"
        domain={SAMPLE_DOMAIN}
        initialPatches={[SAMPLE_PATCH]}
      />,
    );
    expect(withPatchHtml).toContain('data-testid="regenerate-fix"');
    expect(withPatchHtml).toContain('data-testid="pr-status"');

    const diffHtml = renderToStaticMarkup(
      <DiffViewer diffText={SAMPLE_PATCH.diff_text} filesChanged={["app/items.py"]} />,
    );
    expect(diffHtml).toContain("app/items.py");
    expect(diffHtml).toContain("WHERE q=%s");
  });
});
