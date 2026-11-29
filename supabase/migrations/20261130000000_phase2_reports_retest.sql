-- Phase 2 Reports & Retest: per-scan finding history for deterministic
-- scan-to-scan diffing and historical SARIF/PDF report generation.
-- Append-only migration: never edit earlier applied migrations (AGENTS.md §9).

-- ---------------------------------------------------------------------------
-- 1. scan_findings: immutable per-scan snapshot of observed findings
-- ---------------------------------------------------------------------------
create table if not exists public.scan_findings (
  id              uuid primary key default gen_random_uuid(),
  workspace_id    uuid not null references public.workspaces (id) on delete cascade,
  domain_id       uuid not null references public.domains (id) on delete cascade,
  scan_id         uuid not null references public.scans (id) on delete cascade,
  finding_id      uuid not null references public.findings (id) on delete cascade,
  fingerprint     text not null,
  vuln_type       text not null,
  severity        public.severity not null,
  confidence      public.confidence not null,
  finding_status  public.finding_status not null,
  endpoint_path   text,
  http_method     text,
  parameter       text,
  title           text not null,
  description     text,
  impact          text,
  owasp_category  text,
  -- Sanitized PoC evidence only; never raw traffic (AGENTS.md §7). <= 50 KB.
  evidence        jsonb check (evidence is null or octet_length(evidence::text) <= 51200),
  created_at      timestamptz not null default now(),
  unique (scan_id, fingerprint)
);

create index if not exists scan_findings_workspace_created_idx
  on public.scan_findings (workspace_id, created_at);
create index if not exists scan_findings_scan_severity_idx
  on public.scan_findings (scan_id, severity);
create index if not exists scan_findings_domain_fp_idx
  on public.scan_findings (domain_id, fingerprint);

alter table public.scan_findings enable row level security;
alter table public.scan_findings force row level security;

create policy "members read scan findings" on public.scan_findings
  for select using (public.is_workspace_member(workspace_id));

-- Writes happen via service_role (worker persistence / API) only.
revoke insert, update, delete on public.scan_findings from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 2. scans: parent_scan_id index for retest / baseline lookup
-- ---------------------------------------------------------------------------
create index if not exists scans_parent_scan_idx
  on public.scans (parent_scan_id)
  where parent_scan_id is not null;
