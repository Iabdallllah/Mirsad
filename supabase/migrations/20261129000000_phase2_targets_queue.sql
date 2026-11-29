-- Phase 2: Target verification tokens, consent column guards, scan policy &
-- idempotency/concurrency invariants, worker lease fencing, and heartbeats.
-- Append-only migration: never edit earlier applied migrations (AGENTS.md §9).

-- ---------------------------------------------------------------------------
-- 1. Domains: public verification challenge token + client tampering guard
-- ---------------------------------------------------------------------------
alter table public.domains
  add column if not exists verification_token text;

-- Authenticated owners can create/update basic domain fields via RLS,
-- but must never forge verification or consent fields directly via PostgREST.
-- Server-side FastAPI (service_role) sets verification and consent fields
-- only after executing DNS/HTTPS verification or recording explicit consent.
revoke insert, update on public.domains from anon, authenticated;
grant insert (workspace_id, name, environment, next_scan_at, repo_connection_id)
  on public.domains to authenticated;
grant update (name, environment, next_scan_at, repo_connection_id)
  on public.domains to authenticated;

-- ---------------------------------------------------------------------------
-- 2. Scans: Safe vs Deep policy mode, idempotency, active-scan uniqueness,
--    and bounded coverage receipt JSONB
-- ---------------------------------------------------------------------------
alter table public.scans
  add column if not exists policy_mode text not null default 'safe'
    check (policy_mode in ('safe', 'deep'));

alter table public.scans
  add column if not exists idempotency_key text;

alter table public.scans
  add constraint scans_no_deep_on_production
  check (not (environment = 'production' and policy_mode = 'deep'));

alter table public.scans
  add constraint scans_coverage_max_bytes
  check (coverage is null or octet_length(coverage::text) <= 524288);

create unique index if not exists scans_idempotency_idx
  on public.scans (workspace_id, idempotency_key)
  where idempotency_key is not null;

-- Max 1 active scan per workspace (plan.md §11.2).
create unique index if not exists scans_one_active_per_workspace_idx
  on public.scans (workspace_id)
  where status in ('queued', 'running');

-- ---------------------------------------------------------------------------
-- 3. scan_jobs: lease fencing (worker_id), retry cap, error/completion fields
-- ---------------------------------------------------------------------------
alter table public.scan_jobs
  add column if not exists worker_id text;

alter table public.scan_jobs
  add column if not exists max_attempts integer not null default 3
    check (max_attempts >= 1);

alter table public.scan_jobs
  add column if not exists last_error text;

alter table public.scan_jobs
  add column if not exists finished_at timestamptz;

create index if not exists scan_jobs_leased_expires_idx
  on public.scan_jobs (lease_expires_at)
  where status = 'leased';

-- ---------------------------------------------------------------------------
-- 4. worker_heartbeats: readiness & liveness telemetry (plan.md §10.2, §15)
-- ---------------------------------------------------------------------------
create table if not exists public.worker_heartbeats (
  worker_id         text primary key,
  status            text not null default 'idle'
                    check (status in ('idle', 'busy', 'stopping')),
  active_jobs       integer not null default 0 check (active_jobs >= 0),
  last_heartbeat_at timestamptz not null default now(),
  started_at        timestamptz not null default now(),
  metadata          jsonb
);

alter table public.worker_heartbeats enable row level security;
alter table public.worker_heartbeats force row level security;

revoke insert, update, delete on public.worker_heartbeats from public, anon, authenticated;
