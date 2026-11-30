-- Phase 3 Part 2: Blue Agent patch jobs, diff/PR metadata on patches,
-- same-workspace integrity guards, and FORCE ROW LEVEL SECURITY.
-- Append-only migration: never edit earlier applied migrations (AGENTS.md §9).

-- ---------------------------------------------------------------------------
-- 1. patches (canonical plan.md §8.1 table): extend for Blue Agent patch
--    generation tracking, bounded sanitized diff/explanation, and LLM usage.
-- ---------------------------------------------------------------------------
alter table public.patches
  add column if not exists domain_id uuid references public.domains (id) on delete set null;

alter table public.patches
  add column if not exists generation_status text not null default 'completed'
    check (generation_status in ('queued', 'running', 'completed', 'failed', 'cancelled'));

alter table public.patches
  add column if not exists is_draft boolean not null default true;

alter table public.patches
  add column if not exists pr_title text
    check (pr_title is null or octet_length(pr_title) <= 512);

alter table public.patches
  add column if not exists diff_text text
    check (diff_text is null or octet_length(diff_text) <= 65536);

alter table public.patches
  add column if not exists files_changed jsonb not null default '[]'::jsonb
    check (jsonb_typeof(files_changed) = 'array' and octet_length(files_changed::text) <= 8192);

alter table public.patches
  add column if not exists explanation text
    check (explanation is null or octet_length(explanation) <= 8192);

alter table public.patches
  add column if not exists testing_instructions text
    check (testing_instructions is null or octet_length(testing_instructions) <= 4096);

alter table public.patches
  add column if not exists base_branch text;

alter table public.patches
  add column if not exists base_sha text;

alter table public.patches
  add column if not exists head_sha text;

alter table public.patches
  add column if not exists llm_provider text;

alter table public.patches
  add column if not exists llm_model text;

alter table public.patches
  add column if not exists llm_tokens integer not null default 0
    check (llm_tokens >= 0);

alter table public.patches
  add column if not exists llm_calls integer not null default 0
    check (llm_calls >= 0);

alter table public.patches
  add column if not exists cost_estimate_usd numeric(10, 6);

alter table public.patches
  add column if not exists user_note text
    check (user_note is null or octet_length(user_note) <= 1024);

alter table public.patches
  add column if not exists idempotency_key text;

alter table public.patches
  add column if not exists error_code text;

alter table public.patches
  add column if not exists error_message text
    check (error_message is null or octet_length(error_message) <= 1024);

alter table public.patches
  add column if not exists created_by_user_id uuid references auth.users (id) on delete set null;

create index if not exists patches_workspace_finding_created_idx
  on public.patches (workspace_id, finding_id, created_at desc);

create unique index if not exists patches_workspace_idempotency_uq
  on public.patches (workspace_id, idempotency_key)
  where idempotency_key is not null;

-- Allow at most 1 queued/running patch generation per finding at a time.
create unique index if not exists patches_active_finding_uq
  on public.patches (finding_id)
  where generation_status in ('queued', 'running');

-- Zero direct client writes: API service_role and worker own patch writes.
revoke insert, update, delete on public.patches from public, anon, authenticated;

create or replace function public.enforce_patch_same_workspace()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  finding_ws uuid;
  domain_ws uuid;
  repo_ws uuid;
  scan_ws uuid;
begin
  if tg_op = 'INSERT'
     or new.finding_id is distinct from old.finding_id
     or new.workspace_id is distinct from old.workspace_id then
    select f.workspace_id into finding_ws from public.findings f where f.id = new.finding_id;
    if finding_ws is null or finding_ws <> new.workspace_id then
      raise exception 'patch finding_id must belong to the same workspace';
    end if;
  end if;

  if new.domain_id is not null and (
    tg_op = 'INSERT'
    or new.domain_id is distinct from old.domain_id
    or new.workspace_id is distinct from old.workspace_id
  ) then
    select d.workspace_id into domain_ws from public.domains d where d.id = new.domain_id;
    if domain_ws is null or domain_ws <> new.workspace_id then
      raise exception 'patch domain_id must belong to the same workspace';
    end if;
  end if;

  if new.repo_connection_id is not null and (
    tg_op = 'INSERT'
    or new.repo_connection_id is distinct from old.repo_connection_id
    or new.workspace_id is distinct from old.workspace_id
  ) then
    select rc.workspace_id into repo_ws from public.repo_connections rc where rc.id = new.repo_connection_id;
    if repo_ws is null or repo_ws <> new.workspace_id then
      raise exception 'patch repo_connection_id must belong to the same workspace';
    end if;
  end if;

  if new.scan_id is not null and (
    tg_op = 'INSERT'
    or new.scan_id is distinct from old.scan_id
    or new.workspace_id is distinct from old.workspace_id
  ) then
    select s.workspace_id into scan_ws from public.scans s where s.id = new.scan_id;
    if scan_ws is null or scan_ws <> new.workspace_id then
      raise exception 'patch scan_id must belong to the same workspace';
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists patches_same_workspace on public.patches;
create trigger patches_same_workspace
  before insert or update of workspace_id, finding_id, domain_id, repo_connection_id, scan_id
  on public.patches
  for each row execute function public.enforce_patch_same_workspace();

-- ---------------------------------------------------------------------------
-- 2. patch_jobs: Postgres FOR UPDATE SKIP LOCKED queue for Blue Agent runs
--    Mirrors scan_jobs cleanly; service-role only (zero client reads/writes).
-- ---------------------------------------------------------------------------
create table if not exists public.patch_jobs (
  id               uuid primary key default gen_random_uuid(),
  patch_id         uuid not null unique references public.patches (id) on delete cascade,
  finding_id       uuid not null references public.findings (id) on delete cascade,
  workspace_id     uuid not null references public.workspaces (id) on delete cascade,
  status           text not null default 'queued'
                   check (status in ('queued', 'leased', 'completed', 'failed', 'cancelled')),
  priority         integer not null default 0,
  attempts         integer not null default 0 check (attempts >= 0),
  max_attempts     integer not null default 3 check (max_attempts >= 1 and max_attempts <= 5),
  worker_id        text,
  lease_expires_at timestamptz,
  heartbeat_at     timestamptz,
  last_error       text check (last_error is null or octet_length(last_error) <= 1024),
  finished_at      timestamptz,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

create index if not exists patch_jobs_queued_idx
  on public.patch_jobs (priority desc, created_at asc)
  where status = 'queued';

create index if not exists patch_jobs_lease_idx
  on public.patch_jobs (lease_expires_at)
  where status = 'leased';

create index if not exists patch_jobs_workspace_idx
  on public.patch_jobs (workspace_id, created_at desc);

create trigger patch_jobs_set_updated_at
  before update on public.patch_jobs
  for each row execute function public.set_updated_at();

create or replace function public.enforce_patch_job_same_workspace()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  patch_ws uuid;
  patch_finding uuid;
  finding_ws uuid;
begin
  select p.workspace_id, p.finding_id into patch_ws, patch_finding
    from public.patches p where p.id = new.patch_id;
  if patch_ws is null or patch_ws <> new.workspace_id or patch_finding <> new.finding_id then
    raise exception 'patch_job patch_id must match workspace_id and finding_id';
  end if;

  select f.workspace_id into finding_ws from public.findings f where f.id = new.finding_id;
  if finding_ws is null or finding_ws <> new.workspace_id then
    raise exception 'patch_job finding_id must belong to the same workspace';
  end if;

  return new;
end;
$$;

drop trigger if exists patch_jobs_same_workspace on public.patch_jobs;
create trigger patch_jobs_same_workspace
  before insert or update of workspace_id, patch_id, finding_id
  on public.patch_jobs
  for each row execute function public.enforce_patch_job_same_workspace();

alter table public.patch_jobs enable row level security;
alter table public.patch_jobs force row level security;
-- No client RLS policies: worker/service_role queue only (mirrors scan_jobs).
revoke insert, update, delete on public.patch_jobs from public, anon, authenticated;
