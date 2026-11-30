-- Phase 3 Part 1: GitHub App installations, hardened domain-to-repo linking,
-- and idempotent webhook delivery tracking.
-- Append-only migration: never edit earlier applied migrations (AGENTS.md §9).

-- ---------------------------------------------------------------------------
-- 1. github_installations: GitHub App installations linked to a workspace
-- ---------------------------------------------------------------------------
create table if not exists public.github_installations (
  id                   uuid primary key default gen_random_uuid(),
  workspace_id         uuid not null references public.workspaces (id) on delete cascade,
  installation_id      bigint not null unique,
  account_id           bigint,
  account_login        text not null,
  account_type         text not null default 'User'
                       check (account_type in ('User', 'Organization')),
  repository_selection text not null default 'selected'
                       check (repository_selection in ('all', 'selected')),
  permissions          jsonb not null default '{}'::jsonb
                       check (octet_length(permissions::text) <= 16384),
  events               jsonb not null default '[]'::jsonb
                       check (octet_length(events::text) <= 16384),
  status               text not null default 'connected'
                       check (status in ('connected', 'suspended', 'disconnected')),
  connected_by_user_id uuid references auth.users (id) on delete set null,
  suspended_at         timestamptz,
  disconnected_at      timestamptz,
  last_synced_at       timestamptz,
  created_at           timestamptz not null default now(),
  updated_at           timestamptz not null default now()
);

create index if not exists github_installations_workspace_created_idx
  on public.github_installations (workspace_id, created_at);

create trigger github_installations_set_updated_at
  before update on public.github_installations
  for each row execute function public.set_updated_at();

alter table public.github_installations enable row level security;
alter table public.github_installations force row level security;

create policy "members read github installations"
  on public.github_installations for select
  using (public.is_workspace_member(workspace_id));

-- Only FastAPI service_role writes installations after server-side ownership
-- verification and GitHub App checks. Installation tokens are never stored.
revoke insert, update, delete on public.github_installations from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 2. github_installation_credentials: service-role only encrypted secrets
--    for any optional persisted installation/app credential (AES-256-GCM bound
--    to workspace_id AAD). Never client-readable; installation tokens are
--    generated on demand and never persisted.
-- ---------------------------------------------------------------------------
create table if not exists public.github_installation_credentials (
  id                     uuid primary key default gen_random_uuid(),
  workspace_id           uuid not null references public.workspaces (id) on delete cascade,
  github_installation_id uuid not null references public.github_installations (id) on delete cascade,
  credential_type        text not null check (credential_type in ('webhook_secret', 'oauth_meta')),
  encrypted_value        text not null,
  created_at             timestamptz not null default now(),
  updated_at             timestamptz not null default now(),
  unique (github_installation_id, credential_type)
);

create index if not exists github_inst_creds_workspace_idx
  on public.github_installation_credentials (workspace_id, created_at);

create trigger github_inst_creds_set_updated_at
  before update on public.github_installation_credentials
  for each row execute function public.set_updated_at();

alter table public.github_installation_credentials enable row level security;
alter table public.github_installation_credentials force row level security;
-- No client RLS policies: service_role only (mirrors domain_auth_configs).
revoke insert, update, delete on public.github_installation_credentials from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 3. repo_connections (canonical plan.md §8.1 table): link to installation
--    + metadata, and revoke client write privileges (API-only).
-- ---------------------------------------------------------------------------
alter table public.repo_connections
  add column if not exists github_installation_id uuid
    references public.github_installations (id) on delete set null;

alter table public.repo_connections
  add column if not exists is_private boolean not null default false;

alter table public.repo_connections
  add column if not exists disconnected_at timestamptz;

create index if not exists repo_connections_installation_idx
  on public.repo_connections (installation_id);

create index if not exists repo_connections_github_inst_idx
  on public.repo_connections (github_installation_id)
  where github_installation_id is not null;

revoke insert, update, delete on public.repo_connections from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 4. domains.repo_connection_id: prevent client PostgREST tampering and
--    enforce same-workspace integrity at the database level.
-- ---------------------------------------------------------------------------
revoke insert, update on public.domains from anon, authenticated;
grant insert (workspace_id, name, environment, next_scan_at)
  on public.domains to authenticated;
grant update (name, environment, next_scan_at)
  on public.domains to authenticated;

create or replace function public.enforce_domain_repo_same_workspace()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  repo_ws uuid;
begin
  if new.repo_connection_id is null then
    return new;
  end if;

  select rc.workspace_id
    into repo_ws
    from public.repo_connections rc
   where rc.id = new.repo_connection_id;

  if repo_ws is null or repo_ws <> new.workspace_id then
    raise exception 'domain repo_connection_id must belong to the same workspace';
  end if;

  return new;
end;
$$;

drop trigger if exists domains_repo_same_workspace on public.domains;
create trigger domains_repo_same_workspace
  before insert or update of repo_connection_id, workspace_id on public.domains
  for each row execute function public.enforce_domain_repo_same_workspace();

-- ---------------------------------------------------------------------------
-- 5. webhook_deliveries (canonical plan.md §8.1 table): extend for
--    idempotent delivery status, action, installation/repo context, and hash.
--    Never store raw webhook payloads or secrets.
-- ---------------------------------------------------------------------------
alter table public.webhook_deliveries
  add column if not exists action text;

alter table public.webhook_deliveries
  add column if not exists installation_id bigint;

alter table public.webhook_deliveries
  add column if not exists repo_id bigint;

alter table public.webhook_deliveries
  add column if not exists workspace_id uuid references public.workspaces (id) on delete set null;

alter table public.webhook_deliveries
  add column if not exists payload_sha256 text;

alter table public.webhook_deliveries
  add column if not exists status text not null default 'processing'
    check (status in ('processing', 'processed', 'ignored', 'failed'));

alter table public.webhook_deliveries
  add column if not exists outcome text;

alter table public.webhook_deliveries
  add column if not exists error_code text;

create index if not exists webhook_deliveries_workspace_idx
  on public.webhook_deliveries (workspace_id, received_at desc)
  where workspace_id is not null;

create index if not exists webhook_deliveries_installation_idx
  on public.webhook_deliveries (installation_id, received_at desc)
  where installation_id is not null;

revoke insert, update, delete on public.webhook_deliveries from public, anon, authenticated;
