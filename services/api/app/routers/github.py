"""GitHub App installation management & workspace repository endpoints (plan.md §10.2, §11.1)."""

from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any, cast

import asyncpg
from fastapi import APIRouter, Depends, Request, Response, status

from app.auth import get_current_user_id
from app.crypto import derive_state_signing_key
from app.db import get_pool
from app.errors import ApiError
from app.github import (
    GitHubInstallationInfo,
    GitHubRepositoryInfo,
    build_github_install_url,
    is_github_app_configured,
    resolve_github_client,
    sign_github_install_state,
    verify_github_install_state,
)
from app.sanitizer import sanitize_data
from app.schemas import (
    GitHubAccountTypeLiteral,
    GitHubInstallationConnectIn,
    GitHubInstallationListOut,
    GitHubInstallationOut,
    GitHubInstallUrlOut,
    GitHubRepoSelectionLiteral,
    InstallationStatusLiteral,
    RepoConnectionListOut,
    RepoConnectionOut,
    RepoStatusLiteral,
)
from app.verification import extract_client_ip
from app.workspace import parse_uuid, resolve_owner_workspace

logger = logging.getLogger("mirsad.api")

router = APIRouter(prefix="/api/v1", tags=["github"])


def _parse_json_dict(raw: Any) -> dict[str, str]:
    if raw is None:
        return {}
    if isinstance(raw, str):
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {str(k): str(v) for k, v in parsed.items()}
        return {}
    if isinstance(raw, dict):
        return {str(k): str(v) for k, v in raw.items()}
    return {}


async def _write_github_audit(
    conn: asyncpg.Connection,
    *,
    workspace_id: str,
    actor_user_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    ip: str | None,
    metadata: dict[str, Any],
) -> None:
    await conn.execute(
        """
        insert into public.audit_logs (
          workspace_id, actor_user_id, action, resource_type, resource_id, ip, metadata
        )
        values ($1::uuid, $2::uuid, $3, $4, $5::uuid, $6::inet, $7::jsonb)
        """,
        workspace_id,
        actor_user_id,
        action,
        resource_type,
        resource_id,
        ip,
        json.dumps(sanitize_data(metadata)),
    )


def _repo_from_row(
    row: asyncpg.Record, *, linked_domains_by_repo: dict[str, list[str]]
) -> RepoConnectionOut:
    repo_conn_id = str(row["id"])
    return RepoConnectionOut(
        id=repo_conn_id,
        github_installation_id=(
            str(row["github_installation_id"]) if row["github_installation_id"] else None
        ),
        installation_id=int(row["installation_id"]),
        repo_id=int(row["repo_id"]),
        repo_full_name=str(row["repo_full_name"]),
        default_branch=cast(str | None, row["default_branch"]),
        is_private=bool(row["is_private"]),
        status=cast(RepoStatusLiteral, str(row["status"])),
        linked_domain_ids=linked_domains_by_repo.get(repo_conn_id, []),
        created_at=cast(datetime, row["created_at"]),
        updated_at=cast(datetime, row["updated_at"]),
    )


async def _load_linked_domains_map(
    conn: asyncpg.Connection, *, workspace_id: str
) -> dict[str, list[str]]:
    rows = await conn.fetch(
        """
        select id, repo_connection_id
        from public.domains
        where workspace_id = $1::uuid and repo_connection_id is not null
        """,
        workspace_id,
    )
    mapping: dict[str, list[str]] = {}
    for row in rows:
        rc_id = str(row["repo_connection_id"])
        mapping.setdefault(rc_id, []).append(str(row["id"]))
    return mapping


async def _fetch_installation_out(
    conn: asyncpg.Connection, *, workspace_id: str, inst_record_id: str
) -> GitHubInstallationOut | None:
    inst_row = await conn.fetchrow(
        """
        select id, installation_id, account_id, account_login, account_type,
               repository_selection, permissions, status, last_synced_at,
               suspended_at, disconnected_at, created_at, updated_at
        from public.github_installations
        where id = $1::uuid and workspace_id = $2::uuid
        """,
        inst_record_id,
        workspace_id,
    )
    if inst_row is None:
        return None
    repo_rows = await conn.fetch(
        """
        select id, github_installation_id, installation_id, repo_id,
               repo_full_name, default_branch, is_private, status, created_at, updated_at
        from public.repo_connections
        where workspace_id = $1::uuid
          and (github_installation_id = $2::uuid or installation_id = $3)
        order by status asc, repo_full_name asc
        """,
        workspace_id,
        inst_record_id,
        int(inst_row["installation_id"]),
    )
    linked_map = await _load_linked_domains_map(conn, workspace_id=workspace_id)
    repos = [_repo_from_row(r, linked_domains_by_repo=linked_map) for r in repo_rows]
    return GitHubInstallationOut(
        id=str(inst_row["id"]),
        installation_id=int(inst_row["installation_id"]),
        account_id=cast(int | None, inst_row["account_id"]),
        account_login=str(inst_row["account_login"]),
        account_type=cast(GitHubAccountTypeLiteral, str(inst_row["account_type"])),
        repository_selection=cast(
            GitHubRepoSelectionLiteral, str(inst_row["repository_selection"])
        ),
        permissions=_parse_json_dict(inst_row["permissions"]),
        status=cast(InstallationStatusLiteral, str(inst_row["status"])),
        connected_repos_count=sum(1 for r in repos if r.status == "connected"),
        repos=repos,
        last_synced_at=cast(datetime | None, inst_row["last_synced_at"]),
        suspended_at=cast(datetime | None, inst_row["suspended_at"]),
        disconnected_at=cast(datetime | None, inst_row["disconnected_at"]),
        created_at=cast(datetime, inst_row["created_at"]),
        updated_at=cast(datetime, inst_row["updated_at"]),
    )


async def _sync_installation_repos(
    conn: asyncpg.Connection,
    *,
    workspace_id: str,
    inst_record_id: str,
    installation_id: int,
    repos: list[GitHubRepositoryInfo],
) -> None:
    seen_repo_ids: list[int] = []
    for repo in repos:
        seen_repo_ids.append(repo.repo_id)
        await conn.execute(
            """
            insert into public.repo_connections (
              workspace_id, github_installation_id, installation_id, repo_id,
              repo_full_name, default_branch, is_private, status, disconnected_at
            )
            values ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, 'connected', null)
            on conflict (workspace_id, repo_id) do update set
              github_installation_id = excluded.github_installation_id,
              installation_id = excluded.installation_id,
              repo_full_name = excluded.repo_full_name,
              default_branch = excluded.default_branch,
              is_private = excluded.is_private,
              status = 'connected',
              disconnected_at = null,
              updated_at = now()
            """,
            workspace_id,
            inst_record_id,
            installation_id,
            repo.repo_id,
            repo.repo_full_name,
            repo.default_branch,
            repo.is_private,
        )

    if seen_repo_ids:
        removed_ids = await conn.fetch(
            """
            update public.repo_connections
            set status = 'disconnected', disconnected_at = now(), updated_at = now()
            where workspace_id = $1::uuid
              and (github_installation_id = $2::uuid or installation_id = $3)
              and not (repo_id = any($4::bigint[]))
              and status = 'connected'
            returning id
            """,
            workspace_id,
            inst_record_id,
            installation_id,
            seen_repo_ids,
        )
    else:
        removed_ids = await conn.fetch(
            """
            update public.repo_connections
            set status = 'disconnected', disconnected_at = now(), updated_at = now()
            where workspace_id = $1::uuid
              and (github_installation_id = $2::uuid or installation_id = $3)
              and status = 'connected'
            returning id
            """,
            workspace_id,
            inst_record_id,
            installation_id,
        )

    if removed_ids:
        removed_uuids = [r["id"] for r in removed_ids]
        await conn.execute(
            """
            update public.domains
            set repo_connection_id = null, updated_at = now()
            where workspace_id = $1::uuid
              and repo_connection_id = any($2::uuid[])
            """,
            workspace_id,
            removed_uuids,
        )


@router.get("/github/install-url", response_model=GitHubInstallUrlOut)
async def get_github_install_url(
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> GitHubInstallUrlOut:
    settings = request.app.state.settings
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)

    slug = settings.github_app_slug.strip() if settings.github_app_slug else None
    configured = is_github_app_configured(request, settings) and bool(slug)
    if not configured or not slug:
        return GitHubInstallUrlOut(configured=False, app_slug=slug, install_url=None)

    signing_key = derive_state_signing_key(
        encryption_key=settings.encryption_key,
        webhook_secret=settings.github_webhook_secret,
        jwt_secret=settings.supabase_jwt_secret,
    )
    state, expires_at = sign_github_install_state(
        workspace_id=workspace.workspace_id,
        user_id=user_id,
        signing_key=signing_key,
    )
    return GitHubInstallUrlOut(
        configured=True,
        app_slug=slug,
        install_url=build_github_install_url(slug, state),
        expires_at=expires_at,
    )


@router.get("/github/installations", response_model=GitHubInstallationListOut)
async def list_github_installations(
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> GitHubInstallationListOut:
    settings = request.app.state.settings
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        inst_rows = await conn.fetch(
            """
            select id, installation_id, account_id, account_login, account_type,
                   repository_selection, permissions, status, last_synced_at,
                   suspended_at, disconnected_at, created_at, updated_at
            from public.github_installations
            where workspace_id = $1::uuid
            order by created_at desc, id desc
            """,
            workspace.workspace_id,
        )
        repo_rows = await conn.fetch(
            """
            select id, github_installation_id, installation_id, repo_id,
                   repo_full_name, default_branch, is_private, status, created_at, updated_at
            from public.repo_connections
            where workspace_id = $1::uuid
            order by status asc, repo_full_name asc
            """,
            workspace.workspace_id,
        )
        linked_map = await _load_linked_domains_map(conn, workspace_id=workspace.workspace_id)

    repos_by_inst_uuid: dict[str, list[RepoConnectionOut]] = {}
    repos_by_inst_num: dict[int, list[RepoConnectionOut]] = {}
    for r in repo_rows:
        item = _repo_from_row(r, linked_domains_by_repo=linked_map)
        if item.github_installation_id:
            repos_by_inst_uuid.setdefault(item.github_installation_id, []).append(item)
        else:
            repos_by_inst_num.setdefault(item.installation_id, []).append(item)

    items: list[GitHubInstallationOut] = []
    for row in inst_rows:
        rec_id = str(row["id"])
        inst_num = int(row["installation_id"])
        repos = repos_by_inst_uuid.get(rec_id, []) + repos_by_inst_num.get(inst_num, [])
        items.append(
            GitHubInstallationOut(
                id=rec_id,
                installation_id=inst_num,
                account_id=cast(int | None, row["account_id"]),
                account_login=str(row["account_login"]),
                account_type=cast(GitHubAccountTypeLiteral, str(row["account_type"])),
                repository_selection=cast(
                    GitHubRepoSelectionLiteral, str(row["repository_selection"])
                ),
                permissions=_parse_json_dict(row["permissions"]),
                status=cast(InstallationStatusLiteral, str(row["status"])),
                connected_repos_count=sum(1 for r in repos if r.status == "connected"),
                repos=repos,
                last_synced_at=cast(datetime | None, row["last_synced_at"]),
                suspended_at=cast(datetime | None, row["suspended_at"]),
                disconnected_at=cast(datetime | None, row["disconnected_at"]),
                created_at=cast(datetime, row["created_at"]),
                updated_at=cast(datetime, row["updated_at"]),
            )
        )

    slug = settings.github_app_slug.strip() if settings.github_app_slug else None
    return GitHubInstallationListOut(
        app_configured=is_github_app_configured(request, settings),
        app_slug=slug,
        items=items,
    )


@router.post(
    "/github/installations",
    response_model=GitHubInstallationOut,
    status_code=status.HTTP_201_CREATED,
)
async def connect_github_installation(
    payload: GitHubInstallationConnectIn,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> GitHubInstallationOut:
    github_client = resolve_github_client(request, required=True)
    assert github_client is not None
    settings = request.app.state.settings
    client_ip = extract_client_ip(request.client.host if request.client else None)

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        github_username = await conn.fetchval(
            "select github_username from public.profiles where id = $1::uuid",
            user_id,
        )

    # Verify the caller is authorized to link this installation_id.
    if payload.state:
        signing_key = derive_state_signing_key(
            encryption_key=settings.encryption_key,
            webhook_secret=settings.github_webhook_secret,
            jwt_secret=settings.supabase_jwt_secret,
        )
        verify_github_install_state(
            payload.state,
            workspace_id=workspace.workspace_id,
            user_id=user_id,
            signing_key=signing_key,
        )
    elif payload.code:
        accessible_ids = await github_client.list_user_installations(payload.code)
        if payload.installation_id not in accessible_ids:
            raise ApiError(
                403,
                "FORBIDDEN",
                "Authenticated GitHub user does not have access to this installation.",
            )

    inst: GitHubInstallationInfo = await github_client.get_installation(payload.installation_id)
    if not payload.state and not payload.code:
        if (
            not isinstance(github_username, str)
            or not github_username.strip()
            or github_username.strip().lower() != inst.account_login.strip().lower()
        ):
            raise ApiError(
                403,
                "INSTALLATION_OWNERSHIP_UNVERIFIED",
                "Complete GitHub App installation through Settings to verify organization access.",
            )

    repos = await github_client.list_installation_repositories(payload.installation_id)
    inst_status: InstallationStatusLiteral = "suspended" if inst.suspended else "connected"

    async with pool.acquire() as conn:
        async with conn.transaction():
            existing = await conn.fetchrow(
                """
                select id, workspace_id
                from public.github_installations
                where installation_id = $1
                for update
                """,
                inst.installation_id,
            )
            if existing is not None and str(existing["workspace_id"]) != workspace.workspace_id:
                raise ApiError(
                    409,
                    "INSTALLATION_ALREADY_LINKED",
                    "This GitHub App installation is already connected to another workspace.",
                )

            row = await conn.fetchrow(
                """
                insert into public.github_installations (
                  workspace_id, installation_id, account_id, account_login, account_type,
                  repository_selection, permissions, events, status, connected_by_user_id,
                  suspended_at, disconnected_at, last_synced_at
                )
                values (
                  $1::uuid, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb,
                  $9, $10::uuid,
                  case when $9 = 'suspended' then now() else null end,
                  null,
                  now()
                )
                on conflict (installation_id) do update set
                  account_id = excluded.account_id,
                  account_login = excluded.account_login,
                  account_type = excluded.account_type,
                  repository_selection = excluded.repository_selection,
                  permissions = excluded.permissions,
                  events = excluded.events,
                  status = excluded.status,
                  connected_by_user_id = excluded.connected_by_user_id,
                  suspended_at = excluded.suspended_at,
                  disconnected_at = null,
                  last_synced_at = now(),
                  updated_at = now()
                returning id
                """,
                workspace.workspace_id,
                inst.installation_id,
                inst.account_id,
                inst.account_login,
                inst.account_type,
                inst.repository_selection,
                json.dumps(inst.permissions),
                json.dumps(inst.events),
                inst_status,
                user_id,
            )
            assert row is not None
            inst_record_id = str(row["id"])
            await _sync_installation_repos(
                conn,
                workspace_id=workspace.workspace_id,
                inst_record_id=inst_record_id,
                installation_id=inst.installation_id,
                repos=repos,
            )
            await _write_github_audit(
                conn,
                workspace_id=workspace.workspace_id,
                actor_user_id=user_id,
                action="github.installation_connected",
                resource_type="github_installation",
                resource_id=inst_record_id,
                ip=client_ip,
                metadata={
                    "installation_id": inst.installation_id,
                    "account_login": inst.account_login,
                    "account_type": inst.account_type,
                    "repos_count": len(repos),
                },
            )
            out = await _fetch_installation_out(
                conn, workspace_id=workspace.workspace_id, inst_record_id=inst_record_id
            )

    assert out is not None
    logger.info(
        "github installation connected",
        extra={
            "workspace_id": workspace.workspace_id,
            "installation_id": inst.installation_id,
            "repos_count": len(repos),
        },
    )
    return out


@router.post(
    "/github/installations/{installation_record_id}/sync",
    response_model=GitHubInstallationOut,
)
async def sync_github_installation(
    installation_record_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> GitHubInstallationOut:
    parsed_id = parse_uuid(installation_record_id, field_name="installation_record_id")
    client_ip = extract_client_ip(request.client.host if request.client else None)

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        existing = await conn.fetchrow(
            """
            select id, installation_id, status
            from public.github_installations
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            parsed_id,
            workspace.workspace_id,
        )
        if existing is None:
            raise ApiError(404, "NOT_FOUND", "GitHub installation not found.")
        if existing["status"] == "disconnected":
            raise ApiError(
                409,
                "INSTALLATION_DISCONNECTED",
                "GitHub installation is disconnected. Reconnect it from GitHub first.",
            )
        inst_num = int(existing["installation_id"])

    github_client = resolve_github_client(request, required=True)
    assert github_client is not None

    inst = await github_client.get_installation(inst_num)
    repos = await github_client.list_installation_repositories(inst_num)
    next_status: InstallationStatusLiteral = "suspended" if inst.suspended else "connected"

    async with pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute(
                """
                update public.github_installations
                set account_id = $3,
                    account_login = $4,
                    account_type = $5,
                    repository_selection = $6,
                    permissions = $7::jsonb,
                    events = $8::jsonb,
                    status = $9,
                    suspended_at = case
                      when $9 = 'suspended' then coalesce(suspended_at, now())
                      else null
                    end,
                    last_synced_at = now(),
                    updated_at = now()
                where id = $1::uuid and workspace_id = $2::uuid
                """,
                parsed_id,
                workspace.workspace_id,
                inst.account_id,
                inst.account_login,
                inst.account_type,
                inst.repository_selection,
                json.dumps(inst.permissions),
                json.dumps(inst.events),
                next_status,
            )
            await _sync_installation_repos(
                conn,
                workspace_id=workspace.workspace_id,
                inst_record_id=parsed_id,
                installation_id=inst_num,
                repos=repos,
            )
            await _write_github_audit(
                conn,
                workspace_id=workspace.workspace_id,
                actor_user_id=user_id,
                action="github.installation_synced",
                resource_type="github_installation",
                resource_id=parsed_id,
                ip=client_ip,
                metadata={"installation_id": inst_num, "repos_count": len(repos)},
            )
            out = await _fetch_installation_out(
                conn, workspace_id=workspace.workspace_id, inst_record_id=parsed_id
            )

    assert out is not None
    return out


@router.get(
    "/github/installations/{installation_record_id}/repos",
    response_model=RepoConnectionListOut,
)
async def list_installation_repos(
    installation_record_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> RepoConnectionListOut:
    parsed_id = parse_uuid(installation_record_id, field_name="installation_record_id")
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        inst_num = await conn.fetchval(
            """
            select installation_id
            from public.github_installations
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            parsed_id,
            workspace.workspace_id,
        )
        if inst_num is None:
            raise ApiError(404, "NOT_FOUND", "GitHub installation not found.")
        rows = await conn.fetch(
            """
            select id, github_installation_id, installation_id, repo_id,
                   repo_full_name, default_branch, is_private, status, created_at, updated_at
            from public.repo_connections
            where workspace_id = $1::uuid
              and (github_installation_id = $2::uuid or installation_id = $3)
            order by status asc, repo_full_name asc
            """,
            workspace.workspace_id,
            parsed_id,
            int(inst_num),
        )
        linked_map = await _load_linked_domains_map(conn, workspace_id=workspace.workspace_id)
    return RepoConnectionListOut(
        items=[_repo_from_row(r, linked_domains_by_repo=linked_map) for r in rows]
    )


@router.delete(
    "/github/installations/{installation_record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def disconnect_github_installation(
    installation_record_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> Response:
    parsed_id = parse_uuid(installation_record_id, field_name="installation_record_id")
    client_ip = extract_client_ip(request.client.host if request.client else None)
    github_client = resolve_github_client(request, required=False)

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        existing = await conn.fetchrow(
            """
            select id, installation_id, account_login
            from public.github_installations
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            parsed_id,
            workspace.workspace_id,
        )
        if existing is None:
            raise ApiError(404, "NOT_FOUND", "GitHub installation not found.")
        inst_num = int(existing["installation_id"])
        account_login = str(existing["account_login"])

    if github_client is not None:
        try:
            await github_client.delete_installation(inst_num)
        except ApiError as exc:
            # If already removed or upstream unavailable during disconnect, still
            # disconnect locally so workspace owners can revoke access cleanly.
            logger.warning(
                "github installation remote revocation failed",
                extra={
                    "workspace_id": workspace.workspace_id,
                    "installation_id": inst_num,
                    "error_code": exc.code,
                },
            )

    async with pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute(
                """
                update public.github_installations
                set status = 'disconnected',
                    disconnected_at = now(),
                    updated_at = now()
                where id = $1::uuid and workspace_id = $2::uuid
                """,
                parsed_id,
                workspace.workspace_id,
            )
            repo_rows = await conn.fetch(
                """
                update public.repo_connections
                set status = 'disconnected',
                    disconnected_at = now(),
                    updated_at = now()
                where workspace_id = $1::uuid
                  and (github_installation_id = $2::uuid or installation_id = $3)
                returning id
                """,
                workspace.workspace_id,
                parsed_id,
                inst_num,
            )
            if repo_rows:
                repo_ids = [r["id"] for r in repo_rows]
                await conn.execute(
                    """
                    update public.domains
                    set repo_connection_id = null, updated_at = now()
                    where workspace_id = $1::uuid
                      and repo_connection_id = any($2::uuid[])
                    """,
                    workspace.workspace_id,
                    repo_ids,
                )
            await _write_github_audit(
                conn,
                workspace_id=workspace.workspace_id,
                actor_user_id=user_id,
                action="github.installation_disconnected",
                resource_type="github_installation",
                resource_id=parsed_id,
                ip=client_ip,
                metadata={
                    "installation_id": inst_num,
                    "account_login": account_login,
                    "disconnected_repos": len(repo_rows),
                },
            )

    logger.info(
        "github installation disconnected",
        extra={"workspace_id": workspace.workspace_id, "installation_id": inst_num},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/repos", response_model=RepoConnectionListOut)
async def list_workspace_repos(
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> RepoConnectionListOut:
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        rows = await conn.fetch(
            """
            select rc.id, rc.github_installation_id, rc.installation_id, rc.repo_id,
                   rc.repo_full_name, rc.default_branch, rc.is_private,
                   case
                     when gi.status in ('disconnected', 'suspended') then 'disconnected'
                     else rc.status
                   end as status,
                   rc.created_at, rc.updated_at
            from public.repo_connections rc
            left join public.github_installations gi on gi.id = rc.github_installation_id
            where rc.workspace_id = $1::uuid
            order by status asc, rc.repo_full_name asc
            """,
            workspace.workspace_id,
        )
        linked_map = await _load_linked_domains_map(conn, workspace_id=workspace.workspace_id)
    return RepoConnectionListOut(
        items=[_repo_from_row(r, linked_domains_by_repo=linked_map) for r in rows]
    )
