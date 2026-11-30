"""Domain onboarding, ownership verification, consent, and test credentials (plan.md §10.2)."""

from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any, Literal, cast

import asyncpg
from fastapi import APIRouter, Depends, Request, Response, status

from app.auth import get_current_user_id
from app.crypto import encrypt_auth_secret
from app.db import get_pool
from app.errors import ApiError
from app.sanitizer import sanitize_data
from app.schemas import (
    AuthConfigTypeLiteral,
    DomainAuthConfigIn,
    DomainAuthConfigSummaryOut,
    DomainConsentIn,
    DomainConsentOut,
    DomainCreateIn,
    DomainListOut,
    DomainOut,
    DomainRepoConnectionOut,
    DomainRepoLinkIn,
    DomainUpdateIn,
    DomainVerifyIn,
    DomainVerifyOut,
    EnvironmentLiteral,
    RepoStatusLiteral,
    VerificationAttemptOut,
    VerificationChallengeOut,
    VerificationDetailOut,
    VerificationMethodLiteral,
    VerificationStatusLiteral,
)
from app.verification import (
    DnsTxtResolver,
    WellKnownFetcher,
    challenge_record_name,
    challenge_record_value,
    default_dns_resolver,
    default_well_known_fetcher,
    extract_client_ip,
    generate_verification_token,
    normalize_domain_name,
    sha256_hex,
    verify_domain_ownership,
    well_known_url,
)
from app.workspace import parse_uuid, resolve_owner_workspace

logger = logging.getLogger("mirsad.api")

router = APIRouter(prefix="/api/v1/domains", tags=["domains"])


def _build_challenge(
    domain_name: str,
    token: str | None,
    method: VerificationMethodLiteral = "dns_txt",
) -> VerificationChallengeOut | None:
    if not token:
        return None
    record_value = challenge_record_value(token)
    return VerificationChallengeOut(
        method=method,
        record_name=challenge_record_name(domain_name),
        record_value=record_value,
        file_url=well_known_url(domain_name),
        file_content=record_value,
    )


def _domain_from_row(
    row: asyncpg.Record,
    *,
    auth_config: DomainAuthConfigSummaryOut | None = None,
    repo_connection: DomainRepoConnectionOut | None = None,
) -> DomainOut:
    preferred_method = cast(
        VerificationMethodLiteral,
        row["verification_method"] or "dns_txt",
    )
    consent_recorded = row["consent_at"] is not None and row["consent_version"] is not None
    return DomainOut(
        id=str(row["id"]),
        name=str(row["name"]),
        environment=cast(EnvironmentLiteral, str(row["environment"])),
        verification_status=cast(VerificationStatusLiteral, str(row["verification_status"])),
        verified_at=cast(datetime | None, row["verified_at"]),
        verification_method=cast(VerificationMethodLiteral | None, row["verification_method"]),
        verification=_build_challenge(
            str(row["name"]),
            cast(str | None, row["verification_token"]),
            method=preferred_method,
        ),
        consent_required=not consent_recorded,
        consent_recorded=consent_recorded,
        consent_version=cast(str | None, row["consent_version"]),
        consent_at=cast(datetime | None, row["consent_at"]),
        next_scan_at=cast(datetime | None, row["next_scan_at"]),
        auth_config=auth_config,
        repo_connection=repo_connection,
        created_at=cast(datetime, row["created_at"]),
        updated_at=cast(datetime, row["updated_at"]),
    )


def _domain_from_joined_row(row: asyncpg.Record) -> DomainOut:
    auth_summary = (
        DomainAuthConfigSummaryOut(
            configured=True,
            type=cast(AuthConfigTypeLiteral, row["auth_type"]),
            updated_at=cast(datetime | None, row["auth_updated_at"]),
        )
        if row["auth_type"] is not None
        else DomainAuthConfigSummaryOut(configured=False)
    )
    repo_conn = (
        DomainRepoConnectionOut(
            id=str(row["rc_id"]),
            installation_id=int(row["rc_installation_id"]),
            repo_id=int(row["rc_repo_id"]),
            repo_full_name=str(row["rc_repo_full_name"]),
            default_branch=cast(str | None, row["rc_default_branch"]),
            status=cast(
                RepoStatusLiteral,
                "disconnected"
                if row["gi_status"] in ("disconnected", "suspended")
                else str(row["rc_status"]),
            ),
        )
        if row["rc_id"] is not None
        else None
    )
    return _domain_from_row(row, auth_config=auth_summary, repo_connection=repo_conn)


_DOMAIN_SELECT_SQL = """
    select
      d.id, d.name, d.environment, d.verification_status, d.verified_at,
      d.verification_method, d.verification_token, d.consent_version,
      d.consent_at, d.next_scan_at, d.created_at, d.updated_at,
      ac.type as auth_type, ac.updated_at as auth_updated_at,
      rc.id as rc_id, rc.installation_id as rc_installation_id,
      rc.repo_id as rc_repo_id, rc.repo_full_name as rc_repo_full_name,
      rc.default_branch as rc_default_branch, rc.status as rc_status,
      gi.status as gi_status
    from public.domains d
    left join public.domain_auth_configs ac on ac.domain_id = d.id
    left join public.repo_connections rc on rc.id = d.repo_connection_id
    left join public.github_installations gi on gi.id = rc.github_installation_id
"""


async def _fetch_domain_out(
    conn: asyncpg.Connection, *, domain_id: str, workspace_id: str
) -> DomainOut | None:
    row = await conn.fetchrow(
        f"{_DOMAIN_SELECT_SQL} where d.id = $1::uuid and d.workspace_id = $2::uuid",
        domain_id,
        workspace_id,
    )
    return _domain_from_joined_row(row) if row is not None else None


async def _write_audit(
    conn: asyncpg.Connection,
    *,
    workspace_id: str,
    actor_user_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    ip: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    safe_meta = sanitize_data(metadata or {})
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
        json.dumps(safe_meta),
    )


@router.get("", response_model=DomainListOut)
async def list_domains(
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> DomainListOut:
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        rows = await conn.fetch(
            f"""
            {_DOMAIN_SELECT_SQL}
            where d.workspace_id = $1::uuid
            order by d.created_at desc, d.id desc
            """,
            workspace.workspace_id,
        )

    return DomainListOut(items=[_domain_from_joined_row(row) for row in rows])


@router.post("", response_model=DomainOut, status_code=status.HTTP_201_CREATED)
async def create_domain(
    payload: DomainCreateIn,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> DomainOut:
    domain_name = normalize_domain_name(payload.name)
    token = generate_verification_token()
    token_hash = sha256_hex(challenge_record_value(token))
    client_ip = extract_client_ip(request.client.host if request.client else None)

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        async with conn.transaction():
            limits = await conn.fetchrow(
                """
                select domains_limit
                from public.plan_limits
                where workspace_id = $1::uuid
                for update
                """,
                workspace.workspace_id,
            )
            domains_limit = int(limits["domains_limit"]) if limits else 2
            domains_used = await conn.fetchval(
                "select count(*) from public.domains where workspace_id = $1::uuid",
                workspace.workspace_id,
            )
            if int(domains_used or 0) >= domains_limit:
                raise ApiError(
                    409,
                    "DOMAIN_LIMIT_REACHED",
                    f"Workspace domain limit ({domains_limit}) reached.",
                    {"domains_limit": domains_limit},
                )

            try:
                row = await conn.fetchrow(
                    """
                    insert into public.domains (
                      workspace_id, name, environment, verification_status, verification_token
                    )
                    values ($1::uuid, $2, $3::public.environment, 'pending', $4)
                    returning
                      id, name, environment, verification_status, verified_at,
                      verification_method, verification_token, consent_version,
                      consent_at, next_scan_at, created_at, updated_at
                    """,
                    workspace.workspace_id,
                    domain_name,
                    payload.environment,
                    token,
                )
            except asyncpg.UniqueViolationError as exc:
                raise ApiError(
                    409,
                    "DOMAIN_ALREADY_CLAIMED",
                    "This domain is already registered.",
                ) from exc

            assert row is not None
            domain_id = str(row["id"])
            await conn.execute(
                """
                insert into public.domain_verifications (
                  domain_id, method, token_hash, status
                )
                values ($1::uuid, 'dns_txt', $2, 'pending')
                """,
                domain_id,
                token_hash,
            )
            await _write_audit(
                conn,
                workspace_id=workspace.workspace_id,
                actor_user_id=user_id,
                action="domain.created",
                resource_type="domain",
                resource_id=domain_id,
                ip=client_ip,
                metadata={"domain_name": domain_name, "environment": payload.environment},
            )

    logger.info(
        "domain created",
        extra={
            "workspace_id": workspace.workspace_id,
            "domain_id": domain_id,
            "environment": payload.environment,
        },
    )
    return _domain_from_row(row, auth_config=DomainAuthConfigSummaryOut(configured=False))


@router.get("/{domain_id}", response_model=DomainOut)
async def get_domain(
    domain_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> DomainOut:
    parsed_id = parse_uuid(domain_id, field_name="domain_id")
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        domain = await _fetch_domain_out(
            conn, domain_id=parsed_id, workspace_id=workspace.workspace_id
        )
    if domain is None:
        raise ApiError(404, "NOT_FOUND", "Domain not found.")
    return domain


@router.patch("/{domain_id}", response_model=DomainOut)
async def update_domain(
    domain_id: str,
    payload: DomainUpdateIn,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> DomainOut:
    parsed_id = parse_uuid(domain_id, field_name="domain_id")
    updates = payload.model_fields_set
    if not updates:
        raise ApiError(422, "VALIDATION_ERROR", "At least one field must be provided.")

    client_ip = extract_client_ip(request.client.host if request.client else None)
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        async with conn.transaction():
            existing = await conn.fetchrow(
                """
                select id, name, environment, next_scan_at
                from public.domains
                where id = $1::uuid and workspace_id = $2::uuid
                for update
                """,
                parsed_id,
                workspace.workspace_id,
            )
            if existing is None:
                raise ApiError(404, "NOT_FOUND", "Domain not found.")

            new_env = (
                payload.environment
                if "environment" in updates and payload.environment is not None
                else str(existing["environment"])
            )
            new_next_scan = (
                payload.next_scan_at if "next_scan_at" in updates else existing["next_scan_at"]
            )

            if new_env == "production" and str(existing["environment"]) != "production":
                active_deep = await conn.fetchval(
                    """
                    select id from public.scans
                    where domain_id = $1::uuid
                      and workspace_id = $2::uuid
                      and status in ('queued', 'running')
                      and policy_mode = 'deep'
                    limit 1
                    """,
                    parsed_id,
                    workspace.workspace_id,
                )
                if active_deep is not None:
                    raise ApiError(
                        409,
                        "SCAN_ALREADY_RUNNING",
                        "Cannot switch domain to production while a Deep Mode scan is active.",
                    )

            await conn.execute(
                """
                update public.domains
                set environment = $3::public.environment,
                    next_scan_at = $4,
                    updated_at = now()
                where id = $1::uuid and workspace_id = $2::uuid
                """,
                parsed_id,
                workspace.workspace_id,
                new_env,
                new_next_scan,
            )
            await _write_audit(
                conn,
                workspace_id=workspace.workspace_id,
                actor_user_id=user_id,
                action="domain.updated",
                resource_type="domain",
                resource_id=parsed_id,
                ip=client_ip,
                metadata={"environment": new_env},
            )
        domain = await _fetch_domain_out(
            conn, domain_id=parsed_id, workspace_id=workspace.workspace_id
        )
    assert domain is not None
    return domain


@router.delete("/{domain_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_domain(
    domain_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> Response:
    parsed_id = parse_uuid(domain_id, field_name="domain_id")
    client_ip = extract_client_ip(request.client.host if request.client else None)
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        async with conn.transaction():
            row = await conn.fetchrow(
                """
                select id, name from public.domains
                where id = $1::uuid and workspace_id = $2::uuid
                for update
                """,
                parsed_id,
                workspace.workspace_id,
            )
            if row is None:
                raise ApiError(404, "NOT_FOUND", "Domain not found.")

            # Cancel active scans/jobs before cascade delete so workers notice immediately.
            await conn.execute(
                """
                update public.scan_jobs
                set status = 'cancelled', finished_at = now(), updated_at = now()
                where workspace_id = $1::uuid
                  and scan_id in (
                    select id from public.scans
                    where domain_id = $2::uuid and workspace_id = $1::uuid
                      and status in ('queued', 'running')
                  )
                  and status in ('queued', 'leased')
                """,
                workspace.workspace_id,
                parsed_id,
            )
            await conn.execute(
                """
                update public.scans
                set status = 'cancelled', finished_at = now(), updated_at = now()
                where domain_id = $1::uuid
                  and workspace_id = $2::uuid
                  and status in ('queued', 'running')
                """,
                parsed_id,
                workspace.workspace_id,
            )
            await conn.execute(
                "delete from public.domains where id = $1::uuid and workspace_id = $2::uuid",
                parsed_id,
                workspace.workspace_id,
            )
            await _write_audit(
                conn,
                workspace_id=workspace.workspace_id,
                actor_user_id=user_id,
                action="domain.deleted",
                resource_type="domain",
                resource_id=parsed_id,
                ip=client_ip,
                metadata={"domain_name": str(row["name"])},
            )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{domain_id}/verification", response_model=VerificationDetailOut)
async def get_domain_verification(
    domain_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> VerificationDetailOut:
    parsed_id = parse_uuid(domain_id, field_name="domain_id")
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        domain = await conn.fetchrow(
            """
            select id, name, verification_status, verified_at,
                   verification_method, verification_token
            from public.domains
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            parsed_id,
            workspace.workspace_id,
        )
        if domain is None:
            raise ApiError(404, "NOT_FOUND", "Domain not found.")

        token = cast(str | None, domain["verification_token"])
        if not token:
            token = generate_verification_token()
            await conn.execute(
                """
                update public.domains
                set verification_token = $3, updated_at = now()
                where id = $1::uuid and workspace_id = $2::uuid
                """,
                parsed_id,
                workspace.workspace_id,
                token,
            )

        attempts_rows = await conn.fetch(
            """
            select id, method, status, checked_at, failure_reason, created_at
            from public.domain_verifications
            where domain_id = $1::uuid
            order by created_at desc
            limit 20
            """,
            parsed_id,
        )

    domain_name = str(domain["name"])
    dns_challenge = _build_challenge(domain_name, token, method="dns_txt")
    file_challenge = _build_challenge(domain_name, token, method="well_known_file")
    assert dns_challenge is not None and file_challenge is not None

    return VerificationDetailOut(
        domain_id=parsed_id,
        domain_name=domain_name,
        verification_status=cast(VerificationStatusLiteral, str(domain["verification_status"])),
        verified_at=cast(datetime | None, domain["verified_at"]),
        verification_method=cast(VerificationMethodLiteral | None, domain["verification_method"]),
        dns_txt=dns_challenge,
        well_known_file=file_challenge,
        attempts=[
            VerificationAttemptOut(
                id=str(attempt["id"]),
                method=cast(VerificationMethodLiteral, str(attempt["method"])),
                status=cast(VerificationStatusLiteral, str(attempt["status"])),
                checked_at=cast(datetime | None, attempt["checked_at"]),
                failure_reason=cast(str | None, attempt["failure_reason"]),
                created_at=cast(datetime, attempt["created_at"]),
            )
            for attempt in attempts_rows
        ],
    )


@router.post("/{domain_id}/verify", response_model=DomainVerifyOut)
async def verify_domain(
    domain_id: str,
    payload: DomainVerifyIn,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> DomainVerifyOut:
    parsed_id = parse_uuid(domain_id, field_name="domain_id")
    client_ip = extract_client_ip(request.client.host if request.client else None)
    dns_resolver: DnsTxtResolver = getattr(
        request.app.state, "dns_txt_resolver", None
    ) or default_dns_resolver()
    well_known_fetcher: WellKnownFetcher = getattr(
        request.app.state, "well_known_fetcher", None
    ) or default_well_known_fetcher()

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        domain = await conn.fetchrow(
            """
            select id, name, verification_status, verified_at, verification_token
            from public.domains
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            parsed_id,
            workspace.workspace_id,
        )
        if domain is None:
            raise ApiError(404, "NOT_FOUND", "Domain not found.")

        token = cast(str | None, domain["verification_token"])
        if not token:
            token = generate_verification_token()
            await conn.execute(
                """
                update public.domains
                set verification_token = $3, updated_at = now()
                where id = $1::uuid and workspace_id = $2::uuid
                """,
                parsed_id,
                workspace.workspace_id,
                token,
            )

    domain_name = str(domain["name"])
    check_result = await verify_domain_ownership(
        domain_name=domain_name,
        method=payload.method,
        expected_token=token,
        dns_resolver=dns_resolver,
        well_known_fetcher=well_known_fetcher,
    )
    attempt_status: Literal["verified", "failed"] = (
        "verified" if check_result.verified else "failed"
    )
    token_hash = sha256_hex(challenge_record_value(token))

    async with pool.acquire() as conn:
        async with conn.transaction():
            attempt_row = await conn.fetchrow(
                """
                insert into public.domain_verifications (
                  domain_id, method, token_hash, status, checked_at, failure_reason, proof_hash
                )
                values (
                  $1::uuid, $2::public.verification_method, $3,
                  $4::public.verification_status, now(), $5, $6
                )
                returning checked_at
                """,
                parsed_id,
                payload.method,
                token_hash,
                attempt_status,
                check_result.failure_reason,
                check_result.proof_hash,
            )
            assert attempt_row is not None
            checked_at = cast(datetime, attempt_row["checked_at"])

            if check_result.verified:
                updated = await conn.fetchrow(
                    """
                    update public.domains
                    set verification_status = 'verified',
                        verified_at = now(),
                        verification_method = $3::public.verification_method,
                        updated_at = now()
                    where id = $1::uuid and workspace_id = $2::uuid
                    returning verification_status, verified_at
                    """,
                    parsed_id,
                    workspace.workspace_id,
                    payload.method,
                )
                await _write_audit(
                    conn,
                    workspace_id=workspace.workspace_id,
                    actor_user_id=user_id,
                    action="domain.verified",
                    resource_type="domain",
                    resource_id=parsed_id,
                    ip=client_ip,
                    metadata={"domain_name": domain_name, "method": payload.method},
                )
            else:
                updated = await conn.fetchrow(
                    """
                    update public.domains
                    set verification_status = case
                          when verification_status = 'verified' then verification_status
                          else 'failed'::public.verification_status
                        end,
                        updated_at = now()
                    where id = $1::uuid and workspace_id = $2::uuid
                    returning verification_status, verified_at
                    """,
                    parsed_id,
                    workspace.workspace_id,
                )
                await _write_audit(
                    conn,
                    workspace_id=workspace.workspace_id,
                    actor_user_id=user_id,
                    action="domain.verification_failed",
                    resource_type="domain",
                    resource_id=parsed_id,
                    ip=client_ip,
                    metadata={
                        "domain_name": domain_name,
                        "method": payload.method,
                        "failure_reason": check_result.failure_reason,
                    },
                )

    assert updated is not None
    logger.info(
        "domain verification checked",
        extra={
            "workspace_id": workspace.workspace_id,
            "domain_id": parsed_id,
            "method": payload.method,
            "verified": check_result.verified,
            "failure_reason": check_result.failure_reason,
        },
    )
    return DomainVerifyOut(
        domain_id=parsed_id,
        method=payload.method,
        verification_status=cast(VerificationStatusLiteral, str(updated["verification_status"])),
        verified=check_result.verified,
        verified_at=cast(datetime | None, updated["verified_at"]),
        failure_reason=check_result.failure_reason,
        checked_at=checked_at,
    )


@router.post("/{domain_id}/consent", response_model=DomainConsentOut)
async def record_domain_consent(
    domain_id: str,
    payload: DomainConsentIn,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> DomainConsentOut:
    parsed_id = parse_uuid(domain_id, field_name="domain_id")
    if payload.accepted is not True:
        raise ApiError(
            422,
            "CONSENT_REQUIRED",
            "Explicit acceptance of the Rules of Engagement is required before scanning.",
        )

    active_version = request.app.state.settings.consent_version
    if payload.consent_version.strip() != active_version:
        raise ApiError(
            422,
            "INVALID_CONSENT_VERSION",
            "Consent version does not match the active Rules of Engagement.",
            {"expected_version": active_version},
        )

    client_ip = extract_client_ip(request.client.host if request.client else None)
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        async with conn.transaction():
            updated = await conn.fetchrow(
                """
                update public.domains
                set consent_version = $3,
                    consent_at = now(),
                    consent_ip = $4::inet,
                    updated_at = now()
                where id = $1::uuid and workspace_id = $2::uuid
                returning id, name, consent_version, consent_at
                """,
                parsed_id,
                workspace.workspace_id,
                active_version,
                client_ip,
            )
            if updated is None:
                raise ApiError(404, "NOT_FOUND", "Domain not found.")
            await _write_audit(
                conn,
                workspace_id=workspace.workspace_id,
                actor_user_id=user_id,
                action="domain.consent_recorded",
                resource_type="domain",
                resource_id=parsed_id,
                ip=client_ip,
                metadata={
                    "domain_name": str(updated["name"]),
                    "consent_version": active_version,
                },
            )

    return DomainConsentOut(
        domain_id=parsed_id,
        consent_recorded=True,
        consent_version=str(updated["consent_version"]),
        consent_at=cast(datetime, updated["consent_at"]),
    )


@router.put("/{domain_id}/auth-config", response_model=DomainAuthConfigSummaryOut)
async def set_domain_auth_config(
    domain_id: str,
    payload: DomainAuthConfigIn,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> DomainAuthConfigSummaryOut:
    parsed_id = parse_uuid(domain_id, field_name="domain_id")
    client_ip = extract_client_ip(request.client.host if request.client else None)
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        domain_exists = await conn.fetchval(
            "select 1 from public.domains where id = $1::uuid and workspace_id = $2::uuid",
            parsed_id,
            workspace.workspace_id,
        )
        if domain_exists is None:
            raise ApiError(404, "NOT_FOUND", "Domain not found.")

        encrypted = encrypt_auth_secret(
            payload.value,
            raw_key=request.app.state.settings.encryption_key,
            workspace_id=workspace.workspace_id,
            domain_id=parsed_id,
            config_type=payload.type,
        )
        async with conn.transaction():
            row = await conn.fetchrow(
                """
                insert into public.domain_auth_configs (domain_id, type, encrypted_value)
                values ($1::uuid, $2, $3)
                on conflict (domain_id) do update set
                  type = excluded.type,
                  encrypted_value = excluded.encrypted_value,
                  updated_at = now()
                returning type, updated_at
                """,
                parsed_id,
                payload.type,
                encrypted,
            )
            await _write_audit(
                conn,
                workspace_id=workspace.workspace_id,
                actor_user_id=user_id,
                action="domain.auth_config_updated",
                resource_type="domain",
                resource_id=parsed_id,
                ip=client_ip,
                metadata={"type": payload.type},
            )
    assert row is not None
    return DomainAuthConfigSummaryOut(
        configured=True,
        type=cast(AuthConfigTypeLiteral, str(row["type"])),
        updated_at=cast(datetime, row["updated_at"]),
    )


@router.delete("/{domain_id}/auth-config", status_code=status.HTTP_204_NO_CONTENT)
async def delete_domain_auth_config(
    domain_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> Response:
    parsed_id = parse_uuid(domain_id, field_name="domain_id")
    client_ip = extract_client_ip(request.client.host if request.client else None)
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        domain_exists = await conn.fetchval(
            "select 1 from public.domains where id = $1::uuid and workspace_id = $2::uuid",
            parsed_id,
            workspace.workspace_id,
        )
        if domain_exists is None:
            raise ApiError(404, "NOT_FOUND", "Domain not found.")
        async with conn.transaction():
            await conn.execute(
                "delete from public.domain_auth_configs where domain_id = $1::uuid",
                parsed_id,
            )
            await _write_audit(
                conn,
                workspace_id=workspace.workspace_id,
                actor_user_id=user_id,
                action="domain.auth_config_cleared",
                resource_type="domain",
                resource_id=parsed_id,
                ip=client_ip,
                metadata={},
            )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{domain_id}/repo", response_model=DomainOut)
async def link_domain_repo(
    domain_id: str,
    payload: DomainRepoLinkIn,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> DomainOut:
    parsed_id = parse_uuid(domain_id, field_name="domain_id")
    parsed_repo_conn_id = (
        parse_uuid(payload.repo_connection_id, field_name="repo_connection_id")
        if payload.repo_connection_id
        else None
    )
    client_ip = extract_client_ip(request.client.host if request.client else None)

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        async with conn.transaction():
            domain_row = await conn.fetchrow(
                """
                select id, name, verification_status, verified_at
                from public.domains
                where id = $1::uuid and workspace_id = $2::uuid
                for update
                """,
                parsed_id,
                workspace.workspace_id,
            )
            if domain_row is None:
                raise ApiError(404, "NOT_FOUND", "Domain not found.")
            if domain_row["verification_status"] != "verified" or domain_row["verified_at"] is None:
                raise ApiError(
                    422,
                    "DOMAIN_NOT_VERIFIED",
                    "Verify domain ownership before linking a repository.",
                    {"domain_id": parsed_id},
                )

            if parsed_repo_conn_id is not None:
                repo_row = await conn.fetchrow(
                    """
                    select rc.id, rc.repo_full_name, rc.status, gi.status as gi_status
                    from public.repo_connections rc
                    left join public.github_installations gi on gi.id = rc.github_installation_id
                    where rc.id = $1::uuid and rc.workspace_id = $2::uuid
                    """,
                    parsed_repo_conn_id,
                    workspace.workspace_id,
                )
            else:
                repo_row = await conn.fetchrow(
                    """
                    select rc.id, rc.repo_full_name, rc.status, gi.status as gi_status
                    from public.repo_connections rc
                    left join public.github_installations gi on gi.id = rc.github_installation_id
                    where rc.workspace_id = $1::uuid
                      and rc.installation_id = $2
                      and rc.repo_id = $3
                    """,
                    workspace.workspace_id,
                    payload.installation_id,
                    payload.repo_id,
                )

            if repo_row is None:
                raise ApiError(404, "NOT_FOUND", "Repository connection not found.")
            if repo_row["status"] != "connected":
                raise ApiError(
                    409,
                    "REPO_DISCONNECTED",
                    "This repository connection is disconnected. Reconnect GitHub first.",
                )
            if repo_row["gi_status"] == "suspended":
                raise ApiError(
                    409,
                    "INSTALLATION_SUSPENDED",
                    "GitHub App installation is suspended on GitHub.",
                )
            if repo_row["gi_status"] == "disconnected":
                raise ApiError(
                    409,
                    "INSTALLATION_DISCONNECTED",
                    "GitHub App installation is disconnected.",
                )

            repo_conn_id = str(repo_row["id"])
            await conn.execute(
                """
                update public.domains
                set repo_connection_id = $3::uuid, updated_at = now()
                where id = $1::uuid and workspace_id = $2::uuid
                """,
                parsed_id,
                workspace.workspace_id,
                repo_conn_id,
            )
            await _write_audit(
                conn,
                workspace_id=workspace.workspace_id,
                actor_user_id=user_id,
                action="domain.repo_linked",
                resource_type="domain",
                resource_id=parsed_id,
                ip=client_ip,
                metadata={
                    "domain_name": str(domain_row["name"]),
                    "repo_connection_id": repo_conn_id,
                    "repo_full_name": str(repo_row["repo_full_name"]),
                },
            )
        domain = await _fetch_domain_out(
            conn, domain_id=parsed_id, workspace_id=workspace.workspace_id
        )

    assert domain is not None
    logger.info(
        "domain repository linked",
        extra={
            "workspace_id": workspace.workspace_id,
            "domain_id": parsed_id,
            "repo_connection_id": repo_conn_id,
        },
    )
    return domain


@router.delete("/{domain_id}/repo", status_code=status.HTTP_204_NO_CONTENT)
async def unlink_domain_repo(
    domain_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> Response:
    parsed_id = parse_uuid(domain_id, field_name="domain_id")
    client_ip = extract_client_ip(request.client.host if request.client else None)

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        async with conn.transaction():
            row = await conn.fetchrow(
                """
                select id, name, repo_connection_id
                from public.domains
                where id = $1::uuid and workspace_id = $2::uuid
                for update
                """,
                parsed_id,
                workspace.workspace_id,
            )
            if row is None:
                raise ApiError(404, "NOT_FOUND", "Domain not found.")
            prev_repo_id = str(row["repo_connection_id"]) if row["repo_connection_id"] else None
            await conn.execute(
                """
                update public.domains
                set repo_connection_id = null, updated_at = now()
                where id = $1::uuid and workspace_id = $2::uuid
                """,
                parsed_id,
                workspace.workspace_id,
            )
            await _write_audit(
                conn,
                workspace_id=workspace.workspace_id,
                actor_user_id=user_id,
                action="domain.repo_unlinked",
                resource_type="domain",
                resource_id=parsed_id,
                ip=client_ip,
                metadata={
                    "domain_name": str(row["name"]),
                    "previous_repo_connection_id": prev_repo_id,
                },
            )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
