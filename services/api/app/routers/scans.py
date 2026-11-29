"""Scan creation, history, detail, cancellation, and events (plan.md §10.2, §10.3)."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, cast

import asyncpg
from fastapi import APIRouter, Depends, Header, Query, Request, status
from fastapi.responses import JSONResponse

from app.auth import get_current_user_id
from app.db import get_pool
from app.errors import ApiError
from app.pagination import decode_cursor, encode_cursor
from app.sanitizer import sanitize_data
from app.schemas import (
    EnvironmentLiteral,
    PolicyModeLiteral,
    ScanCreateIn,
    ScanCreateOut,
    ScanEventListOut,
    ScanEventOut,
    ScanListOut,
    ScanModeLiteral,
    ScanOut,
    ScanQuotaOut,
    ScanStatusLiteral,
    ScanTriggerLiteral,
)
from app.verification import extract_client_ip
from app.workspace import parse_uuid, resolve_owner_workspace

logger = logging.getLogger("mirsad.api")

router = APIRouter(prefix="/api/v1", tags=["scans"])


def _parse_jsonb(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, str):
        decoded = json.loads(value)
        return decoded if isinstance(decoded, dict) else None
    if isinstance(value, dict):
        return value
    return None


def _scan_from_row(row: asyncpg.Record) -> ScanOut:
    return ScanOut(
        id=str(row["id"]),
        domain_id=str(row["domain_id"]),
        mode=cast(ScanModeLiteral, str(row["mode"])),
        policy_mode=cast(PolicyModeLiteral, str(row["policy_mode"])),
        environment=cast(EnvironmentLiteral, str(row["environment"])),
        trigger=cast(ScanTriggerLiteral, str(row["trigger"])),
        status=cast(ScanStatusLiteral, str(row["status"])),
        started_at=cast(datetime | None, row["started_at"]),
        finished_at=cast(datetime | None, row["finished_at"]),
        coverage=_parse_jsonb(row["coverage"]),
        score_before=cast(int | None, row["score_before"]),
        score_after=cast(int | None, row["score_after"]),
        llm_tokens=int(row["llm_tokens"] or 0),
        llm_calls=int(row["llm_calls"] or 0),
        cost_estimate_usd=float(row["cost_estimate_usd"] or 0),
        deterministic_ratio=(
            float(row["deterministic_ratio"])
            if row["deterministic_ratio"] is not None
            else None
        ),
        parent_scan_id=str(row["parent_scan_id"]) if row["parent_scan_id"] else None,
        target_finding_id=(
            str(row["target_finding_id"]) if row["target_finding_id"] else None
        ),
        error_code=cast(str | None, row["error_code"]),
        error_message=cast(str | None, row["error_message"]),
        created_at=cast(datetime, row["created_at"]),
        updated_at=cast(datetime, row["updated_at"]),
    )


def _advance_monthly_window(period_end: datetime, now_utc: datetime) -> tuple[datetime, datetime]:
    start = period_end
    end = start + timedelta(days=30)
    while end <= now_utc:
        start = end
        end = start + timedelta(days=30)
    return start, end


@router.post("/domains/{domain_id}/scans", response_model=ScanCreateOut)
async def create_scan(
    domain_id: str,
    payload: ScanCreateIn,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    user_id: str = Depends(get_current_user_id),
) -> JSONResponse:
    parsed_domain_id = parse_uuid(domain_id, field_name="domain_id")
    normalized_idem = idempotency_key.strip() if idempotency_key else None
    if normalized_idem is not None and (not normalized_idem or len(normalized_idem) > 128):
        raise ApiError(422, "VALIDATION_ERROR", "Idempotency-Key must be 1..128 characters.")

    parsed_target_finding: str | None = None
    if payload.trigger == "reverify":
        if not payload.target_finding_id:
            raise ApiError(
                422,
                "VALIDATION_ERROR",
                "target_finding_id is required for reverify scans.",
            )
        parsed_target_finding = parse_uuid(
            payload.target_finding_id, field_name="target_finding_id"
        )
    elif payload.target_finding_id is not None:
        raise ApiError(
            422,
            "VALIDATION_ERROR",
            "target_finding_id is only allowed for reverify scans.",
        )

    client_ip = extract_client_ip(request.client.host if request.client else None)
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        async with conn.transaction():
            domain = await conn.fetchrow(
                """
                select id, name, environment, verification_status, verified_at,
                       consent_version, consent_at, repo_connection_id
                from public.domains
                where id = $1::uuid and workspace_id = $2::uuid
                for share
                """,
                parsed_domain_id,
                workspace.workspace_id,
            )
            if domain is None:
                raise ApiError(404, "NOT_FOUND", "Domain not found.")

            # Hard invariant 1: Ownership must be verified before scan creation.
            if domain["verification_status"] != "verified" or domain["verified_at"] is None:
                raise ApiError(
                    422,
                    "DOMAIN_NOT_VERIFIED",
                    "Verify domain ownership before running a scan.",
                    {"domain_id": parsed_domain_id},
                )

            # Hard invariant 2: Recorded consent must exist before scan creation.
            if domain["consent_at"] is None or not domain["consent_version"]:
                raise ApiError(
                    422,
                    "CONSENT_REQUIRED",
                    "Record Rules of Engagement consent before running a scan.",
                    {"domain_id": parsed_domain_id},
                )

            env = str(domain["environment"])
            policy_mode: PolicyModeLiteral = (
                payload.policy_mode
                if payload.policy_mode is not None
                else ("safe" if env == "production" else "deep")
            )

            # Hard invariant 3: Deep Mode is strictly forbidden on production targets.
            if env == "production" and policy_mode == "deep":
                raise ApiError(
                    422,
                    "MODE_NOT_ALLOWED",
                    "Deep Mode is not allowed on production targets.",
                    {"domain_id": parsed_domain_id, "environment": env},
                )

            if payload.mode == "grey_box" and domain["repo_connection_id"] is None:
                raise ApiError(
                    422,
                    "REPO_NOT_CONNECTED",
                    "Connect a GitHub repository before starting a grey-box scan.",
                    {"domain_id": parsed_domain_id},
                )

            if parsed_target_finding is not None:
                finding_ok = await conn.fetchval(
                    """
                    select 1 from public.findings
                    where id = $1::uuid and workspace_id = $2::uuid and domain_id = $3::uuid
                    """,
                    parsed_target_finding,
                    workspace.workspace_id,
                    parsed_domain_id,
                )
                if finding_ok is None:
                    raise ApiError(404, "NOT_FOUND", "Target finding not found for this domain.")

            limits = await conn.fetchrow(
                """
                select scans_per_month, scans_used, period_start, period_end
                from public.plan_limits
                where workspace_id = $1::uuid
                for update
                """,
                workspace.workspace_id,
            )
            if limits is None:
                raise ApiError(503, "DEPENDENCY_UNAVAILABLE", "Workspace plan limits not found.")

            scans_per_month = int(limits["scans_per_month"])
            scans_used = int(limits["scans_used"])
            period_end = cast(datetime, limits["period_end"])
            now_utc = datetime.now(UTC)
            if period_end <= now_utc:
                new_start, new_end = _advance_monthly_window(period_end, now_utc)
                await conn.execute(
                    """
                    update public.plan_limits
                    set scans_used = 0, period_start = $2, period_end = $3, updated_at = now()
                    where workspace_id = $1::uuid
                    """,
                    workspace.workspace_id,
                    new_start,
                    new_end,
                )
                scans_used = 0
                period_end = new_end

            if normalized_idem is not None:
                existing_scan = await conn.fetchrow(
                    """
                    select id, domain_id, status, mode, policy_mode, environment, trigger
                    from public.scans
                    where workspace_id = $1::uuid and idempotency_key = $2
                    """,
                    workspace.workspace_id,
                    normalized_idem,
                )
                if existing_scan is not None:
                    if (
                        str(existing_scan["domain_id"]) != parsed_domain_id
                        or str(existing_scan["mode"]) != payload.mode
                        or str(existing_scan["policy_mode"]) != policy_mode
                        or str(existing_scan["trigger"]) != payload.trigger
                    ):
                        raise ApiError(
                            409,
                            "IDEMPOTENCY_CONFLICT",
                            "Idempotency-Key was already used with different scan parameters.",
                        )
                    replay = ScanCreateOut(
                        scan_id=str(existing_scan["id"]),
                        domain_id=parsed_domain_id,
                        status=cast(ScanStatusLiteral, str(existing_scan["status"])),
                        mode=cast(ScanModeLiteral, str(existing_scan["mode"])),
                        policy_mode=cast(PolicyModeLiteral, str(existing_scan["policy_mode"])),
                        environment=cast(EnvironmentLiteral, str(existing_scan["environment"])),
                        trigger=cast(ScanTriggerLiteral, str(existing_scan["trigger"])),
                        quota=ScanQuotaOut(
                            used=scans_used,
                            limit=scans_per_month,
                            period_end=period_end,
                        ),
                    )
                    return JSONResponse(status_code=200, content=replay.model_dump(mode="json"))

            active_scan = await conn.fetchval(
                """
                select id from public.scans
                where workspace_id = $1::uuid and status in ('queued', 'running')
                limit 1
                """,
                workspace.workspace_id,
            )
            if active_scan is not None:
                raise ApiError(
                    409,
                    "SCAN_ALREADY_RUNNING",
                    "Another scan is already queued or running for this workspace.",
                    {"active_scan_id": str(active_scan)},
                )

            if scans_used >= scans_per_month:
                raise ApiError(
                    409,
                    "QUOTA_EXCEEDED",
                    "Monthly workspace scan quota reached.",
                    {
                        "used": scans_used,
                        "limit": scans_per_month,
                        "period_end": period_end.isoformat(),
                    },
                )

            new_used = scans_used + 1
            await conn.execute(
                """
                update public.plan_limits
                set scans_used = $2, updated_at = now()
                where workspace_id = $1::uuid
                """,
                workspace.workspace_id,
                new_used,
            )

            try:
                scan_row = await conn.fetchrow(
                    """
                    insert into public.scans (
                      workspace_id, domain_id, repo_connection_id, mode, policy_mode,
                      environment, trigger, status, target_finding_id, idempotency_key
                    )
                    values (
                      $1::uuid, $2::uuid, $3::uuid, $4::public.scan_mode, $5,
                      $6::public.environment, $7::public.scan_trigger, 'queued',
                      $8::uuid, $9
                    )
                    returning id, status
                    """,
                    workspace.workspace_id,
                    parsed_domain_id,
                    domain["repo_connection_id"] if payload.mode == "grey_box" else None,
                    payload.mode,
                    policy_mode,
                    env,
                    payload.trigger,
                    parsed_target_finding,
                    normalized_idem,
                )
            except asyncpg.UniqueViolationError as exc:
                raise ApiError(
                    409,
                    "SCAN_ALREADY_RUNNING",
                    "Another scan is already queued or running for this workspace.",
                ) from exc

            assert scan_row is not None
            scan_id = str(scan_row["id"])
            await conn.execute(
                """
                insert into public.scan_jobs (
                  scan_id, workspace_id, status, priority, attempts, max_attempts
                )
                values ($1::uuid, $2::uuid, 'queued', 0, 0, 3)
                """,
                scan_id,
                workspace.workspace_id,
            )
            await conn.execute(
                """
                insert into public.scan_events (scan_id, phase, level, message, metadata)
                values ($1::uuid, 'queued', 'info', 'Scan queued.', $2::jsonb)
                """,
                scan_id,
                json.dumps({"policy_mode": policy_mode, "environment": env}),
            )
            await conn.execute(
                """
                insert into public.audit_logs (
                  workspace_id, actor_user_id, action, resource_type, resource_id, ip, metadata
                )
                values ($1::uuid, $2::uuid, 'scan.created', 'scan', $3::uuid, $4::inet, $5::jsonb)
                """,
                workspace.workspace_id,
                user_id,
                scan_id,
                client_ip,
                json.dumps(
                    sanitize_data(
                        {
                            "domain_id": parsed_domain_id,
                            "domain_name": str(domain["name"]),
                            "mode": payload.mode,
                            "policy_mode": policy_mode,
                            "trigger": payload.trigger,
                        }
                    )
                ),
            )

    logger.info(
        "scan queued",
        extra={
            "workspace_id": workspace.workspace_id,
            "domain_id": parsed_domain_id,
            "scan_id": scan_id,
            "policy_mode": policy_mode,
        },
    )
    created = ScanCreateOut(
        scan_id=scan_id,
        domain_id=parsed_domain_id,
        status="queued",
        mode=payload.mode,
        policy_mode=policy_mode,
        environment=cast(EnvironmentLiteral, env),
        trigger=payload.trigger,
        quota=ScanQuotaOut(used=new_used, limit=scans_per_month, period_end=period_end),
    )
    return JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content=created.model_dump(mode="json"),
    )


@router.get("/domains/{domain_id}/scans", response_model=ScanListOut)
async def list_domain_scans(
    domain_id: str,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    cursor: Annotated[str | None, Query()] = None,
    scan_status: Annotated[ScanStatusLiteral | None, Query(alias="status")] = None,
    trigger: Annotated[ScanTriggerLiteral | None, Query()] = None,
    user_id: str = Depends(get_current_user_id),
) -> ScanListOut:
    parsed_domain_id = parse_uuid(domain_id, field_name="domain_id")
    decoded = decode_cursor(cursor)

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        domain_exists = await conn.fetchval(
            "select 1 from public.domains where id = $1::uuid and workspace_id = $2::uuid",
            parsed_domain_id,
            workspace.workspace_id,
        )
        if domain_exists is None:
            raise ApiError(404, "NOT_FOUND", "Domain not found.")

        clauses = ["workspace_id = $1::uuid", "domain_id = $2::uuid"]
        params: list[Any] = [workspace.workspace_id, parsed_domain_id]

        if scan_status is not None:
            params.append(scan_status)
            clauses.append(f"status = ${len(params)}::public.scan_status")
        if trigger is not None:
            params.append(trigger)
            clauses.append(f"trigger = ${len(params)}::public.scan_trigger")
        if decoded is not None:
            params.append(decoded[0])
            ts_idx = len(params)
            params.append(decoded[1])
            id_idx = len(params)
            clauses.append(f"(created_at, id) < (${ts_idx}::timestamptz, ${id_idx}::uuid)")

        params.append(limit + 1)
        limit_idx = len(params)
        sql = f"""
            select
              id, domain_id, mode, policy_mode, environment, trigger, status,
              started_at, finished_at, coverage, score_before, score_after,
              llm_tokens, llm_calls, cost_estimate_usd, deterministic_ratio,
              parent_scan_id, target_finding_id, error_code, error_message,
              created_at, updated_at
            from public.scans
            where {" and ".join(clauses)}
            order by created_at desc, id desc
            limit ${limit_idx}
        """  # noqa: S608
        rows = await conn.fetch(sql, *params)

    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = (
        encode_cursor(cast(datetime, page[-1]["created_at"]), str(page[-1]["id"]))
        if has_more and page
        else None
    )
    return ScanListOut(items=[_scan_from_row(row) for row in page], next_cursor=next_cursor)


@router.get("/scans/{scan_id}", response_model=ScanOut)
async def get_scan(
    scan_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> ScanOut:
    parsed_scan_id = parse_uuid(scan_id, field_name="scan_id")
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        row = await conn.fetchrow(
            """
            select
              id, domain_id, mode, policy_mode, environment, trigger, status,
              started_at, finished_at, coverage, score_before, score_after,
              llm_tokens, llm_calls, cost_estimate_usd, deterministic_ratio,
              parent_scan_id, target_finding_id, error_code, error_message,
              created_at, updated_at
            from public.scans
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            parsed_scan_id,
            workspace.workspace_id,
        )
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Scan not found.")
    return _scan_from_row(row)


@router.post("/scans/{scan_id}/cancel", response_model=ScanOut)
async def cancel_scan(
    scan_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> ScanOut:
    parsed_scan_id = parse_uuid(scan_id, field_name="scan_id")
    client_ip = extract_client_ip(request.client.host if request.client else None)
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        async with conn.transaction():
            row = await conn.fetchrow(
                """
                select id, status
                from public.scans
                where id = $1::uuid and workspace_id = $2::uuid
                for update
                """,
                parsed_scan_id,
                workspace.workspace_id,
            )
            if row is None:
                raise ApiError(404, "NOT_FOUND", "Scan not found.")

            current_status = str(row["status"])
            if current_status in {"queued", "running"}:
                await conn.execute(
                    """
                    update public.scan_jobs
                    set status = 'cancelled', finished_at = now(), updated_at = now()
                    where scan_id = $1::uuid and workspace_id = $2::uuid
                      and status in ('queued', 'leased')
                    """,
                    parsed_scan_id,
                    workspace.workspace_id,
                )
                await conn.execute(
                    """
                    update public.scans
                    set status = 'cancelled', finished_at = now(), updated_at = now()
                    where id = $1::uuid and workspace_id = $2::uuid
                    """,
                    parsed_scan_id,
                    workspace.workspace_id,
                )
                await conn.execute(
                    """
                    insert into public.scan_events (scan_id, phase, level, message)
                    values ($1::uuid, 'cancelled', 'warn', 'Scan cancelled by user.')
                    """,
                    parsed_scan_id,
                )
                await conn.execute(
                    """
                    insert into public.audit_logs (
                      workspace_id, actor_user_id, action, resource_type, resource_id, ip, metadata
                    )
                    values (
                      $1::uuid, $2::uuid, 'scan.cancelled',
                      'scan', $3::uuid, $4::inet, $5::jsonb
                    )
                    """,
                    workspace.workspace_id,
                    user_id,
                    parsed_scan_id,
                    client_ip,
                    json.dumps({"previous_status": current_status}),
                )
            elif current_status != "cancelled":
                raise ApiError(
                    409,
                    "INVALID_STATE_TRANSITION",
                    f"Cannot cancel scan in '{current_status}' state.",
                )

            updated = await conn.fetchrow(
                """
                select
                  id, domain_id, mode, policy_mode, environment, trigger, status,
                  started_at, finished_at, coverage, score_before, score_after,
                  llm_tokens, llm_calls, cost_estimate_usd, deterministic_ratio,
                  parent_scan_id, target_finding_id, error_code, error_message,
                  created_at, updated_at
                from public.scans
                where id = $1::uuid and workspace_id = $2::uuid
                """,
                parsed_scan_id,
                workspace.workspace_id,
            )
    assert updated is not None
    return _scan_from_row(updated)


@router.get("/scans/{scan_id}/events", response_model=ScanEventListOut)
async def list_scan_events(
    scan_id: str,
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
    cursor: str | None = Query(default=None),
    user_id: str = Depends(get_current_user_id),
) -> ScanEventListOut:
    parsed_scan_id = parse_uuid(scan_id, field_name="scan_id")
    decoded = decode_cursor(cursor)

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        scan_exists = await conn.fetchval(
            "select 1 from public.scans where id = $1::uuid and workspace_id = $2::uuid",
            parsed_scan_id,
            workspace.workspace_id,
        )
        if scan_exists is None:
            raise ApiError(404, "NOT_FOUND", "Scan not found.")

        clauses = ["e.scan_id = $1::uuid", "s.workspace_id = $2::uuid"]
        params: list[Any] = [parsed_scan_id, workspace.workspace_id]
        if decoded is not None:
            params.append(decoded[0])
            ts_idx = len(params)
            params.append(decoded[1])
            id_idx = len(params)
            clauses.append(f"(e.created_at, e.id) < (${ts_idx}::timestamptz, ${id_idx}::uuid)")

        params.append(limit + 1)
        limit_idx = len(params)
        sql = f"""
            select e.id, e.scan_id, e.phase, e.level, e.message, e.metadata, e.created_at
            from public.scan_events e
            join public.scans s on s.id = e.scan_id
            where {" and ".join(clauses)}
            order by e.created_at desc, e.id desc
            limit ${limit_idx}
        """  # noqa: S608
        rows = await conn.fetch(sql, *params)

    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = (
        encode_cursor(cast(datetime, page[-1]["created_at"]), str(page[-1]["id"]))
        if has_more and page
        else None
    )
    items = [
        ScanEventOut(
            id=str(row["id"]),
            scan_id=str(row["scan_id"]),
            phase=cast(str | None, row["phase"]),
            level=str(row["level"]),
            message=str(row["message"]),
            metadata=_parse_jsonb(row["metadata"]),
            created_at=cast(datetime, row["created_at"]),
        )
        for row in page
    ]
    return ScanEventListOut(items=items, next_cursor=next_cursor)
