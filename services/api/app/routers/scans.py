"""Scan creation, history, detail, cancellation, and events (plan.md §10.2, §10.3)."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, cast

import asyncpg
from fastapi import APIRouter, Depends, Header, Query, Request, Response, status
from fastapi.responses import JSONResponse

from app.auth import get_current_user_id
from app.db import get_pool
from app.diff import BaselineScanInfo, ScanFindingObservation, compute_scan_diff
from app.errors import ApiError
from app.pagination import decode_cursor, encode_cursor
from app.reports import (
    ReportContext,
    build_sanitized_report_context,
    render_pdf_report,
    render_sarif_report,
)
from app.sanitizer import sanitize_data
from app.schemas import (
    ConfidenceLiteral,
    EnvironmentLiteral,
    FindingStatusLiteral,
    PolicyModeLiteral,
    ScanCreateIn,
    ScanCreateOut,
    ScanDiffOut,
    ScanEventListOut,
    ScanEventOut,
    ScanListOut,
    ScanModeLiteral,
    ScanOut,
    ScanQuotaOut,
    ScanRetestIn,
    ScanStatusLiteral,
    ScanTriggerLiteral,
    SeverityLiteral,
)
from app.verification import extract_client_ip
from app.workspace import OwnerWorkspace, parse_uuid, resolve_owner_workspace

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


async def _enqueue_domain_scan(
    conn: asyncpg.Connection,
    *,
    workspace: OwnerWorkspace,
    user_id: str,
    domain_id: str,
    trigger: Literal["manual", "reverify"],
    mode: ScanModeLiteral,
    requested_policy_mode: PolicyModeLiteral | None,
    default_staging_policy: PolicyModeLiteral,
    target_finding_id: str | None,
    parent_scan_id: str | None,
    idempotency_key: str | None,
    client_ip: str | None,
) -> JSONResponse:
    normalized_idem = idempotency_key.strip() if idempotency_key else None
    if normalized_idem is not None and (not normalized_idem or len(normalized_idem) > 128):
        raise ApiError(422, "VALIDATION_ERROR", "Idempotency-Key must be 1..128 characters.")

    parsed_target_finding: str | None = None
    if trigger == "reverify":
        if not target_finding_id:
            raise ApiError(
                422,
                "VALIDATION_ERROR",
                "target_finding_id is required for reverify scans.",
            )
        parsed_target_finding = parse_uuid(
            target_finding_id, field_name="target_finding_id"
        )
    elif target_finding_id is not None:
        raise ApiError(
            422,
            "VALIDATION_ERROR",
            "target_finding_id is only allowed for reverify scans.",
        )

    async with conn.transaction():
        domain = await conn.fetchrow(
            """
            select id, name, environment, verification_status, verified_at,
                   consent_version, consent_at, repo_connection_id
            from public.domains
            where id = $1::uuid and workspace_id = $2::uuid
            for share
            """,
            domain_id,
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
                {"domain_id": domain_id},
            )

        # Hard invariant 2: Recorded consent must exist before scan creation.
        if domain["consent_at"] is None or not domain["consent_version"]:
            raise ApiError(
                422,
                "CONSENT_REQUIRED",
                "Record Rules of Engagement consent before running a scan.",
                {"domain_id": domain_id},
            )

        env = str(domain["environment"])
        policy_mode: PolicyModeLiteral = (
            requested_policy_mode
            if requested_policy_mode is not None
            else ("safe" if env == "production" else default_staging_policy)
        )

        # Hard invariant 3: Deep Mode is strictly forbidden on production targets.
        if env == "production" and policy_mode == "deep":
            raise ApiError(
                422,
                "MODE_NOT_ALLOWED",
                "Deep Mode is not allowed on production targets.",
                {"domain_id": domain_id, "environment": env},
            )

        if mode == "grey_box":
            if domain["repo_connection_id"] is None:
                raise ApiError(
                    422,
                    "REPO_NOT_CONNECTED",
                    "Connect a GitHub repository before starting a grey-box scan.",
                    {"domain_id": domain_id},
                )
            repo_row = await conn.fetchrow(
                """
                select rc.status as repo_status, gi.status as installation_status
                from public.repo_connections rc
                left join public.github_installations gi on gi.id = rc.github_installation_id
                where rc.id = $1::uuid and rc.workspace_id = $2::uuid
                """,
                domain["repo_connection_id"],
                workspace.workspace_id,
            )
            if (
                repo_row is None
                or repo_row["repo_status"] != "connected"
                or (
                    repo_row["installation_status"] is not None
                    and repo_row["installation_status"] != "connected"
                )
            ):
                raise ApiError(
                    422,
                    "REPO_NOT_CONNECTED",
                    "Linked GitHub repository is disconnected or suspended.",
                    {"domain_id": domain_id},
                )

        if parsed_target_finding is not None:
            finding_ok = await conn.fetchval(
                """
                select 1 from public.findings
                where id = $1::uuid and workspace_id = $2::uuid and domain_id = $3::uuid
                """,
                parsed_target_finding,
                workspace.workspace_id,
                domain_id,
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
                select id, domain_id, status, mode, policy_mode, environment, trigger,
                       parent_scan_id, target_finding_id
                from public.scans
                where workspace_id = $1::uuid and idempotency_key = $2
                """,
                workspace.workspace_id,
                normalized_idem,
            )
            if existing_scan is not None:
                existing_parent = (
                    str(existing_scan["parent_scan_id"])
                    if existing_scan["parent_scan_id"]
                    else None
                )
                existing_target = (
                    str(existing_scan["target_finding_id"])
                    if existing_scan["target_finding_id"]
                    else None
                )
                if (
                    str(existing_scan["domain_id"]) != domain_id
                    or str(existing_scan["mode"]) != mode
                    or str(existing_scan["policy_mode"]) != policy_mode
                    or str(existing_scan["trigger"]) != trigger
                    or existing_parent != parent_scan_id
                    or existing_target != parsed_target_finding
                ):
                    raise ApiError(
                        409,
                        "IDEMPOTENCY_CONFLICT",
                        "Idempotency-Key was already used with different scan parameters.",
                    )
                replay = ScanCreateOut(
                    scan_id=str(existing_scan["id"]),
                    domain_id=domain_id,
                    status=cast(ScanStatusLiteral, str(existing_scan["status"])),
                    mode=cast(ScanModeLiteral, str(existing_scan["mode"])),
                    policy_mode=cast(PolicyModeLiteral, str(existing_scan["policy_mode"])),
                    environment=cast(EnvironmentLiteral, str(existing_scan["environment"])),
                    trigger=cast(ScanTriggerLiteral, str(existing_scan["trigger"])),
                    parent_scan_id=existing_parent,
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
                  environment, trigger, status, parent_scan_id, target_finding_id,
                  idempotency_key
                )
                values (
                  $1::uuid, $2::uuid, $3::uuid, $4::public.scan_mode, $5,
                  $6::public.environment, $7::public.scan_trigger, 'queued',
                  $8::uuid, $9::uuid, $10
                )
                returning id, status
                """,
                workspace.workspace_id,
                domain_id,
                domain["repo_connection_id"] if mode == "grey_box" else None,
                mode,
                policy_mode,
                env,
                trigger,
                parent_scan_id,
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
            json.dumps(
                {
                    "policy_mode": policy_mode,
                    "environment": env,
                    "parent_scan_id": parent_scan_id,
                }
            ),
        )
        audit_action = "scan.retest_created" if parent_scan_id else "scan.created"
        await conn.execute(
            """
            insert into public.audit_logs (
              workspace_id, actor_user_id, action, resource_type, resource_id, ip, metadata
            )
            values ($1::uuid, $2::uuid, $3, 'scan', $4::uuid, $5::inet, $6::jsonb)
            """,
            workspace.workspace_id,
            user_id,
            audit_action,
            scan_id,
            client_ip,
            json.dumps(
                sanitize_data(
                    {
                        "domain_id": domain_id,
                        "domain_name": str(domain["name"]),
                        "mode": mode,
                        "policy_mode": policy_mode,
                        "trigger": trigger,
                        "parent_scan_id": parent_scan_id,
                    }
                )
            ),
        )

    logger.info(
        "scan queued",
        extra={
            "workspace_id": workspace.workspace_id,
            "domain_id": domain_id,
            "scan_id": scan_id,
            "policy_mode": policy_mode,
            "parent_scan_id": parent_scan_id,
        },
    )
    created = ScanCreateOut(
        scan_id=scan_id,
        domain_id=domain_id,
        status="queued",
        mode=mode,
        policy_mode=policy_mode,
        environment=cast(EnvironmentLiteral, env),
        trigger=trigger,
        parent_scan_id=parent_scan_id,
        quota=ScanQuotaOut(used=new_used, limit=scans_per_month, period_end=period_end),
    )
    return JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content=created.model_dump(mode="json"),
    )


@router.post("/domains/{domain_id}/scans", response_model=ScanCreateOut)
async def create_scan(
    domain_id: str,
    payload: ScanCreateIn,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    user_id: str = Depends(get_current_user_id),
) -> JSONResponse:
    parsed_domain_id = parse_uuid(domain_id, field_name="domain_id")
    client_ip = extract_client_ip(request.client.host if request.client else None)
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        return await _enqueue_domain_scan(
            conn,
            workspace=workspace,
            user_id=user_id,
            domain_id=parsed_domain_id,
            trigger=payload.trigger,
            mode=payload.mode,
            requested_policy_mode=payload.policy_mode,
            default_staging_policy="deep",
            target_finding_id=payload.target_finding_id,
            parent_scan_id=None,
            idempotency_key=idempotency_key,
            client_ip=client_ip,
        )


@router.post("/scans/{scan_id}/retest", response_model=ScanCreateOut)
async def retest_scan(
    scan_id: str,
    request: Request,
    payload: ScanRetestIn | None = None,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    user_id: str = Depends(get_current_user_id),
) -> JSONResponse:
    parsed_scan_id = parse_uuid(scan_id, field_name="scan_id")
    body = payload or ScanRetestIn()
    client_ip = extract_client_ip(request.client.host if request.client else None)
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        parent_row = await conn.fetchrow(
            """
            select id, domain_id, mode, policy_mode
            from public.scans
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            parsed_scan_id,
            workspace.workspace_id,
        )
        if parent_row is None:
            raise ApiError(404, "NOT_FOUND", "Scan not found.")

        effective_mode = body.mode or cast(ScanModeLiteral, str(parent_row["mode"]))
        effective_trigger: Literal["manual", "reverify"] = (
            body.trigger
            if body.trigger is not None
            else ("reverify" if body.target_finding_id else "manual")
        )
        default_staging_policy = cast(PolicyModeLiteral, str(parent_row["policy_mode"]))
        return await _enqueue_domain_scan(
            conn,
            workspace=workspace,
            user_id=user_id,
            domain_id=str(parent_row["domain_id"]),
            trigger=effective_trigger,
            mode=effective_mode,
            requested_policy_mode=body.policy_mode,
            default_staging_policy=default_staging_policy,
            target_finding_id=body.target_finding_id,
            parent_scan_id=parsed_scan_id,
            idempotency_key=idempotency_key,
            client_ip=client_ip,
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


async def _load_scan_findings(
    conn: asyncpg.Connection,
    *,
    workspace_id: str,
    scan_id: str,
) -> list[ScanFindingObservation]:
    rows = await conn.fetch(
        """
        select
          sf.fingerprint,
          sf.finding_id,
          sf.vuln_type,
          sf.severity,
          sf.confidence,
          sf.finding_status as status_at_scan,
          coalesce(f.status, sf.finding_status) as current_status,
          sf.title,
          sf.endpoint_path,
          sf.http_method,
          sf.parameter,
          sf.owasp_category,
          f.first_seen_scan_id,
          f.last_seen_scan_id,
          f.verified_at
        from public.scan_findings sf
        left join public.findings f
          on f.id = sf.finding_id and f.workspace_id = sf.workspace_id
        where sf.scan_id = $1::uuid and sf.workspace_id = $2::uuid
        order by sf.fingerprint asc
        """,
        scan_id,
        workspace_id,
    )
    if not rows:
        rows = await conn.fetch(
            """
            select
              fingerprint,
              id as finding_id,
              vuln_type,
              severity,
              confidence,
              status as status_at_scan,
              status as current_status,
              title,
              endpoint_path,
              http_method,
              parameter,
              owasp_category,
              first_seen_scan_id,
              last_seen_scan_id,
              verified_at
            from public.findings
            where workspace_id = $2::uuid
              and (first_seen_scan_id = $1::uuid or last_seen_scan_id = $1::uuid)
            order by fingerprint asc
            """,
            scan_id,
            workspace_id,
        )

    return [
        ScanFindingObservation(
            fingerprint=str(row["fingerprint"]),
            finding_id=str(row["finding_id"]) if row["finding_id"] else None,
            vuln_type=str(row["vuln_type"]),
            severity=cast(SeverityLiteral, str(row["severity"])),
            confidence=cast(ConfidenceLiteral, str(row["confidence"])),
            status_at_scan=cast(FindingStatusLiteral, str(row["status_at_scan"])),
            current_status=cast(FindingStatusLiteral, str(row["current_status"])),
            title=str(row["title"]),
            endpoint_path=cast(str | None, row["endpoint_path"]),
            http_method=cast(str | None, row["http_method"]),
            parameter=cast(str | None, row["parameter"]),
            owasp_category=cast(str | None, row["owasp_category"]),
            first_seen_scan_id=(
                str(row["first_seen_scan_id"]) if row["first_seen_scan_id"] else None
            ),
            last_seen_scan_id=(
                str(row["last_seen_scan_id"]) if row["last_seen_scan_id"] else None
            ),
            verified_at=cast(datetime | None, row["verified_at"]),
        )
        for row in rows
    ]


async def _resolve_baseline_scan(
    conn: asyncpg.Connection,
    *,
    workspace_id: str,
    domain_id: str,
    scan_id: str,
    parent_scan_id: str | None,
    created_at: datetime,
    parsed_base_id: str | None = None,
) -> BaselineScanInfo | None:
    base_row: asyncpg.Record | None = None
    if parsed_base_id is not None:
        base_row = await conn.fetchrow(
            """
            select id, domain_id, status, trigger, policy_mode, created_at, finished_at
            from public.scans
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            parsed_base_id,
            workspace_id,
        )
        if base_row is None:
            raise ApiError(404, "NOT_FOUND", "Baseline scan not found.")
        if str(base_row["domain_id"]) != domain_id:
            raise ApiError(
                422,
                "VALIDATION_ERROR",
                "Baseline scan must belong to the same domain.",
            )
    else:
        if parent_scan_id is not None:
            base_row = await conn.fetchrow(
                """
                select id, domain_id, status, trigger, policy_mode, created_at, finished_at
                from public.scans
                where id = $1::uuid and workspace_id = $2::uuid and domain_id = $3::uuid
                """,
                parent_scan_id,
                workspace_id,
                domain_id,
            )
        if base_row is None:
            base_row = await conn.fetchrow(
                """
                select id, domain_id, status, trigger, policy_mode, created_at, finished_at
                from public.scans
                where workspace_id = $1::uuid
                  and domain_id = $2::uuid
                  and id <> $3::uuid
                  and status in ('completed', 'partial', 'blocked', 'unreachable')
                  and (created_at, id) < ($4::timestamptz, $3::uuid)
                order by created_at desc, id desc
                limit 1
                """,
                workspace_id,
                domain_id,
                scan_id,
                created_at,
            )

    if base_row is None:
        return None
    return BaselineScanInfo(
        id=str(base_row["id"]),
        status=cast(ScanStatusLiteral, str(base_row["status"])),
        trigger=cast(ScanTriggerLiteral, str(base_row["trigger"])),
        policy_mode=cast(PolicyModeLiteral, str(base_row["policy_mode"])),
        created_at=cast(datetime, base_row["created_at"]),
        finished_at=cast(datetime | None, base_row["finished_at"]),
    )


async def _compute_diff_for_scan(
    conn: asyncpg.Connection,
    *,
    workspace_id: str,
    scan_id: str,
    domain_id: str,
    target_status: ScanStatusLiteral,
    parent_scan_id: str | None,
    created_at: datetime,
    parsed_base_id: str | None = None,
) -> ScanDiffOut:
    baseline = await _resolve_baseline_scan(
        conn,
        workspace_id=workspace_id,
        domain_id=domain_id,
        scan_id=scan_id,
        parent_scan_id=parent_scan_id,
        created_at=created_at,
        parsed_base_id=parsed_base_id,
    )
    if target_status in {"queued", "running"}:
        return compute_scan_diff(
            scan_id=scan_id,
            domain_id=domain_id,
            scan_status=target_status,
            baseline=baseline,
            base_findings=(),
            target_findings=(),
        )

    target_findings = await _load_scan_findings(
        conn, workspace_id=workspace_id, scan_id=scan_id
    )
    base_findings = (
        await _load_scan_findings(conn, workspace_id=workspace_id, scan_id=baseline.id)
        if baseline is not None
        else []
    )
    return compute_scan_diff(
        scan_id=scan_id,
        domain_id=domain_id,
        scan_status=target_status,
        baseline=baseline,
        base_findings=base_findings,
        target_findings=target_findings,
    )


@router.get("/scans/{scan_id}/diff", response_model=ScanDiffOut)
async def get_scan_diff(
    scan_id: str,
    request: Request,
    base_scan_id: Annotated[str | None, Query()] = None,
    user_id: str = Depends(get_current_user_id),
) -> ScanDiffOut:
    parsed_scan_id = parse_uuid(scan_id, field_name="scan_id")
    parsed_base_id = (
        parse_uuid(base_scan_id, field_name="base_scan_id") if base_scan_id else None
    )
    if parsed_base_id == parsed_scan_id:
        raise ApiError(
            422,
            "VALIDATION_ERROR",
            "Baseline scan must be different from target scan.",
        )

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        target_row = await conn.fetchrow(
            """
            select id, domain_id, status, parent_scan_id, created_at
            from public.scans
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            parsed_scan_id,
            workspace.workspace_id,
        )
        if target_row is None:
            raise ApiError(404, "NOT_FOUND", "Scan not found.")

        return await _compute_diff_for_scan(
            conn,
            workspace_id=workspace.workspace_id,
            scan_id=parsed_scan_id,
            domain_id=str(target_row["domain_id"]),
            target_status=cast(ScanStatusLiteral, str(target_row["status"])),
            parent_scan_id=(
                str(target_row["parent_scan_id"]) if target_row["parent_scan_id"] else None
            ),
            created_at=cast(datetime, target_row["created_at"]),
            parsed_base_id=parsed_base_id,
        )


async def _load_report_findings(
    conn: asyncpg.Connection,
    *,
    workspace_id: str,
    scan_id: str,
) -> list[dict[str, Any]]:
    rows = await conn.fetch(
        """
        select
          coalesce(sf.finding_id, f.id) as id,
          sf.fingerprint,
          sf.vuln_type,
          sf.severity,
          sf.confidence,
          coalesce(f.status, sf.finding_status) as status,
          sf.title,
          sf.description,
          sf.impact,
          sf.owasp_category,
          sf.endpoint_path,
          sf.http_method,
          sf.parameter,
          coalesce(sf.evidence, f.evidence) as evidence,
          f.first_seen_scan_id,
          f.last_seen_scan_id,
          f.verified_at
        from public.scan_findings sf
        left join public.findings f
          on f.id = sf.finding_id and f.workspace_id = sf.workspace_id
        where sf.scan_id = $1::uuid and sf.workspace_id = $2::uuid
        order by sf.fingerprint asc
        """,
        scan_id,
        workspace_id,
    )
    if not rows:
        rows = await conn.fetch(
            """
            select
              id, fingerprint, vuln_type, severity, confidence, status,
              title, description, impact, owasp_category, endpoint_path,
              http_method, parameter, evidence, first_seen_scan_id,
              last_seen_scan_id, verified_at
            from public.findings
            where workspace_id = $2::uuid
              and (first_seen_scan_id = $1::uuid or last_seen_scan_id = $1::uuid)
            order by fingerprint asc
            """,
            scan_id,
            workspace_id,
        )

    items: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["evidence"] = _parse_jsonb(row["evidence"])
        items.append(item)
    return items


async def _load_report_context(
    conn: asyncpg.Connection,
    *,
    workspace_id: str,
    scan_id: str,
) -> ReportContext:
    row = await conn.fetchrow(
        """
        select
          s.id, s.domain_id, s.mode, s.policy_mode, s.environment, s.trigger, s.status,
          s.started_at, s.finished_at, s.coverage, s.score_before, s.score_after,
          s.llm_tokens, s.llm_calls, s.cost_estimate_usd, s.deterministic_ratio,
          s.parent_scan_id, s.error_code, s.error_message, s.created_at,
          d.name as domain_name, d.verification_status, d.verification_method,
          d.verified_at, d.consent_version, d.consent_at
        from public.scans s
        join public.domains d on d.id = s.domain_id and d.workspace_id = s.workspace_id
        where s.id = $1::uuid and s.workspace_id = $2::uuid
        """,
        scan_id,
        workspace_id,
    )
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Scan not found.")

    scan_status = cast(ScanStatusLiteral, str(row["status"]))
    if scan_status in {"queued", "running"}:
        raise ApiError(
            409,
            "SCAN_NOT_FINISHED",
            "Wait for the scan to finish before exporting a report.",
        )

    scan_dict = dict(row)
    scan_dict["coverage"] = _parse_jsonb(row["coverage"])
    domain_dict = {
        "id": str(row["domain_id"]),
        "name": str(row["domain_name"]),
        "verification_status": str(row["verification_status"]),
        "verification_method": row["verification_method"],
        "verified_at": row["verified_at"],
        "consent_version": row["consent_version"],
        "consent_at": row["consent_at"],
    }

    findings = await _load_report_findings(
        conn, workspace_id=workspace_id, scan_id=scan_id
    )
    event_rows = await conn.fetch(
        """
        select phase, level, message, created_at
        from public.scan_events
        where scan_id = $1::uuid
        order by created_at asc, id asc
        limit 200
        """,
        scan_id,
    )
    diff = await _compute_diff_for_scan(
        conn,
        workspace_id=workspace_id,
        scan_id=scan_id,
        domain_id=str(row["domain_id"]),
        target_status=scan_status,
        parent_scan_id=str(row["parent_scan_id"]) if row["parent_scan_id"] else None,
        created_at=cast(datetime, row["created_at"]),
    )

    return build_sanitized_report_context(
        scan=scan_dict,
        domain=domain_dict,
        findings=findings,
        events=[dict(ev) for ev in event_rows],
        diff=diff,
    )


@router.get(
    "/scans/{scan_id}/report/sarif",
    responses={
        200: {
            "description": "Sanitized SARIF 2.1.0 security report.",
            "content": {
                "application/sarif+json": {
                    "schema": {"type": "string", "format": "binary"}
                }
            },
        }
    },
)
async def export_scan_sarif_report(
    scan_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> Response:
    parsed_scan_id = parse_uuid(scan_id, field_name="scan_id")
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        ctx = await _load_report_context(
            conn, workspace_id=workspace.workspace_id, scan_id=parsed_scan_id
        )

    payload = render_sarif_report(ctx)
    filename = f"mirsad-scan-{parsed_scan_id[:8]}.sarif.json"
    logger.info(
        "report exported",
        extra={
            "workspace_id": workspace.workspace_id,
            "scan_id": parsed_scan_id,
            "format": "sarif",
        },
    )
    return Response(
        content=payload,
        media_type="application/sarif+json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get(
    "/scans/{scan_id}/report/pdf",
    responses={
        200: {
            "description": "Sanitized light-print PDF security report.",
            "content": {
                "application/pdf": {
                    "schema": {"type": "string", "format": "binary"}
                }
            },
        }
    },
)
async def export_scan_pdf_report(
    scan_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> Response:
    parsed_scan_id = parse_uuid(scan_id, field_name="scan_id")
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        ctx = await _load_report_context(
            conn, workspace_id=workspace.workspace_id, scan_id=parsed_scan_id
        )

    payload = render_pdf_report(ctx)
    filename = f"mirsad-scan-{parsed_scan_id[:8]}.pdf"
    logger.info(
        "report exported",
        extra={
            "workspace_id": workspace.workspace_id,
            "scan_id": parsed_scan_id,
            "format": "pdf",
        },
    )
    return Response(
        content=payload,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
