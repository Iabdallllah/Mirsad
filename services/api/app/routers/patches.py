"""Patches, Draft PR review mirror, fix generation, & re-verify API (plan.md §10.2)."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime
from typing import Annotated, Any, cast

import asyncpg
from fastapi import APIRouter, Depends, Header, Query, Request, status
from fastapi.responses import JSONResponse

from app.auth import get_current_user_id
from app.db import get_pool
from app.errors import ApiError
from app.pagination import decode_cursor, encode_cursor
from app.routers.scans import _enqueue_domain_scan
from app.sanitizer import sanitize_data, sanitize_text
from app.schemas import (
    ConfidenceLiteral,
    FindingStatusLiteral,
    PatchFindingSummaryOut,
    PatchGenerateIn,
    PatchGenerateOut,
    PatchGenerationStatusLiteral,
    PatchListOut,
    PatchOut,
    PatchStatusLiteral,
    ScanCreateOut,
    SeverityLiteral,
)
from app.verification import extract_client_ip
from app.workspace import parse_uuid, resolve_owner_workspace

router = APIRouter(prefix="/api/v1", tags=["patches"])

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _parse_str_list(raw: Any) -> list[str]:
    if raw is None:
        return []
    parsed: Any = raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return []
    if not isinstance(parsed, list):
        return []
    return [sanitize_text(str(item)) for item in parsed if isinstance(item, str)]


def _sanitize_opt(value: Any) -> str | None:
    if value is None:
        return None
    return sanitize_text(str(value))


def _patch_from_row(row: asyncpg.Record) -> PatchOut:
    finding_summary: PatchFindingSummaryOut | None = None
    if row["f_id"] is not None:
        finding_summary = PatchFindingSummaryOut(
            id=str(row["f_id"]),
            domain_id=str(row["f_domain_id"]),
            domain_name=_sanitize_opt(row["d_name"]),
            title=sanitize_text(str(row["f_title"])),
            vuln_type=str(row["f_vuln_type"]),
            severity=cast(SeverityLiteral, str(row["f_severity"])),
            confidence=cast(ConfidenceLiteral, str(row["f_confidence"])),
            status=cast(FindingStatusLiteral, str(row["f_status"])),
            endpoint_path=_sanitize_opt(row["f_endpoint_path"]),
            http_method=cast(str | None, row["f_http_method"]),
        )

    return PatchOut(
        id=str(row["id"]),
        finding_id=str(row["finding_id"]),
        domain_id=str(row["domain_id"]) if row["domain_id"] else None,
        scan_id=str(row["scan_id"]) if row["scan_id"] else None,
        repo_connection_id=(
            str(row["repo_connection_id"]) if row["repo_connection_id"] else None
        ),
        repo_full_name=_sanitize_opt(row["repo_full_name"]),
        branch_name=sanitize_text(str(row["branch_name"])),
        base_branch=_sanitize_opt(row["base_branch"]),
        base_sha=cast(str | None, row["base_sha"]),
        head_sha=cast(str | None, row["head_sha"]),
        commit_sha=cast(str | None, row["commit_sha"]),
        pr_number=cast(int | None, row["pr_number"]),
        pr_url=_sanitize_opt(row["pr_url"]),
        pr_title=_sanitize_opt(row["pr_title"]),
        status=cast(PatchStatusLiteral, str(row["status"])),
        generation_status=cast(PatchGenerationStatusLiteral, str(row["generation_status"])),
        is_draft=bool(row["is_draft"]),
        ci_status=_sanitize_opt(row["ci_status"]),
        diff_text=_sanitize_opt(row["diff_text"]),
        files_changed=_parse_str_list(row["files_changed"]),
        explanation=_sanitize_opt(row["explanation"]),
        testing_instructions=_sanitize_opt(row["testing_instructions"]),
        llm_provider=cast(str | None, row["llm_provider"]),
        llm_model=cast(str | None, row["llm_model"]),
        llm_tokens=int(row["llm_tokens"] or 0),
        llm_calls=int(row["llm_calls"] or 0),
        cost_estimate_usd=(
            float(row["cost_estimate_usd"]) if row["cost_estimate_usd"] is not None else None
        ),
        user_note=_sanitize_opt(row["user_note"]),
        error_code=cast(str | None, row["error_code"]),
        error_message=_sanitize_opt(row["error_message"]),
        merged_at=cast(datetime | None, row["merged_at"]),
        created_at=cast(datetime, row["created_at"]),
        updated_at=cast(datetime, row["updated_at"]),
        finding=finding_summary,
    )


_PATCH_SELECT_COLS = """
  p.id, p.finding_id, coalesce(p.domain_id, f.domain_id) as domain_id,
  p.scan_id, p.repo_connection_id, rc.repo_full_name,
  p.branch_name, p.base_branch, p.base_sha, p.head_sha, p.commit_sha,
  p.pr_number, p.pr_url, p.pr_title,
  p.status, p.generation_status, p.is_draft, p.ci_status,
  p.diff_text, p.files_changed, p.explanation, p.testing_instructions,
  p.llm_provider, p.llm_model, p.llm_tokens, p.llm_calls, p.cost_estimate_usd,
  p.user_note, p.error_code, p.error_message, p.merged_at, p.created_at, p.updated_at,
  f.id as f_id, f.domain_id as f_domain_id, d.name as d_name,
  f.title as f_title, f.vuln_type as f_vuln_type, f.severity as f_severity,
  f.confidence as f_confidence, f.status as f_status,
  f.endpoint_path as f_endpoint_path, f.http_method as f_http_method
"""

_PATCH_FROM_JOIN = """
  from public.patches p
  left join public.findings f on f.id = p.finding_id and f.workspace_id = p.workspace_id
  left join public.domains d on d.id = coalesce(p.domain_id, f.domain_id)
    and d.workspace_id = p.workspace_id
  left join public.repo_connections rc on rc.id = p.repo_connection_id
    and rc.workspace_id = p.workspace_id
"""


async def _fetch_patch_row(
    conn: asyncpg.Connection,
    *,
    patch_id: str,
    workspace_id: str,
) -> asyncpg.Record | None:
    return await conn.fetchrow(
        f"""
        select {_PATCH_SELECT_COLS}
        {_PATCH_FROM_JOIN}
        where p.id = $1::uuid and p.workspace_id = $2::uuid
        """,  # noqa: S608
        patch_id,
        workspace_id,
    )


@router.get("/patches", response_model=PatchListOut)
async def list_patches(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    cursor: Annotated[str | None, Query()] = None,
    domain_id: Annotated[str | None, Query()] = None,
    finding_id: Annotated[str | None, Query()] = None,
    patch_status: Annotated[PatchStatusLiteral | None, Query(alias="status")] = None,
    generation_status: Annotated[PatchGenerationStatusLiteral | None, Query()] = None,
    user_id: str = Depends(get_current_user_id),
) -> PatchListOut:
    decoded = decode_cursor(cursor)
    parsed_domain_id = parse_uuid(domain_id, field_name="domain_id") if domain_id else None
    parsed_finding_id = parse_uuid(finding_id, field_name="finding_id") if finding_id else None

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        clauses = ["p.workspace_id = $1::uuid"]
        params: list[Any] = [workspace.workspace_id]

        if parsed_domain_id is not None:
            params.append(parsed_domain_id)
            clauses.append(f"coalesce(p.domain_id, f.domain_id) = ${len(params)}::uuid")
        if parsed_finding_id is not None:
            params.append(parsed_finding_id)
            clauses.append(f"p.finding_id = ${len(params)}::uuid")
        if patch_status is not None:
            params.append(patch_status)
            clauses.append(f"p.status = ${len(params)}::public.patch_status")
        if generation_status is not None:
            params.append(generation_status)
            clauses.append(f"p.generation_status = ${len(params)}")
        if decoded is not None:
            params.append(decoded[0])
            ts_idx = len(params)
            params.append(decoded[1])
            id_idx = len(params)
            clauses.append(f"(p.created_at, p.id) < (${ts_idx}::timestamptz, ${id_idx}::uuid)")

        params.append(limit + 1)
        limit_idx = len(params)
        sql = f"""
            select {_PATCH_SELECT_COLS}
            {_PATCH_FROM_JOIN}
            where {" and ".join(clauses)}
            order by p.created_at desc, p.id desc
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
    return PatchListOut(items=[_patch_from_row(row) for row in page], next_cursor=next_cursor)


@router.get("/patches/{patch_id}", response_model=PatchOut)
async def get_patch(
    patch_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> PatchOut:
    parsed_id = parse_uuid(patch_id, field_name="patch_id")
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        row = await _fetch_patch_row(
            conn,
            patch_id=parsed_id,
            workspace_id=workspace.workspace_id,
        )
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Patch not found.")
    return _patch_from_row(row)


async def _enqueue_finding_fix(
    *,
    request: Request,
    finding_id: str,
    user_id: str,
    payload: PatchGenerateIn | None,
    idempotency_key: str | None,
    regenerate: bool,
) -> PatchGenerateOut:
    parsed_finding_id = parse_uuid(finding_id, field_name="finding_id")
    normalized_idem = idempotency_key.strip() if idempotency_key else None
    if normalized_idem is not None and (not normalized_idem or len(normalized_idem) > 128):
        raise ApiError(422, "VALIDATION_ERROR", "Idempotency-Key must be 1..128 characters.")

    raw_note = payload.note.strip() if payload and payload.note else None
    safe_note = sanitize_text(raw_note)[:1000] if raw_note else None
    client_ip = extract_client_ip(request.client.host if request.client else None)

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        async with conn.transaction():
            # Serialize concurrent fix requests within the workspace cleanly.
            await conn.fetchval(
                "select id from public.workspaces where id = $1::uuid for update",
                workspace.workspace_id,
            )

            if normalized_idem is not None:
                existing = await conn.fetchrow(
                    """
                    select p.id as patch_id, p.finding_id, p.user_note, pj.id as job_id
                    from public.patches p
                    join public.patch_jobs pj on pj.patch_id = p.id
                    where p.workspace_id = $1::uuid and p.idempotency_key = $2
                    """,
                    workspace.workspace_id,
                    normalized_idem,
                )
                if existing is not None:
                    existing_note = cast(str | None, existing["user_note"])
                    if (
                        str(existing["finding_id"]) != parsed_finding_id
                        or existing_note != safe_note
                    ):
                        raise ApiError(
                            409,
                            "IDEMPOTENCY_CONFLICT",
                            "Idempotency-Key was already used with different fix parameters.",
                        )
                    patch_row = await _fetch_patch_row(
                        conn,
                        patch_id=str(existing["patch_id"]),
                        workspace_id=workspace.workspace_id,
                    )
                    assert patch_row is not None
                    return PatchGenerateOut(
                        patch=_patch_from_row(patch_row),
                        job_id=str(existing["job_id"]),
                    )

            finding = await conn.fetchrow(
                """
                select
                  f.id, f.domain_id, f.last_seen_scan_id, f.vuln_type,
                  f.confidence::text as confidence, f.status::text as status,
                  d.verification_status::text as verification_status,
                  d.verified_at,
                  d.repo_connection_id,
                  rc.status::text as repo_status,
                  rc.default_branch,
                  coalesce(gi.status, 'disconnected') as installation_status
                from public.findings f
                join public.domains d
                  on d.id = f.domain_id and d.workspace_id = f.workspace_id
                left join public.repo_connections rc
                  on rc.id = d.repo_connection_id and rc.workspace_id = f.workspace_id
                left join public.github_installations gi
                  on gi.id = rc.github_installation_id and gi.workspace_id = f.workspace_id
                where f.id = $1::uuid and f.workspace_id = $2::uuid
                """,
                parsed_finding_id,
                workspace.workspace_id,
            )
            if finding is None:
                raise ApiError(404, "NOT_FOUND", "Finding not found.")

            if str(finding["confidence"]) != "confirmed":
                raise ApiError(
                    409,
                    "FINDING_NOT_CONFIRMED",
                    "Automated fixes are generated only for confirmed findings.",
                )
            if str(finding["status"]) in {"false_positive", "wont_fix", "verified_fixed"}:
                raise ApiError(
                    409,
                    "FINDING_NOT_FIXABLE",
                    "Finding is already verified fixed or dismissed.",
                )
            if str(finding["verification_status"]) != "verified" or finding["verified_at"] is None:
                raise ApiError(
                    409,
                    "DOMAIN_NOT_VERIFIED",
                    "Verify domain ownership before generating an automated fix PR.",
                )
            if (
                finding["repo_connection_id"] is None
                or str(finding["repo_status"]) != "connected"
                or str(finding["installation_status"]) != "connected"
            ):
                raise ApiError(
                    409,
                    "REPO_NOT_CONNECTED",
                    (
                        "Connect a GitHub App installation and link a repository "
                        "before generating a fix."
                    ),
                )

            patch_id = str(uuid.uuid4())
            slug = _SLUG_RE.sub("-", str(finding["vuln_type"]).lower()).strip("-")[:32] or "issue"
            branch_name = f"mirsad/fix-{patch_id.replace('-', '')[:8]}-{slug}"
            base_branch = cast(str | None, finding["default_branch"]) or "main"

            if regenerate:
                await conn.execute(
                    """
                    update public.patches
                    set status = 'regenerate_requested', updated_at = now()
                    where workspace_id = $1::uuid
                      and finding_id = $2::uuid
                      and status in (
                        'draft', 'pr_open', 'ci_failed', 'changes_requested', 'needs_rebase'
                      )
                    """,
                    workspace.workspace_id,
                    parsed_finding_id,
                )

            try:
                await conn.execute(
                    """
                    insert into public.patches (
                      id, workspace_id, finding_id, domain_id, scan_id, repo_connection_id,
                      branch_name, base_branch, status, generation_status, is_draft,
                      user_note, idempotency_key, created_by_user_id
                    )
                    values (
                      $1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid, $6::uuid,
                      $7, $8, 'draft', 'queued', true,
                      $9, $10, $11::uuid
                    )
                    """,
                    patch_id,
                    workspace.workspace_id,
                    parsed_finding_id,
                    str(finding["domain_id"]),
                    str(finding["last_seen_scan_id"]) if finding["last_seen_scan_id"] else None,
                    str(finding["repo_connection_id"]),
                    branch_name,
                    base_branch,
                    safe_note,
                    normalized_idem,
                    user_id,
                )
            except asyncpg.UniqueViolationError as exc:
                raise ApiError(
                    409,
                    "PATCH_IN_PROGRESS",
                    "A fix PR generation job is already queued or running for this finding.",
                ) from exc

            job_id = str(
                await conn.fetchval(
                    """
                    insert into public.patch_jobs (
                      patch_id, finding_id, workspace_id, status, priority, attempts, max_attempts
                    )
                    values ($1::uuid, $2::uuid, $3::uuid, 'queued', 0, 0, 3)
                    returning id
                    """,
                    patch_id,
                    parsed_finding_id,
                    workspace.workspace_id,
                )
            )

            await conn.execute(
                """
                insert into public.audit_logs (
                  workspace_id, actor_user_id, action, resource_type, resource_id, ip, metadata
                )
                values (
                  $1::uuid, $2::uuid, $3, 'patch', $4::uuid, $5::inet, $6::jsonb
                )
                """,
                workspace.workspace_id,
                user_id,
                "patch.regenerate_queued" if regenerate else "patch.fix_queued",
                patch_id,
                client_ip,
                json.dumps(
                    sanitize_data(
                        {
                            "finding_id": parsed_finding_id,
                            "domain_id": str(finding["domain_id"]),
                            "regenerate": regenerate,
                            "has_note": safe_note is not None,
                        }
                    )
                ),
            )

            created_row = await _fetch_patch_row(
                conn,
                patch_id=patch_id,
                workspace_id=workspace.workspace_id,
            )
            assert created_row is not None
            return PatchGenerateOut(patch=_patch_from_row(created_row), job_id=job_id)


@router.post(
    "/findings/{finding_id}/fix",
    response_model=PatchGenerateOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def generate_finding_fix(
    finding_id: str,
    request: Request,
    payload: PatchGenerateIn | None = None,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    user_id: str = Depends(get_current_user_id),
) -> PatchGenerateOut:
    return await _enqueue_finding_fix(
        request=request,
        finding_id=finding_id,
        user_id=user_id,
        payload=payload,
        idempotency_key=idempotency_key,
        regenerate=False,
    )


@router.post(
    "/findings/{finding_id}/regenerate-fix",
    response_model=PatchGenerateOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def regenerate_finding_fix(
    finding_id: str,
    request: Request,
    payload: PatchGenerateIn | None = None,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    user_id: str = Depends(get_current_user_id),
) -> PatchGenerateOut:
    return await _enqueue_finding_fix(
        request=request,
        finding_id=finding_id,
        user_id=user_id,
        payload=payload,
        idempotency_key=idempotency_key,
        regenerate=True,
    )


@router.post(
    "/findings/{finding_id}/reverify",
    response_model=ScanCreateOut,
    status_code=status.HTTP_201_CREATED,
)
async def reverify_finding(
    finding_id: str,
    request: Request,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    user_id: str = Depends(get_current_user_id),
) -> JSONResponse:
    parsed_finding_id = parse_uuid(finding_id, field_name="finding_id")
    client_ip = extract_client_ip(request.client.host if request.client else None)

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        finding = await conn.fetchrow(
            """
            select
              f.domain_id,
              f.last_seen_scan_id,
              d.repo_connection_id,
              rc.status::text as repo_status,
              coalesce(gi.status, 'disconnected') as installation_status
            from public.findings f
            join public.domains d on d.id = f.domain_id and d.workspace_id = f.workspace_id
            left join public.repo_connections rc
              on rc.id = d.repo_connection_id and rc.workspace_id = f.workspace_id
            left join public.github_installations gi
              on gi.id = rc.github_installation_id and gi.workspace_id = f.workspace_id
            where f.id = $1::uuid and f.workspace_id = $2::uuid
            """,
            parsed_finding_id,
            workspace.workspace_id,
        )
        if finding is None:
            raise ApiError(404, "NOT_FOUND", "Finding not found.")

        use_grey_box = (
            finding["repo_connection_id"] is not None
            and str(finding["repo_status"]) == "connected"
            and str(finding["installation_status"]) == "connected"
        )
        response = await _enqueue_domain_scan(
            conn,
            workspace=workspace,
            user_id=user_id,
            domain_id=str(finding["domain_id"]),
            trigger="reverify",
            mode="grey_box" if use_grey_box else "black_box",
            requested_policy_mode=None,
            default_staging_policy="deep",
            target_finding_id=parsed_finding_id,
            parent_scan_id=(
                str(finding["last_seen_scan_id"]) if finding["last_seen_scan_id"] else None
            ),
            idempotency_key=idempotency_key,
            client_ip=client_ip,
        )
        if response.status_code in {status.HTTP_200_OK, status.HTTP_201_CREATED}:
            await conn.execute(
                """
                update public.findings
                set status = 'verifying', updated_at = now()
                where id = $1::uuid
                  and workspace_id = $2::uuid
                  and status in (
                    'open', 'patch_needs_review', 'pr_open',
                    'waiting_deploy', 'still_vulnerable', 'regression'
                  )
                """,
                parsed_finding_id,
                workspace.workspace_id,
            )
    return response
