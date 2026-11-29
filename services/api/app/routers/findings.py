"""Findings listing, detail, and triage status updates (plan.md §10.2, §10.5)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Any, cast

import asyncpg
from fastapi import APIRouter, Depends, Query, Request

from app.auth import get_current_user_id
from app.db import get_pool
from app.errors import ApiError
from app.pagination import decode_cursor, encode_cursor
from app.schemas import (
    ConfidenceLiteral,
    FindingListOut,
    FindingOut,
    FindingStatusLiteral,
    FindingUpdateIn,
    SeverityLiteral,
)
from app.verification import extract_client_ip
from app.workspace import parse_uuid, resolve_owner_workspace

router = APIRouter(prefix="/api/v1/findings", tags=["findings"])


def _parse_jsonb(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, str):
        decoded = json.loads(value)
        return decoded if isinstance(decoded, dict) else None
    if isinstance(value, dict):
        return value
    return None


def _finding_from_row(row: asyncpg.Record) -> FindingOut:
    return FindingOut(
        id=str(row["id"]),
        domain_id=str(row["domain_id"]),
        first_seen_scan_id=str(row["first_seen_scan_id"]) if row["first_seen_scan_id"] else None,
        last_seen_scan_id=str(row["last_seen_scan_id"]) if row["last_seen_scan_id"] else None,
        fingerprint=str(row["fingerprint"]),
        vuln_type=str(row["vuln_type"]),
        severity=cast(SeverityLiteral, str(row["severity"])),
        confidence=cast(ConfidenceLiteral, str(row["confidence"])),
        status=cast(FindingStatusLiteral, str(row["status"])),
        endpoint_path=cast(str | None, row["endpoint_path"]),
        http_method=cast(str | None, row["http_method"]),
        parameter=cast(str | None, row["parameter"]),
        title=str(row["title"]),
        description=cast(str | None, row["description"]),
        impact=cast(str | None, row["impact"]),
        owasp_category=cast(str | None, row["owasp_category"]),
        evidence=_parse_jsonb(row["evidence"]),
        verified_at=cast(datetime | None, row["verified_at"]),
        created_at=cast(datetime, row["created_at"]),
        updated_at=cast(datetime, row["updated_at"]),
    )


@router.get("", response_model=FindingListOut)
async def list_findings(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    cursor: Annotated[str | None, Query()] = None,
    domain_id: Annotated[str | None, Query()] = None,
    severity: Annotated[SeverityLiteral | None, Query()] = None,
    finding_status: Annotated[FindingStatusLiteral | None, Query(alias="status")] = None,
    confidence: Annotated[ConfidenceLiteral | None, Query()] = None,
    vuln_type: Annotated[str | None, Query()] = None,
    endpoint: Annotated[str | None, Query()] = None,
    user_id: str = Depends(get_current_user_id),
) -> FindingListOut:
    decoded = decode_cursor(cursor)
    parsed_domain_id = parse_uuid(domain_id, field_name="domain_id") if domain_id else None

    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        clauses = ["workspace_id = $1::uuid"]
        params: list[Any] = [workspace.workspace_id]

        if parsed_domain_id is not None:
            params.append(parsed_domain_id)
            clauses.append(f"domain_id = ${len(params)}::uuid")
        if severity is not None:
            params.append(severity)
            clauses.append(f"severity = ${len(params)}::public.severity")
        if finding_status is not None:
            params.append(finding_status)
            clauses.append(f"status = ${len(params)}::public.finding_status")
        if confidence is not None:
            params.append(confidence)
            clauses.append(f"confidence = ${len(params)}::public.confidence")
        if vuln_type is not None:
            params.append(vuln_type.strip())
            clauses.append(f"vuln_type = ${len(params)}")
        if endpoint is not None:
            params.append(endpoint.strip())
            clauses.append(f"endpoint_path = ${len(params)}")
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
              id, domain_id, first_seen_scan_id, last_seen_scan_id,
              fingerprint, vuln_type, severity, confidence, status,
              endpoint_path, http_method, parameter, title, description,
              impact, owasp_category, evidence, verified_at, created_at, updated_at
            from public.findings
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
    return FindingListOut(items=[_finding_from_row(row) for row in page], next_cursor=next_cursor)


@router.get("/{finding_id}", response_model=FindingOut)
async def get_finding(
    finding_id: str,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> FindingOut:
    parsed_id = parse_uuid(finding_id, field_name="finding_id")
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id, require_active=False)
        row = await conn.fetchrow(
            """
            select
              id, domain_id, first_seen_scan_id, last_seen_scan_id,
              fingerprint, vuln_type, severity, confidence, status,
              endpoint_path, http_method, parameter, title, description,
              impact, owasp_category, evidence, verified_at, created_at, updated_at
            from public.findings
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            parsed_id,
            workspace.workspace_id,
        )
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Finding not found.")
    return _finding_from_row(row)


@router.patch("/{finding_id}", response_model=FindingOut)
async def update_finding_status(
    finding_id: str,
    payload: FindingUpdateIn,
    request: Request,
    user_id: str = Depends(get_current_user_id),
) -> FindingOut:
    parsed_id = parse_uuid(finding_id, field_name="finding_id")
    client_ip = extract_client_ip(request.client.host if request.client else None)
    pool = get_pool(request)
    async with pool.acquire() as conn:
        workspace = await resolve_owner_workspace(conn, user_id)
        async with conn.transaction():
            row = await conn.fetchrow(
                """
                update public.findings
                set status = $3::public.finding_status,
                    updated_at = now()
                where id = $1::uuid and workspace_id = $2::uuid
                returning
                  id, domain_id, first_seen_scan_id, last_seen_scan_id,
                  fingerprint, vuln_type, severity, confidence, status,
                  endpoint_path, http_method, parameter, title, description,
                  impact, owasp_category, evidence, verified_at, created_at, updated_at
                """,
                parsed_id,
                workspace.workspace_id,
                payload.status,
            )
            if row is None:
                raise ApiError(404, "NOT_FOUND", "Finding not found.")
            await conn.execute(
                """
                insert into public.audit_logs (
                  workspace_id, actor_user_id, action, resource_type, resource_id, ip, metadata
                )
                values (
                  $1::uuid, $2::uuid, 'finding.status_updated',
                  'finding', $3::uuid, $4::inet, $5::jsonb
                )
                """,
                workspace.workspace_id,
                user_id,
                parsed_id,
                client_ip,
                json.dumps({"status": payload.status}),
            )
    return _finding_from_row(row)
