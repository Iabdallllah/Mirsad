"""Server-side workspace resolution (AGENTS.md §5).

Every request touching workspace data resolves ``workspace_id`` strictly from
the authenticated user's ``workspace_members`` row. Client-supplied
``workspace_id`` values are never accepted or trusted.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

import asyncpg

from app.errors import ApiError


@dataclass(frozen=True)
class OwnerWorkspace:
    workspace_id: str
    name: str
    plan: str
    role: str
    suspended: bool


def parse_uuid(value: str, *, field_name: str = "id") -> str:
    try:
        return str(uuid.UUID(value))
    except ValueError as exc:
        raise ApiError(422, "VALIDATION_ERROR", f"Invalid {field_name} format.") from exc


async def resolve_owner_workspace(
    conn: asyncpg.Connection,
    user_id: str,
    *,
    require_active: bool = True,
) -> OwnerWorkspace:
    """Resolve the caller's owner workspace or raise 403/404."""

    row = await conn.fetchrow(
        """
        select w.id, w.name, w.plan, w.suspended_at, m.role
        from public.workspace_members m
        join public.workspaces w on w.id = m.workspace_id
        where m.user_id = $1::uuid
        order by m.created_at
        limit 1
        """,
        user_id,
    )
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Workspace not found.")
    if row["role"] != "owner":
        raise ApiError(403, "FORBIDDEN", "Workspace owner role is required.")
    suspended = row["suspended_at"] is not None
    if require_active and suspended:
        raise ApiError(403, "WORKSPACE_SUSPENDED", "Workspace is suspended.")
    return OwnerWorkspace(
        workspace_id=str(row["id"]),
        name=str(row["name"]),
        plan=str(row["plan"]),
        role=str(row["role"]),
        suspended=suspended,
    )
