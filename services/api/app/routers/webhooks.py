"""Hardened GitHub App webhook ingestion endpoint (plan.md §10.2, §10.3, §11.1).

Security invariants (AGENTS.md §4, §5, §7):
- Payload size is bounded before buffering.
- ``X-Hub-Signature-256`` is verified with ``hmac.compare_digest`` against the
  raw request bytes before any JSON parsing.
- Deliveries are deduplicated atomically via ``public.webhook_deliveries.delivery_id``
  so replayed webhooks never enqueue duplicate scans or re-run state transitions.
- Raw webhook payloads and secrets are never persisted or logged.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, cast

import asyncpg
from fastapi import APIRouter, Header, Request

from app.db import get_pool
from app.errors import ApiError
from app.github import (
    compute_payload_sha256,
    read_bounded_body,
    verify_github_webhook_signature,
)
from app.sanitizer import sanitize_data
from app.schemas import GitHubWebhookOut

logger = logging.getLogger("mirsad.api")

router = APIRouter(prefix="/api/v1/webhooks", tags=["webhooks"])

_EVENT_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_DELIVERY_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,128}$")


def _advance_monthly_window(period_end: datetime, now_utc: datetime) -> tuple[datetime, datetime]:
    start = period_end
    end = start + timedelta(days=30)
    while end <= now_utc:
        start = end
        end = start + timedelta(days=30)
    return start, end


async def _write_webhook_audit(
    conn: asyncpg.Connection,
    *,
    workspace_id: str,
    action: str,
    resource_type: str,
    resource_id: str | None,
    metadata: dict[str, Any],
) -> None:
    await conn.execute(
        """
        insert into public.audit_logs (
          workspace_id, actor_user_id, action, resource_type, resource_id, metadata
        )
        values ($1::uuid, null, $2, $3, $4::uuid, $5::jsonb)
        """,
        workspace_id,
        action,
        resource_type,
        resource_id,
        json.dumps(sanitize_data(metadata)),
    )


async def _resolve_connected_repo(
    conn: asyncpg.Connection, *, installation_id: int | None, repo_id: int | None
) -> asyncpg.Record | None:
    if installation_id is None or repo_id is None:
        return None
    return await conn.fetchrow(
        """
        select rc.id, rc.workspace_id, rc.repo_full_name, rc.default_branch, rc.status,
               gi.status as installation_status
        from public.repo_connections rc
        left join public.github_installations gi on gi.id = rc.github_installation_id
        where rc.installation_id = $1
          and rc.repo_id = $2
          and rc.status = 'connected'
          and (gi.status is null or gi.status = 'connected')
        limit 1
        """,
        installation_id,
        repo_id,
    )


async def _enqueue_webhook_scan(
    conn: asyncpg.Connection,
    *,
    workspace_id: str,
    domain: asyncpg.Record,
    repo_conn_id: str,
    trigger: Literal["push", "deploy", "reverify"],
    target_finding_id: str | None,
    delivery_id: str,
    event_message: str,
    metadata: dict[str, Any],
) -> tuple[bool, str]:
    suspended = await conn.fetchval(
        "select suspended_at from public.workspaces where id = $1::uuid",
        workspace_id,
    )
    if suspended is not None:
        return False, "skipped_workspace_suspended"

    active_scan = await conn.fetchval(
        """
        select id from public.scans
        where workspace_id = $1::uuid and status in ('queued', 'running')
        limit 1
        """,
        workspace_id,
    )
    if active_scan is not None:
        return False, "skipped_scan_active"

    limits = await conn.fetchrow(
        """
        select scans_per_month, scans_used, period_start, period_end
        from public.plan_limits
        where workspace_id = $1::uuid
        for update
        """,
        workspace_id,
    )
    if limits is None:
        return False, "skipped_plan_missing"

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
            workspace_id,
            new_start,
            new_end,
        )
        scans_used = 0

    if scans_used >= scans_per_month:
        return False, "skipped_quota_exceeded"

    env = str(domain["environment"])
    policy_mode = "safe" if env == "production" else "deep"
    domain_id = str(domain["id"])
    idem_key = f"gh-webhook:{delivery_id}"

    await conn.execute(
        """
        update public.plan_limits
        set scans_used = $2, updated_at = now()
        where workspace_id = $1::uuid
        """,
        workspace_id,
        scans_used + 1,
    )

    try:
        scan_row = await conn.fetchrow(
            """
            insert into public.scans (
              workspace_id, domain_id, repo_connection_id, mode, policy_mode,
              environment, trigger, status, target_finding_id, idempotency_key
            )
            values (
              $1::uuid, $2::uuid, $3::uuid, 'grey_box', $4,
              $5::public.environment, $6::public.scan_trigger, 'queued',
              $7::uuid, $8
            )
            returning id
            """,
            workspace_id,
            domain_id,
            repo_conn_id,
            policy_mode,
            env,
            trigger,
            target_finding_id,
            idem_key,
        )
    except asyncpg.UniqueViolationError:
        await conn.execute(
            """
            update public.plan_limits
            set scans_used = $2, updated_at = now()
            where workspace_id = $1::uuid
            """,
            workspace_id,
            scans_used,
        )
        return False, "skipped_scan_active"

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
        workspace_id,
    )
    await conn.execute(
        """
        insert into public.scan_events (scan_id, phase, level, message, metadata)
        values ($1::uuid, 'queued', 'info', $2, $3::jsonb)
        """,
        scan_id,
        event_message,
        json.dumps(sanitize_data({"trigger": trigger, "policy_mode": policy_mode, **metadata})),
    )
    await _write_webhook_audit(
        conn,
        workspace_id=workspace_id,
        action=f"scan.webhook_{trigger}_queued",
        resource_type="scan",
        resource_id=scan_id,
        metadata={"domain_id": domain_id, "delivery_id": delivery_id, **metadata},
    )
    return True, "scan_enqueued"


async def _handle_installation_event(
    conn: asyncpg.Connection,
    *,
    action: str | None,
    installation_id: int | None,
    payload: dict[str, Any],
) -> tuple[Literal["processed", "ignored"], str | None, str]:
    if installation_id is None:
        return "ignored", None, "missing_installation_id"

    inst = await conn.fetchrow(
        """
        select id, workspace_id, account_login, status
        from public.github_installations
        where installation_id = $1
        for update
        """,
        installation_id,
    )
    if inst is None:
        return "ignored", None, "unclaimed_installation"

    inst_uuid = str(inst["id"])
    workspace_id = str(inst["workspace_id"])

    if action == "deleted":
        await conn.execute(
            """
            update public.github_installations
            set status = 'disconnected', disconnected_at = now(), updated_at = now()
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            inst_uuid,
            workspace_id,
        )
        repo_rows = await conn.fetch(
            """
            update public.repo_connections
            set status = 'disconnected', disconnected_at = now(), updated_at = now()
            where workspace_id = $1::uuid
              and (github_installation_id = $2::uuid or installation_id = $3)
            returning id
            """,
            workspace_id,
            inst_uuid,
            installation_id,
        )
        if repo_rows:
            await conn.execute(
                """
                update public.domains
                set repo_connection_id = null, updated_at = now()
                where workspace_id = $1::uuid
                  and repo_connection_id = any($2::uuid[])
                """,
                workspace_id,
                [r["id"] for r in repo_rows],
            )
        owner_id = await conn.fetchval(
            "select owner_user_id from public.workspaces where id = $1::uuid",
            workspace_id,
        )
        if owner_id is not None:
            await conn.execute(
                """
                insert into public.notifications (workspace_id, user_id, type, title, body)
                values ($1::uuid, $2::uuid, 'github_disconnected', $3, $4)
                """,
                workspace_id,
                str(owner_id),
                "GitHub App uninstalled",
                (
                    "GitHub App installation was removed on GitHub. "
                    "Automated PR fixes are paused; scan-only mode remains active."
                ),
            )
        await _write_webhook_audit(
            conn,
            workspace_id=workspace_id,
            action="github.webhook_installation_deleted",
            resource_type="github_installation",
            resource_id=inst_uuid,
            metadata={"installation_id": installation_id},
        )
        return "processed", workspace_id, "installation_disconnected"

    if action == "suspend":
        await conn.execute(
            """
            update public.github_installations
            set status = 'suspended',
                suspended_at = coalesce(suspended_at, now()),
                updated_at = now()
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            inst_uuid,
            workspace_id,
        )
        await _write_webhook_audit(
            conn,
            workspace_id=workspace_id,
            action="github.webhook_installation_suspended",
            resource_type="github_installation",
            resource_id=inst_uuid,
            metadata={"installation_id": installation_id},
        )
        return "processed", workspace_id, "installation_suspended"

    if action == "unsuspend":
        if inst["status"] == "disconnected":
            return "ignored", workspace_id, "stale_event_ignored"
        await conn.execute(
            """
            update public.github_installations
            set status = 'connected', suspended_at = null, updated_at = now()
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            inst_uuid,
            workspace_id,
        )
        await _write_webhook_audit(
            conn,
            workspace_id=workspace_id,
            action="github.webhook_installation_unsuspended",
            resource_type="github_installation",
            resource_id=inst_uuid,
            metadata={"installation_id": installation_id},
        )
        return "processed", workspace_id, "installation_unsuspended"

    if action in {"created", "new_permissions_accepted"}:
        inst_obj = payload.get("installation")
        if isinstance(inst_obj, dict) and inst["status"] != "disconnected":
            sel = "all" if inst_obj.get("repository_selection") == "all" else "selected"
            perms_raw = inst_obj.get("permissions")
            perms = (
                {str(k): str(v) for k, v in perms_raw.items()}
                if isinstance(perms_raw, dict)
                else {}
            )
            await conn.execute(
                """
                update public.github_installations
                set repository_selection = $3,
                    permissions = $4::jsonb,
                    last_synced_at = now(),
                    updated_at = now()
                where id = $1::uuid and workspace_id = $2::uuid
                """,
                inst_uuid,
                workspace_id,
                sel,
                json.dumps(perms),
            )
            await _write_webhook_audit(
                conn,
                workspace_id=workspace_id,
                action="github.webhook_installation_updated",
                resource_type="github_installation",
                resource_id=inst_uuid,
                metadata={"installation_id": installation_id, "action": action},
            )
            return "processed", workspace_id, "installation_updated"

    return "ignored", workspace_id, "unsupported_installation_action"


async def _handle_installation_repos_event(
    conn: asyncpg.Connection,
    *,
    installation_id: int | None,
    payload: dict[str, Any],
) -> tuple[Literal["processed", "ignored"], str | None, str]:
    if installation_id is None:
        return "ignored", None, "missing_installation_id"

    inst = await conn.fetchrow(
        """
        select id, workspace_id, status
        from public.github_installations
        where installation_id = $1
        for update
        """,
        installation_id,
    )
    if inst is None or inst["status"] == "disconnected":
        return "ignored", str(inst["workspace_id"]) if inst else None, "unclaimed_installation"

    inst_uuid = str(inst["id"])
    workspace_id = str(inst["workspace_id"])

    added = payload.get("repositories_added")
    if isinstance(added, list):
        for repo in added:
            if not isinstance(repo, dict):
                continue
            repo_id = repo.get("id")
            full_name = repo.get("full_name")
            if not isinstance(repo_id, int) or not isinstance(full_name, str):
                continue
            await conn.execute(
                """
                insert into public.repo_connections (
                  workspace_id, github_installation_id, installation_id, repo_id,
                  repo_full_name, is_private, status, disconnected_at
                )
                values ($1::uuid, $2::uuid, $3, $4, $5, $6, 'connected', null)
                on conflict (workspace_id, repo_id) do update set
                  github_installation_id = excluded.github_installation_id,
                  installation_id = excluded.installation_id,
                  repo_full_name = excluded.repo_full_name,
                  is_private = excluded.is_private,
                  status = 'connected',
                  disconnected_at = null,
                  updated_at = now()
                """,
                workspace_id,
                inst_uuid,
                installation_id,
                repo_id,
                full_name,
                bool(repo.get("private", False)),
            )

    removed = payload.get("repositories_removed")
    if isinstance(removed, list):
        removed_repo_ids = [
            r["id"] for r in removed if isinstance(r, dict) and isinstance(r.get("id"), int)
        ]
        if removed_repo_ids:
            removed_rows = await conn.fetch(
                """
                update public.repo_connections
                set status = 'disconnected', disconnected_at = now(), updated_at = now()
                where workspace_id = $1::uuid
                  and installation_id = $2
                  and repo_id = any($3::bigint[])
                returning id
                """,
                workspace_id,
                installation_id,
                removed_repo_ids,
            )
            if removed_rows:
                await conn.execute(
                    """
                    update public.domains
                    set repo_connection_id = null, updated_at = now()
                    where workspace_id = $1::uuid
                      and repo_connection_id = any($2::uuid[])
                    """,
                    workspace_id,
                    [r["id"] for r in removed_rows],
                )

    await _write_webhook_audit(
        conn,
        workspace_id=workspace_id,
        action="github.webhook_repositories_updated",
        resource_type="github_installation",
        resource_id=inst_uuid,
        metadata={"installation_id": installation_id},
    )
    return "processed", workspace_id, "repositories_synced"


async def _handle_push_event(
    conn: asyncpg.Connection,
    *,
    installation_id: int | None,
    repo_id: int | None,
    delivery_id: str,
    payload: dict[str, Any],
) -> tuple[Literal["processed", "ignored"], str | None, str]:
    repo_conn = await _resolve_connected_repo(
        conn, installation_id=installation_id, repo_id=repo_id
    )
    if repo_conn is None:
        return "ignored", None, "unlinked_repository"

    workspace_id = str(repo_conn["workspace_id"])
    repo_conn_id = str(repo_conn["id"])
    repo_obj = payload.get("repository")
    payload_branch = (
        str(repo_obj.get("default_branch"))
        if isinstance(repo_obj, dict) and repo_obj.get("default_branch")
        else None
    )
    default_branch = cast(str | None, repo_conn["default_branch"]) or payload_branch or "main"
    ref = payload.get("ref")
    if not isinstance(ref, str) or ref != f"refs/heads/{default_branch}":
        return "ignored", workspace_id, "non_default_branch"

    commit_sha = str(payload.get("after") or "")[:64]
    domain = await conn.fetchrow(
        """
        select id, name, environment
        from public.domains
        where workspace_id = $1::uuid
          and repo_connection_id = $2::uuid
          and verification_status = 'verified'
          and verified_at is not null
          and consent_at is not null
          and consent_version is not null
        order by case when environment = 'staging' then 0 else 1 end, created_at asc
        limit 1
        """,
        workspace_id,
        repo_conn_id,
    )
    if domain is None:
        return "ignored", workspace_id, "no_eligible_domain"

    enqueued, outcome = await _enqueue_webhook_scan(
        conn,
        workspace_id=workspace_id,
        domain=domain,
        repo_conn_id=repo_conn_id,
        trigger="push",
        target_finding_id=None,
        delivery_id=delivery_id,
        event_message=f"Push to {default_branch} queued grey-box scan.",
        metadata={
            "branch": default_branch,
            "commit_sha": commit_sha,
            "repo_full_name": str(repo_conn["repo_full_name"]),
        },
    )
    return ("processed" if enqueued else "ignored"), workspace_id, outcome


async def _handle_pull_request_event(
    conn: asyncpg.Connection,
    *,
    action: str | None,
    installation_id: int | None,
    repo_id: int | None,
    payload: dict[str, Any],
) -> tuple[Literal["processed", "ignored"], str | None, str]:
    repo_conn = await _resolve_connected_repo(
        conn, installation_id=installation_id, repo_id=repo_id
    )
    if repo_conn is None:
        return "ignored", None, "unlinked_repository"

    workspace_id = str(repo_conn["workspace_id"])
    repo_conn_id = str(repo_conn["id"])
    pr = payload.get("pull_request")
    if not isinstance(pr, dict):
        return "ignored", workspace_id, "missing_pull_request"

    pr_number = pr.get("number") if isinstance(pr.get("number"), int) else None
    head_raw = pr.get("head")
    head = head_raw if isinstance(head_raw, dict) else {}
    head_ref = head.get("ref") if isinstance(head.get("ref"), str) else None
    head_sha = head.get("sha") if isinstance(head.get("sha"), str) else None
    merge_sha = pr.get("merge_commit_sha") if isinstance(pr.get("merge_commit_sha"), str) else None
    merged = bool(pr.get("merged", False))
    mergeable_state = (
        str(pr.get("mergeable_state")) if pr.get("mergeable_state") is not None else None
    )

    patch = await conn.fetchrow(
        """
        select id, finding_id, status
        from public.patches
        where workspace_id = $1::uuid
          and repo_connection_id = $2::uuid
          and (
            ($3::integer is not null and pr_number = $3::integer)
            or ($4::text is not null and branch_name = $4::text)
          )
        order by created_at desc
        limit 1
        for update
        """,
        workspace_id,
        repo_conn_id,
        pr_number,
        head_ref,
    )
    if patch is None:
        return "ignored", workspace_id, "non_mirsad_pr_ignored"

    patch_id = str(patch["id"])
    finding_id = str(patch["finding_id"])
    cur_status = str(patch["status"])

    # Terminal merged state guard: stale/out-of-order events never un-merge a PR.
    if cur_status == "merged":
        return "ignored", workspace_id, "stale_event_ignored"

    if action == "closed" and merged:
        await conn.execute(
            """
            update public.patches
            set status = 'merged',
                merged_at = coalesce(merged_at, now()),
                commit_sha = coalesce($3, commit_sha),
                pr_number = coalesce($4, pr_number),
                updated_at = now()
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            patch_id,
            workspace_id,
            merge_sha or head_sha,
            pr_number,
        )
        await conn.execute(
            """
            update public.findings
            set status = 'waiting_deploy', updated_at = now()
            where id = $1::uuid
              and workspace_id = $2::uuid
              and status in (
                'open', 'patch_needs_review', 'pr_open', 'still_vulnerable', 'regression'
              )
            """,
            finding_id,
            workspace_id,
        )
        outcome = "pr_merged"
    elif action == "closed":
        await conn.execute(
            """
            update public.patches
            set status = 'closed',
                pr_number = coalesce($3, pr_number),
                updated_at = now()
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            patch_id,
            workspace_id,
            pr_number,
        )
        await conn.execute(
            """
            update public.findings
            set status = 'open', updated_at = now()
            where id = $1::uuid
              and workspace_id = $2::uuid
              and status in ('pr_open', 'patch_needs_review')
            """,
            finding_id,
            workspace_id,
        )
        outcome = "pr_closed"
    elif action in {"opened", "reopened", "synchronize", "ready_for_review", "converted_to_draft"}:
        if cur_status == "closed" and action != "reopened":
            return "ignored", workspace_id, "stale_event_ignored"
        next_status = "needs_rebase" if mergeable_state == "dirty" else "pr_open"
        if action == "ready_for_review":
            next_is_draft = False
        elif action == "converted_to_draft":
            next_is_draft = True
        else:
            next_is_draft = bool(pr.get("draft", True))
        raw_html_url = pr.get("html_url") if isinstance(pr.get("html_url"), str) else None
        safe_html_url = (
            raw_html_url
            if raw_html_url and raw_html_url.startswith("https://github.com/")
            else None
        )
        await conn.execute(
            """
            update public.patches
            set status = $3::public.patch_status,
                commit_sha = coalesce($4, commit_sha),
                pr_number = coalesce($5, pr_number),
                is_draft = $6,
                pr_url = coalesce($7, pr_url),
                updated_at = now()
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            patch_id,
            workspace_id,
            next_status,
            head_sha,
            pr_number,
            next_is_draft,
            safe_html_url,
        )
        await conn.execute(
            """
            update public.findings
            set status = 'pr_open', updated_at = now()
            where id = $1::uuid
              and workspace_id = $2::uuid
              and status in ('open', 'patch_needs_review')
            """,
            finding_id,
            workspace_id,
        )
        outcome = "pr_updated"
    else:
        return "ignored", workspace_id, "unsupported_pr_action"

    await _write_webhook_audit(
        conn,
        workspace_id=workspace_id,
        action="github.webhook_pull_request",
        resource_type="patch",
        resource_id=patch_id,
        metadata={"action": action, "pr_number": pr_number, "outcome": outcome},
    )
    return "processed", workspace_id, outcome


async def _handle_pr_review_event(
    conn: asyncpg.Connection,
    *,
    installation_id: int | None,
    repo_id: int | None,
    payload: dict[str, Any],
) -> tuple[Literal["processed", "ignored"], str | None, str]:
    repo_conn = await _resolve_connected_repo(
        conn, installation_id=installation_id, repo_id=repo_id
    )
    if repo_conn is None:
        return "ignored", None, "unlinked_repository"

    workspace_id = str(repo_conn["workspace_id"])
    review = payload.get("review")
    pr = payload.get("pull_request")
    if not isinstance(review, dict) or not isinstance(pr, dict):
        return "ignored", workspace_id, "missing_review_payload"
    if str(review.get("state") or "").lower() != "changes_requested":
        return "ignored", workspace_id, "review_state_ignored"

    pr_number = pr.get("number") if isinstance(pr.get("number"), int) else None
    if pr_number is None:
        return "ignored", workspace_id, "missing_pr_number"

    patch = await conn.fetchrow(
        """
        select id, finding_id, status
        from public.patches
        where workspace_id = $1::uuid
          and repo_connection_id = $2::uuid
          and pr_number = $3
        for update
        """,
        workspace_id,
        str(repo_conn["id"]),
        pr_number,
    )
    if patch is None:
        return "ignored", workspace_id, "non_mirsad_pr_ignored"
    if patch["status"] in ("merged", "closed"):
        return "ignored", workspace_id, "stale_event_ignored"

    patch_id = str(patch["id"])
    await conn.execute(
        """
        update public.patches
        set status = 'changes_requested', updated_at = now()
        where id = $1::uuid and workspace_id = $2::uuid
        """,
        patch_id,
        workspace_id,
    )
    await conn.execute(
        """
        update public.findings
        set status = 'patch_needs_review', updated_at = now()
        where id = $1::uuid
          and workspace_id = $2::uuid
          and status in ('open', 'pr_open')
        """,
        str(patch["finding_id"]),
        workspace_id,
    )
    await _write_webhook_audit(
        conn,
        workspace_id=workspace_id,
        action="github.webhook_pr_changes_requested",
        resource_type="patch",
        resource_id=patch_id,
        metadata={"pr_number": pr_number},
    )
    return "processed", workspace_id, "changes_requested"


async def _handle_check_event(
    conn: asyncpg.Connection,
    *,
    event: str,
    action: str | None,
    installation_id: int | None,
    repo_id: int | None,
    payload: dict[str, Any],
) -> tuple[Literal["processed", "ignored"], str | None, str]:
    if action != "completed":
        return "ignored", None, "check_not_completed"
    repo_conn = await _resolve_connected_repo(
        conn, installation_id=installation_id, repo_id=repo_id
    )
    if repo_conn is None:
        return "ignored", None, "unlinked_repository"

    workspace_id = str(repo_conn["workspace_id"])
    obj = payload.get("check_suite") if event == "check_suite" else payload.get("check_run")
    if not isinstance(obj, dict):
        return "ignored", workspace_id, "missing_check_payload"

    conclusion = str(obj.get("conclusion") or "neutral")
    head_sha = obj.get("head_sha") if isinstance(obj.get("head_sha"), str) else None
    head_branch = obj.get("head_branch") if isinstance(obj.get("head_branch"), str) else None
    prs = obj.get("pull_requests")
    pr_numbers = [
        p["number"] for p in prs if isinstance(p, dict) and isinstance(p.get("number"), int)
    ] if isinstance(prs, list) else []

    patch = await conn.fetchrow(
        """
        select id, status
        from public.patches
        where workspace_id = $1::uuid
          and repo_connection_id = $2::uuid
          and (
            (cardinality($3::integer[]) > 0 and pr_number = any($3::integer[]))
            or ($4::text is not null and branch_name = $4::text)
            or ($5::text is not null and commit_sha = $5::text)
          )
        order by created_at desc
        limit 1
        for update
        """,
        workspace_id,
        str(repo_conn["id"]),
        pr_numbers,
        head_branch,
        head_sha,
    )
    if patch is None:
        return "ignored", workspace_id, "non_mirsad_check_ignored"
    if patch["status"] in ("merged", "closed"):
        return "ignored", workspace_id, "stale_event_ignored"

    patch_id = str(patch["id"])
    next_patch_status = (
        "ci_failed"
        if conclusion in {"failure", "timed_out", "action_required"}
        and patch["status"] == "pr_open"
        else str(patch["status"])
    )
    await conn.execute(
        """
        update public.patches
        set ci_status = $3,
            status = $4::public.patch_status,
            updated_at = now()
        where id = $1::uuid and workspace_id = $2::uuid
        """,
        patch_id,
        workspace_id,
        conclusion,
        next_patch_status,
    )
    await _write_webhook_audit(
        conn,
        workspace_id=workspace_id,
        action="github.webhook_ci_status",
        resource_type="patch",
        resource_id=patch_id,
        metadata={"conclusion": conclusion},
    )
    return "processed", workspace_id, "ci_status_updated"


async def _handle_deployment_status_event(
    conn: asyncpg.Connection,
    *,
    installation_id: int | None,
    repo_id: int | None,
    delivery_id: str,
    payload: dict[str, Any],
) -> tuple[Literal["processed", "ignored"], str | None, str]:
    repo_conn = await _resolve_connected_repo(
        conn, installation_id=installation_id, repo_id=repo_id
    )
    if repo_conn is None:
        return "ignored", None, "unlinked_repository"

    workspace_id = str(repo_conn["workspace_id"])
    repo_conn_id = str(repo_conn["id"])
    dep_status = payload.get("deployment_status")
    state = str(dep_status.get("state") or "") if isinstance(dep_status, dict) else ""
    if state != "success":
        return "ignored", workspace_id, "deployment_not_success"

    domain = await conn.fetchrow(
        """
        select id, name, environment
        from public.domains
        where workspace_id = $1::uuid
          and repo_connection_id = $2::uuid
          and verification_status = 'verified'
          and verified_at is not null
          and consent_at is not null
          and consent_version is not null
        order by case when environment = 'staging' then 0 else 1 end, created_at asc
        limit 1
        """,
        workspace_id,
        repo_conn_id,
    )
    if domain is None:
        return "ignored", workspace_id, "no_eligible_domain"

    waiting_finding = await conn.fetchrow(
        """
        select id from public.findings
        where workspace_id = $1::uuid
          and domain_id = $2::uuid
          and status = 'waiting_deploy'
        order by updated_at asc
        limit 1
        """,
        workspace_id,
        str(domain["id"]),
    )
    if waiting_finding is None:
        return "ignored", workspace_id, "no_waiting_findings"

    finding_id = str(waiting_finding["id"])
    enqueued, outcome = await _enqueue_webhook_scan(
        conn,
        workspace_id=workspace_id,
        domain=domain,
        repo_conn_id=repo_conn_id,
        trigger="reverify",
        target_finding_id=finding_id,
        delivery_id=delivery_id,
        event_message="Deployment succeeded; queued focused re-verification scan.",
        metadata={"target_finding_id": finding_id},
    )
    if enqueued:
        await conn.execute(
            """
            update public.findings
            set status = 'verifying', updated_at = now()
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            finding_id,
            workspace_id,
        )
        return "processed", workspace_id, "reverify_enqueued"
    return "ignored", workspace_id, outcome


@router.post("/github", response_model=GitHubWebhookOut)
async def github_webhook(
    request: Request,
    x_hub_signature_256: str | None = Header(default=None, alias="X-Hub-Signature-256"),
    x_github_event: str | None = Header(default=None, alias="X-GitHub-Event"),
    x_github_delivery: str | None = Header(default=None, alias="X-GitHub-Delivery"),
) -> GitHubWebhookOut:
    settings = request.app.state.settings
    raw_body = await read_bounded_body(request, max_bytes=settings.github_webhook_max_bytes)

    # Verify HMAC-SHA256 against exact raw bytes BEFORE parsing JSON.
    verify_github_webhook_signature(
        raw_body,
        x_hub_signature_256,
        settings.github_webhook_secret,
    )

    if not x_github_event or not _EVENT_RE.fullmatch(x_github_event.strip()):
        raise ApiError(400, "BAD_REQUEST", "Missing or invalid X-GitHub-Event header.")
    if not x_github_delivery or not _DELIVERY_RE.fullmatch(x_github_delivery.strip()):
        raise ApiError(400, "BAD_REQUEST", "Missing or invalid X-GitHub-Delivery header.")

    event = x_github_event.strip()
    delivery_id = x_github_delivery.strip()

    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApiError(400, "BAD_REQUEST", "Malformed JSON webhook payload.") from exc

    if not isinstance(parsed, dict):
        raise ApiError(400, "BAD_REQUEST", "Webhook payload must be a JSON object.")

    action = str(parsed["action"]) if isinstance(parsed.get("action"), str) else None
    inst_obj = parsed.get("installation")
    installation_id = (
        cast(int, inst_obj["id"])
        if isinstance(inst_obj, dict) and isinstance(inst_obj.get("id"), int)
        else None
    )
    repo_obj = parsed.get("repository")
    repo_id = (
        cast(int, repo_obj["id"])
        if isinstance(repo_obj, dict) and isinstance(repo_obj.get("id"), int)
        else None
    )
    payload_sha256 = compute_payload_sha256(raw_body)

    pool = get_pool(request)
    async with pool.acquire() as conn:
        async with conn.transaction():
            claimed_id = await conn.fetchval(
                """
                insert into public.webhook_deliveries (
                  delivery_id, event, action, installation_id, repo_id, payload_sha256, status
                )
                values ($1, $2, $3, $4, $5, $6, 'processing')
                on conflict (delivery_id) do nothing
                returning id
                """,
                delivery_id,
                event,
                action,
                installation_id,
                repo_id,
                payload_sha256,
            )
            if claimed_id is None:
                logger.info(
                    "duplicate github webhook ignored",
                    extra={"delivery_id": delivery_id, "event": event},
                )
                return GitHubWebhookOut(
                    status="duplicate",
                    delivery_id=delivery_id,
                    event=event,
                    outcome="duplicate_delivery_ignored",
                )

            result_status: Literal["processed", "ignored"] = "ignored"
            workspace_id: str | None = None
            outcome = "unsupported_event"

            if event == "ping":
                result_status, workspace_id, outcome = "processed", None, "pong"
            elif event == "installation":
                result_status, workspace_id, outcome = await _handle_installation_event(
                    conn, action=action, installation_id=installation_id, payload=parsed
                )
            elif event == "installation_repositories":
                result_status, workspace_id, outcome = await _handle_installation_repos_event(
                    conn, installation_id=installation_id, payload=parsed
                )
            elif event == "push":
                result_status, workspace_id, outcome = await _handle_push_event(
                    conn,
                    installation_id=installation_id,
                    repo_id=repo_id,
                    delivery_id=delivery_id,
                    payload=parsed,
                )
            elif event == "pull_request":
                result_status, workspace_id, outcome = await _handle_pull_request_event(
                    conn,
                    action=action,
                    installation_id=installation_id,
                    repo_id=repo_id,
                    payload=parsed,
                )
            elif event == "pull_request_review":
                result_status, workspace_id, outcome = await _handle_pr_review_event(
                    conn, installation_id=installation_id, repo_id=repo_id, payload=parsed
                )
            elif event in {"check_suite", "check_run"}:
                result_status, workspace_id, outcome = await _handle_check_event(
                    conn,
                    event=event,
                    action=action,
                    installation_id=installation_id,
                    repo_id=repo_id,
                    payload=parsed,
                )
            elif event == "deployment_status":
                result_status, workspace_id, outcome = await _handle_deployment_status_event(
                    conn,
                    installation_id=installation_id,
                    repo_id=repo_id,
                    delivery_id=delivery_id,
                    payload=parsed,
                )

            await conn.execute(
                """
                update public.webhook_deliveries
                set status = $2,
                    outcome = $3,
                    workspace_id = $4::uuid,
                    processed_at = now()
                where id = $1::uuid
                """,
                str(claimed_id),
                result_status,
                outcome,
                workspace_id,
            )

    logger.info(
        "github webhook handled",
        extra={
            "delivery_id": delivery_id,
            "event": event,
            "action": action,
            "outcome": outcome,
            "workspace_id": workspace_id,
        },
    )
    return GitHubWebhookOut(
        status=result_status,
        delivery_id=delivery_id,
        event=event,
        outcome=outcome,
    )
