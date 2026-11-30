"""Postgres SKIP LOCKED queue operations for scan_jobs (plan.md §4.3, §11.2)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import cast

import asyncpg

from .agents.blue import PatchTargetContext
from .sanitizer import sanitize_data, sanitize_text


@dataclass(frozen=True)
class ClaimedJob:
    job_id: str
    scan_id: str
    workspace_id: str
    attempts: int
    max_attempts: int


@dataclass(frozen=True)
class ClaimedPatchJob:
    job_id: str
    patch_id: str
    finding_id: str
    workspace_id: str
    attempts: int
    max_attempts: int


@dataclass(frozen=True)
class ScanTargetContext:
    scan_id: str
    workspace_id: str
    domain_id: str
    domain_name: str
    domain_environment: str
    scan_environment: str
    verification_status: str
    verified_at: datetime | None
    consent_version: str | None
    consent_at: datetime | None
    scan_mode: str
    policy_mode: str
    trigger: str
    auth_config_type: str | None
    auth_encrypted_value: str | None


class ScanQueueStore:
    """Service-role Postgres store for claiming, heartbeating, and reclaiming jobs."""

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def upsert_worker_heartbeat(
        self,
        *,
        worker_id: str,
        status: str,
        active_jobs: int,
        metadata: dict[str, object] | None = None,
    ) -> None:
        safe_meta = sanitize_data(metadata or {})
        async with self._pool.acquire() as conn:
            await conn.execute(
                """
                insert into public.worker_heartbeats (
                  worker_id, status, active_jobs, last_heartbeat_at, metadata
                )
                values ($1, $2, $3, now(), $4::jsonb)
                on conflict (worker_id) do update set
                  status = excluded.status,
                  active_jobs = excluded.active_jobs,
                  last_heartbeat_at = now(),
                  metadata = excluded.metadata
                """,
                worker_id,
                status,
                active_jobs,
                json.dumps(safe_meta, ensure_ascii=False, sort_keys=True),
            )

    async def reclaim_stale_jobs(self) -> tuple[int, int]:
        """Requeue or permanently fail expired ``leased`` jobs.

        Returns ``(requeued_count, failed_count)``.
        """

        requeued = 0
        failed = 0
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                stale_rows = await conn.fetch(
                    """
                    select id, scan_id, workspace_id, attempts, max_attempts
                    from public.scan_jobs
                    where status = 'leased'
                      and lease_expires_at is not null
                      and lease_expires_at < now()
                    for update skip locked
                    """
                )
                for row in stale_rows:
                    job_id = str(row["id"])
                    scan_id = str(row["scan_id"])
                    workspace_id = str(row["workspace_id"])
                    attempts = int(row["attempts"])
                    max_attempts = int(row["max_attempts"])

                    if attempts < max_attempts:
                        await conn.execute(
                            """
                            update public.scan_jobs
                            set status = 'queued',
                                worker_id = null,
                                lease_expires_at = null,
                                last_error = 'LEASE_EXPIRED_RECLAIMED',
                                updated_at = now()
                            where id = $1::uuid and workspace_id = $2::uuid
                            """,
                            job_id,
                            workspace_id,
                        )
                        await conn.execute(
                            """
                            update public.scans
                            set status = 'queued',
                                updated_at = now()
                            where id = $1::uuid
                              and workspace_id = $2::uuid
                              and status = 'running'
                            """,
                            scan_id,
                            workspace_id,
                        )
                        await conn.execute(
                            """
                            insert into public.scan_events (scan_id, phase, level, message)
                            values (
                              $1::uuid, 'queued', 'warn',
                              'Worker lease expired; job re-queued for retry.'
                            )
                            """,
                            scan_id,
                        )
                        requeued += 1
                    else:
                        await conn.execute(
                            """
                            update public.scan_jobs
                            set status = 'failed',
                                finished_at = now(),
                                last_error = 'MAX_ATTEMPTS_EXCEEDED',
                                updated_at = now()
                            where id = $1::uuid and workspace_id = $2::uuid
                            """,
                            job_id,
                            workspace_id,
                        )
                        await conn.execute(
                            """
                            update public.scans
                            set status = 'failed',
                                finished_at = now(),
                                error_code = 'MAX_ATTEMPTS_EXCEEDED',
                                error_message = 'Scan exceeded maximum worker lease attempts.',
                                updated_at = now()
                            where id = $1::uuid
                              and workspace_id = $2::uuid
                              and status in ('queued', 'running')
                            """,
                            scan_id,
                            workspace_id,
                        )
                        await conn.execute(
                            """
                            insert into public.scan_events (scan_id, phase, level, message)
                            values (
                              $1::uuid, 'failed', 'error',
                              'Scan failed after exceeding maximum worker attempts.'
                            )
                            """,
                            scan_id,
                        )
                        await conn.execute(
                            """
                            insert into public.audit_logs (
                              workspace_id, action, resource_type, resource_id, metadata
                            )
                            values ($1::uuid, 'scan.failed', 'scan', $2::uuid, $3::jsonb)
                            """,
                            workspace_id,
                            scan_id,
                            json.dumps({"error_code": "MAX_ATTEMPTS_EXCEEDED"}),
                        )
                        failed += 1
        return requeued, failed

    async def claim_next_job(
        self,
        *,
        worker_id: str,
        lease_timeout_sec: int,
    ) -> ClaimedJob | None:
        """Atomically claim one queued scan job with ``FOR UPDATE SKIP LOCKED``."""

        async with self._pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    """
                    with candidate as (
                      select j.id
                      from public.scan_jobs j
                      join public.scans s on s.id = j.scan_id
                      where j.status = 'queued'
                        and s.status = 'queued'
                        and not exists (
                          select 1
                          from public.scan_jobs active
                          where active.workspace_id = j.workspace_id
                            and active.status = 'leased'
                            and active.id <> j.id
                        )
                      order by j.priority desc, j.created_at asc
                      for update of j skip locked
                      limit 1
                    )
                    update public.scan_jobs j
                    set status = 'leased',
                        worker_id = $1,
                        attempts = j.attempts + 1,
                        heartbeat_at = now(),
                        lease_expires_at = now() + make_interval(secs => $2),
                        updated_at = now()
                    from candidate
                    where j.id = candidate.id
                    returning j.id, j.scan_id, j.workspace_id, j.attempts, j.max_attempts
                    """,
                    worker_id,
                    float(lease_timeout_sec),
                )
                if row is None:
                    return None

                job = ClaimedJob(
                    job_id=str(row["id"]),
                    scan_id=str(row["scan_id"]),
                    workspace_id=str(row["workspace_id"]),
                    attempts=int(row["attempts"]),
                    max_attempts=int(row["max_attempts"]),
                )
                await conn.execute(
                    """
                    update public.scans
                    set status = 'running',
                        started_at = coalesce(started_at, now()),
                        updated_at = now()
                    where id = $1::uuid
                      and workspace_id = $2::uuid
                      and status = 'queued'
                    """,
                    job.scan_id,
                    job.workspace_id,
                )
                await conn.execute(
                    """
                    insert into public.scan_events (scan_id, phase, level, message, metadata)
                    values ($1::uuid, 'started', 'info', 'Worker claimed scan job.', $2::jsonb)
                    """,
                    job.scan_id,
                    json.dumps({"attempt": job.attempts}),
                )
                return job

    async def renew_lease(
        self,
        job: ClaimedJob,
        *,
        worker_id: str,
        lease_timeout_sec: int,
    ) -> tuple[bool, bool]:
        """Extend the job lease and report whether the scan was cancelled.

        Returns ``(lease_held, cancel_requested)``.
        """

        async with self._pool.acquire() as conn:
            scan_status = await conn.fetchval(
                """
                select status from public.scans
                where id = $1::uuid and workspace_id = $2::uuid
                """,
                job.scan_id,
                job.workspace_id,
            )
            cancel_requested = scan_status == "cancelled"
            renewed = await conn.fetchval(
                """
                update public.scan_jobs
                set heartbeat_at = now(),
                    lease_expires_at = now() + make_interval(secs => $5),
                    updated_at = now()
                where id = $1::uuid
                  and workspace_id = $2::uuid
                  and status = 'leased'
                  and worker_id = $3
                  and attempts = $4
                returning id
                """,
                job.job_id,
                job.workspace_id,
                worker_id,
                job.attempts,
                float(lease_timeout_sec),
            )
        return renewed is not None, cancel_requested

    async def load_scan_context(self, job: ClaimedJob) -> ScanTargetContext | None:
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                select
                  s.id as scan_id,
                  s.workspace_id,
                  s.domain_id,
                  s.mode as scan_mode,
                  s.policy_mode,
                  s.environment as scan_environment,
                  s.trigger,
                  d.name as domain_name,
                  d.environment as domain_environment,
                  d.verification_status,
                  d.verified_at,
                  d.consent_version,
                  d.consent_at,
                  ac.type as auth_config_type,
                  ac.encrypted_value as auth_encrypted_value
                from public.scans s
                join public.domains d on d.id = s.domain_id and d.workspace_id = s.workspace_id
                left join public.domain_auth_configs ac on ac.domain_id = d.id
                where s.id = $1::uuid and s.workspace_id = $2::uuid
                """,
                job.scan_id,
                job.workspace_id,
            )
        if row is None:
            return None
        return ScanTargetContext(
            scan_id=str(row["scan_id"]),
            workspace_id=str(row["workspace_id"]),
            domain_id=str(row["domain_id"]),
            domain_name=str(row["domain_name"]),
            domain_environment=str(row["domain_environment"]),
            scan_environment=str(row["scan_environment"]),
            verification_status=str(row["verification_status"]),
            verified_at=cast(datetime | None, row["verified_at"]),
            consent_version=cast(str | None, row["consent_version"]),
            consent_at=cast(datetime | None, row["consent_at"]),
            scan_mode=str(row["scan_mode"]),
            policy_mode=str(row["policy_mode"]),
            trigger=str(row["trigger"]),
            auth_config_type=cast(str | None, row["auth_config_type"]),
            auth_encrypted_value=cast(str | None, row["auth_encrypted_value"]),
        )

    async def release_on_shutdown(self, job: ClaimedJob, *, worker_id: str) -> None:
        """Return an interrupted job to the queue if retries remain."""

        async with self._pool.acquire() as conn:
            async with conn.transaction():
                if job.attempts < job.max_attempts:
                    updated = await conn.fetchval(
                        """
                        update public.scan_jobs
                        set status = 'queued',
                            worker_id = null,
                            lease_expires_at = null,
                            last_error = 'WORKER_SHUTDOWN_RELEASED',
                            updated_at = now()
                        where id = $1::uuid
                          and workspace_id = $2::uuid
                          and status = 'leased'
                          and worker_id = $3
                          and attempts = $4
                        returning id
                        """,
                        job.job_id,
                        job.workspace_id,
                        worker_id,
                        job.attempts,
                    )
                    if updated is not None:
                        await conn.execute(
                            """
                            update public.scans
                            set status = 'queued', updated_at = now()
                            where id = $1::uuid
                              and workspace_id = $2::uuid
                              and status = 'running'
                            """,
                            job.scan_id,
                            job.workspace_id,
                        )
                        await conn.execute(
                            """
                            insert into public.scan_events (scan_id, phase, level, message)
                            values (
                              $1::uuid, 'queued', 'warn',
                              'Worker shutting down; job returned to queue.'
                            )
                            """,
                            job.scan_id,
                        )
                else:
                    await self.mark_execution_failed(
                        job,
                        worker_id=worker_id,
                        error_code="WORKER_SHUTDOWN_MAX_ATTEMPTS",
                        message="Worker shut down after exhausting maximum scan attempts.",
                    )

    async def mark_policy_rejected(
        self,
        job: ClaimedJob,
        *,
        worker_id: str,
        error_code: str,
        message: str,
    ) -> None:
        safe_msg = sanitize_text(message)[:500]
        safe_code = sanitize_text(error_code)[:128]
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                updated = await conn.fetchval(
                    """
                    update public.scan_jobs
                    set status = 'failed',
                        finished_at = now(),
                        last_error = $5,
                        updated_at = now()
                    where id = $1::uuid
                      and workspace_id = $2::uuid
                      and status = 'leased'
                      and worker_id = $3
                      and attempts = $4
                    returning id
                    """,
                    job.job_id,
                    job.workspace_id,
                    worker_id,
                    job.attempts,
                    safe_code,
                )
                if updated is None:
                    return
                await conn.execute(
                    """
                    update public.scans
                    set status = 'blocked',
                        finished_at = now(),
                        error_code = $3,
                        error_message = $4,
                        updated_at = now()
                    where id = $1::uuid
                      and workspace_id = $2::uuid
                      and status <> 'cancelled'
                    """,
                    job.scan_id,
                    job.workspace_id,
                    safe_code,
                    safe_msg,
                )
                await conn.execute(
                    """
                    insert into public.scan_events (scan_id, phase, level, message, metadata)
                    values ($1::uuid, 'policy_guard', 'error', $2, $3::jsonb)
                    """,
                    job.scan_id,
                    safe_msg,
                    json.dumps({"error_code": safe_code}),
                )
                await conn.execute(
                    """
                    insert into public.audit_logs (
                      workspace_id, action, resource_type, resource_id, metadata
                    )
                    values ($1::uuid, 'scan.rejected_policy', 'scan', $2::uuid, $3::jsonb)
                    """,
                    job.workspace_id,
                    job.scan_id,
                    json.dumps({"error_code": safe_code}),
                )

    async def mark_execution_failed(
        self,
        job: ClaimedJob,
        *,
        worker_id: str,
        error_code: str,
        message: str,
    ) -> None:
        safe_msg = sanitize_text(message)[:500]
        safe_code = sanitize_text(error_code)[:128]
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                updated = await conn.fetchval(
                    """
                    update public.scan_jobs
                    set status = 'failed',
                        finished_at = now(),
                        last_error = $5,
                        updated_at = now()
                    where id = $1::uuid
                      and workspace_id = $2::uuid
                      and status = 'leased'
                      and worker_id = $3
                      and attempts = $4
                    returning id
                    """,
                    job.job_id,
                    job.workspace_id,
                    worker_id,
                    job.attempts,
                    safe_code,
                )
                if updated is None:
                    return
                await conn.execute(
                    """
                    update public.scans
                    set status = 'failed',
                        finished_at = now(),
                        error_code = $3,
                        error_message = $4,
                        updated_at = now()
                    where id = $1::uuid
                      and workspace_id = $2::uuid
                      and status <> 'cancelled'
                    """,
                    job.scan_id,
                    job.workspace_id,
                    safe_code,
                    safe_msg,
                )
                await conn.execute(
                    """
                    insert into public.scan_events (scan_id, phase, level, message, metadata)
                    values ($1::uuid, 'failed', 'error', $2, $3::jsonb)
                    """,
                    job.scan_id,
                    safe_msg,
                    json.dumps({"error_code": safe_code}),
                )
                await conn.execute(
                    """
                    insert into public.audit_logs (
                      workspace_id, action, resource_type, resource_id, metadata
                    )
                    values ($1::uuid, 'scan.failed', 'scan', $2::uuid, $3::jsonb)
                    """,
                    job.workspace_id,
                    job.scan_id,
                    json.dumps({"error_code": safe_code}),
                )

    @property
    def pool(self) -> asyncpg.Pool:
        return self._pool

    async def reclaim_stale_patch_jobs(self) -> tuple[int, int]:
        """Requeue or permanently fail expired ``leased`` patch jobs."""

        requeued = 0
        failed = 0
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                stale_rows = await conn.fetch(
                    """
                    select id, patch_id, workspace_id, attempts, max_attempts
                    from public.patch_jobs
                    where status = 'leased'
                      and lease_expires_at is not null
                      and lease_expires_at < now()
                    for update skip locked
                    """
                )
                for row in stale_rows:
                    job_id = str(row["id"])
                    patch_id = str(row["patch_id"])
                    workspace_id = str(row["workspace_id"])
                    attempts = int(row["attempts"])
                    max_attempts = int(row["max_attempts"])

                    patch_gen = await conn.fetchval(
                        """
                        select generation_status from public.patches
                        where id = $1::uuid and workspace_id = $2::uuid
                        """,
                        patch_id,
                        workspace_id,
                    )
                    if patch_gen == "cancelled":
                        await conn.execute(
                            """
                            update public.patch_jobs
                            set status = 'cancelled', finished_at = now(), updated_at = now()
                            where id = $1::uuid
                            """,
                            job_id,
                        )
                        continue

                    if attempts >= max_attempts:
                        await conn.execute(
                            """
                            update public.patch_jobs
                            set status = 'failed',
                                finished_at = now(),
                                last_error = 'worker_lease_expired',
                                updated_at = now()
                            where id = $1::uuid
                            """,
                            job_id,
                        )
                        await conn.execute(
                            """
                            update public.patches
                            set generation_status = 'failed',
                                error_code = 'worker_lease_expired',
                                error_message = $3,
                                updated_at = now()
                            where id = $1::uuid and workspace_id = $2::uuid
                            """,
                            patch_id,
                            workspace_id,
                            "Patch job exceeded retry budget after worker lease expiry.",
                        )
                        failed += 1
                    else:
                        await conn.execute(
                            """
                            update public.patch_jobs
                            set status = 'queued',
                                worker_id = null,
                                lease_expires_at = null,
                                last_error = 'reclaimed_expired_lease',
                                updated_at = now()
                            where id = $1::uuid
                            """,
                            job_id,
                        )
                        await conn.execute(
                            """
                            update public.patches
                            set generation_status = 'queued', updated_at = now()
                            where id = $1::uuid
                              and workspace_id = $2::uuid
                              and generation_status in ('running', 'queued')
                            """,
                            patch_id,
                            workspace_id,
                        )
                        requeued += 1
        return requeued, failed

    async def claim_next_patch_job(
        self,
        *,
        worker_id: str,
        lease_timeout_sec: int,
    ) -> ClaimedPatchJob | None:
        """Atomically claim the highest-priority queued patch job using SKIP LOCKED."""

        timeout = max(lease_timeout_sec, 10)
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    """
                    with next_job as (
                      select j.id
                      from public.patch_jobs j
                      join public.patches p on p.id = j.patch_id
                      where j.status = 'queued'
                        and p.generation_status in ('queued', 'running')
                      order by j.priority desc, j.created_at asc
                      for update of j skip locked
                      limit 1
                    )
                    update public.patch_jobs j
                    set status = 'leased',
                        worker_id = $1,
                        attempts = j.attempts + 1,
                        lease_expires_at = now() + ($2::int * interval '1 second'),
                        heartbeat_at = now(),
                        updated_at = now()
                    from next_job
                    where j.id = next_job.id
                    returning
                      j.id, j.patch_id, j.finding_id, j.workspace_id,
                      j.attempts, j.max_attempts
                    """,
                    worker_id,
                    timeout,
                )
                if row is None:
                    return None
                patch_id = str(row["patch_id"])
                workspace_id = str(row["workspace_id"])
                await conn.execute(
                    """
                    update public.patches
                    set generation_status = 'running',
                        error_code = null,
                        error_message = null,
                        updated_at = now()
                    where id = $1::uuid
                      and workspace_id = $2::uuid
                      and generation_status = 'queued'
                    """,
                    patch_id,
                    workspace_id,
                )
                return ClaimedPatchJob(
                    job_id=str(row["id"]),
                    patch_id=patch_id,
                    finding_id=str(row["finding_id"]),
                    workspace_id=workspace_id,
                    attempts=int(row["attempts"]),
                    max_attempts=int(row["max_attempts"]),
                )

    async def renew_patch_lease(
        self,
        job: ClaimedPatchJob,
        *,
        worker_id: str,
        lease_timeout_sec: int,
    ) -> tuple[bool, bool]:
        timeout = max(lease_timeout_sec, 10)
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                gen_status = await conn.fetchval(
                    """
                    select generation_status from public.patches
                    where id = $1::uuid and workspace_id = $2::uuid
                    """,
                    job.patch_id,
                    job.workspace_id,
                )
                if gen_status == "cancelled":
                    await conn.execute(
                        """
                        update public.patch_jobs
                        set status = 'cancelled', finished_at = now(), updated_at = now()
                        where id = $1::uuid and worker_id = $2 and status = 'leased'
                        """,
                        job.job_id,
                        worker_id,
                    )
                    return False, True

                renewed = await conn.fetchval(
                    """
                    update public.patch_jobs
                    set lease_expires_at = now() + ($4::int * interval '1 second'),
                        heartbeat_at = now(),
                        updated_at = now()
                    where id = $1::uuid
                      and workspace_id = $2::uuid
                      and status = 'leased'
                      and worker_id = $3
                      and attempts = $5
                    returning id
                    """,
                    job.job_id,
                    job.workspace_id,
                    worker_id,
                    timeout,
                    job.attempts,
                )
                return renewed is not None, False

    async def load_patch_context(self, job: ClaimedPatchJob) -> PatchTargetContext | None:
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                select
                  p.id as patch_id,
                  p.workspace_id,
                  p.finding_id,
                  p.user_note,
                  d.id as domain_id,
                  d.name as domain_name,
                  d.verification_status as domain_verification_status,
                  rc.id as repo_connection_id,
                  rc.installation_id as repo_installation_id,
                  rc.repo_full_name,
                  rc.status as repo_status,
                  coalesce(p.base_branch, rc.default_branch, 'main') as default_branch,
                  coalesce(gi.status, 'disconnected') as installation_status,
                  f.vuln_type,
                  f.severity::text as severity,
                  f.confidence::text as confidence,
                  f.title,
                  f.description,
                  f.impact,
                  f.owasp_category,
                  f.endpoint_path,
                  f.http_method,
                  f.parameter,
                  f.evidence
                from public.patches p
                join public.findings f on f.id = p.finding_id
                join public.domains d on d.id = coalesce(p.domain_id, f.domain_id)
                left join public.repo_connections rc
                  on rc.id = coalesce(p.repo_connection_id, d.repo_connection_id)
                left join public.github_installations gi on gi.id = rc.github_installation_id
                where p.id = $1::uuid and p.workspace_id = $2::uuid
                """,
                job.patch_id,
                job.workspace_id,
            )
            if (
                row is None
                or row["repo_connection_id"] is None
                or row["repo_installation_id"] is None
            ):
                return None

            raw_evidence = row["evidence"]
            evidence: dict[str, object] | None
            if isinstance(raw_evidence, str):
                decoded = json.loads(raw_evidence)
                evidence = decoded if isinstance(decoded, dict) else None
            elif isinstance(raw_evidence, dict):
                evidence = dict(raw_evidence)
            else:
                evidence = None

            return PatchTargetContext(
                patch_id=str(row["patch_id"]),
                workspace_id=str(row["workspace_id"]),
                finding_id=str(row["finding_id"]),
                domain_id=str(row["domain_id"]),
                domain_name=str(row["domain_name"]),
                domain_verification_status=str(row["domain_verification_status"]),
                repo_connection_id=str(row["repo_connection_id"]),
                installation_id=int(row["repo_installation_id"]),
                installation_status=str(row["installation_status"]),
                repo_full_name=str(row["repo_full_name"]),
                repo_status=str(row["repo_status"]),
                default_branch=str(row["default_branch"] or "main"),
                vuln_type=str(row["vuln_type"]),
                severity=str(row["severity"]),
                confidence=str(row["confidence"]),
                title=str(row["title"]),
                description=cast(str | None, row["description"]),
                impact=cast(str | None, row["impact"]),
                owasp_category=cast(str | None, row["owasp_category"]),
                endpoint_path=cast(str | None, row["endpoint_path"]),
                http_method=cast(str | None, row["http_method"]),
                parameter=cast(str | None, row["parameter"]),
                evidence=evidence,
                user_note=cast(str | None, row["user_note"]),
            )

    async def mark_patch_failed(
        self,
        job: ClaimedPatchJob,
        *,
        worker_id: str,
        error_code: str,
        message: str,
    ) -> None:
        safe_msg = sanitize_text(message)[:500]
        safe_code = sanitize_text(error_code)[:128]
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                updated = await conn.fetchval(
                    """
                    update public.patch_jobs
                    set status = 'failed',
                        finished_at = now(),
                        last_error = $5,
                        updated_at = now()
                    where id = $1::uuid
                      and workspace_id = $2::uuid
                      and status = 'leased'
                      and worker_id = $3
                      and attempts = $4
                    returning id
                    """,
                    job.job_id,
                    job.workspace_id,
                    worker_id,
                    job.attempts,
                    safe_code,
                )
                if updated is None:
                    return
                await conn.execute(
                    """
                    update public.patches
                    set generation_status = 'failed',
                        error_code = $3,
                        error_message = $4,
                        updated_at = now()
                    where id = $1::uuid
                      and workspace_id = $2::uuid
                      and generation_status <> 'cancelled'
                    """,
                    job.patch_id,
                    job.workspace_id,
                    safe_code,
                    safe_msg,
                )
                await conn.execute(
                    """
                    insert into public.audit_logs (
                      workspace_id, action, resource_type, resource_id, metadata
                    )
                    values ($1::uuid, 'patch.failed', 'patch', $2::uuid, $3::jsonb)
                    """,
                    job.workspace_id,
                    job.patch_id,
                    json.dumps({"error_code": safe_code, "finding_id": job.finding_id}),
                )
