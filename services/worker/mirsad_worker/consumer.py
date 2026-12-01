"""Postgres-backed scan job consumer (plan.md §4.3, §11.2, AGENTS.md §6).

Polls ``public.scan_jobs`` with ``FOR UPDATE SKIP LOCKED``, enforces verified
domain + recorded consent + Safe/Deep environment policy before any network
activity, renews leases on a background heartbeat, reclaims stale leases, and
executes ``RedAgent`` exclusively through ``GuardedClient.from_policy()``.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import socket
import uuid
from collections.abc import Callable

from .agents import BlueAgent, RedAgent
from .config import WorkerSettings
from .crypto import build_auth_headers, decrypt_auth_secret
from .egress import (
    EgressError,
    EgressPolicy,
    GuardedClient,
    PolicyInvalid,
    ScanMode,
    TargetEnvironment,
    VerifiedTarget,
)
from .github_app import GitHubPRClient, HttpxGitHubPRClient
from .llm import LLMBudget, LLMRouter, build_router_from_config
from .persistence import LeaseLostError, persist_patch_result, persist_scan_result
from .queue import ClaimedJob, ClaimedPatchJob, ScanQueueStore, ScanTargetContext

logger = logging.getLogger("mirsad.worker")

LLMRouterFactory = Callable[[WorkerSettings], LLMRouter]
GitHubClientFactory = Callable[[WorkerSettings], GitHubPRClient]


def default_worker_id() -> str:
    return f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:8]}"


def default_llm_router_factory(settings: WorkerSettings) -> LLMRouter:
    budget = LLMBudget(
        max_tokens=settings.effective_max_tokens,
        max_calls=settings.effective_max_llm_calls,
        max_seconds=settings.effective_max_duration_sec,
    )
    return build_router_from_config(
        settings.litellm_config_path,
        budget=budget,
        app_env=settings.app_env,
    )


def default_github_client_factory(settings: WorkerSettings) -> GitHubPRClient:
    return HttpxGitHubPRClient(
        app_id=settings.github_app_id,
        private_key_pem=settings.github_app_private_key,
        api_base_url=settings.github_api_base_url,
    )


def build_policy_for_context(
    ctx: ScanTargetContext,
    settings: WorkerSettings,
) -> EgressPolicy:
    """Validate target verification, consent, and mode invariants before scanning."""

    ownership_verified = ctx.verification_status == "verified" and ctx.verified_at is not None
    consent_granted = ctx.consent_at is not None and bool(ctx.consent_version)

    # Fail safe: if either domain or scan record says production, enforce production.
    if "production" in {ctx.domain_environment, ctx.scan_environment}:
        effective_env = TargetEnvironment.PRODUCTION
    elif ctx.domain_environment == "staging" and ctx.scan_environment == "staging":
        effective_env = TargetEnvironment.STAGING
    else:
        raise PolicyInvalid("Unsupported target environment.")

    try:
        mode = ScanMode(ctx.policy_mode)
    except ValueError as exc:
        raise PolicyInvalid("Unsupported scan policy mode.") from exc

    target = VerifiedTarget(
        domain=ctx.domain_name,
        environment=effective_env,
        ownership_verified=ownership_verified,
        consent_granted=consent_granted,
    )
    max_requests = (
        settings.effective_max_requests_safe
        if mode is ScanMode.SAFE
        else settings.effective_max_requests_deep
    )
    return EgressPolicy(target=target, mode=mode, max_requests=max_requests)


class WorkerConsumer:
    """Async Postgres queue consumer with lease heartbeat, reclaim, and graceful shutdown."""

    def __init__(
        self,
        store: ScanQueueStore,
        settings: WorkerSettings,
        *,
        worker_id: str | None = None,
        llm_router_factory: LLMRouterFactory = default_llm_router_factory,
        github_client_factory: GitHubClientFactory = default_github_client_factory,
    ) -> None:
        self._store = store
        self._settings = settings
        self._worker_id = worker_id or settings.worker_id or default_worker_id()
        self._llm_router_factory = llm_router_factory
        self._github_client_factory = github_client_factory
        self._stop_event = asyncio.Event()
        self._active_tasks: set[asyncio.Task[None]] = set()
        self._semaphore = asyncio.Semaphore(settings.effective_concurrency)
        if (
            settings.app_env.strip().lower() == "production"
            and llm_router_factory is default_llm_router_factory
        ):
            # Fail closed on startup if production LLM config is missing, mock, or unauthenticated.
            llm_router_factory(settings)

    @property
    def worker_id(self) -> str:
        return self._worker_id

    @property
    def stop_event(self) -> asyncio.Event:
        return self._stop_event

    def request_shutdown(self) -> None:
        self._stop_event.set()

    async def run_once(self) -> bool:
        """Reclaim stale leases, claim at most one scan or patch job, and execute it.

        Returns ``True`` if a job was claimed and processed, else ``False``.
        """

        await self._store.reclaim_stale_jobs()
        if hasattr(self._store, "reclaim_stale_patch_jobs"):
            await self._store.reclaim_stale_patch_jobs()
        await self._store.upsert_worker_heartbeat(
            worker_id=self._worker_id,
            status="idle",
            active_jobs=len(self._active_tasks),
        )
        job = await self._store.claim_next_job(
            worker_id=self._worker_id,
            lease_timeout_sec=self._settings.effective_lease_timeout_sec,
        )
        if job is not None:
            await self._process_claimed_job(job)
            return True

        if not hasattr(self._store, "claim_next_patch_job"):
            return False
        patch_job = await self._store.claim_next_patch_job(
            worker_id=self._worker_id,
            lease_timeout_sec=self._settings.effective_lease_timeout_sec,
        )
        if patch_job is None:
            return False
        await self._process_claimed_patch_job(patch_job)
        return True

    async def run_forever(self) -> None:
        """Run the polling consumer loop until ``request_shutdown()`` is called."""

        logger.info(
            "worker consumer starting",
            extra={
                "worker_id": self._worker_id,
                "app_env": self._settings.app_env,
                "concurrency": self._settings.effective_concurrency,
                "lease_timeout_sec": self._settings.effective_lease_timeout_sec,
            },
        )
        heartbeat_task = asyncio.create_task(self._heartbeat_loop(), name="worker-heartbeat")
        try:
            await self._store.upsert_worker_heartbeat(
                worker_id=self._worker_id,
                status="idle",
                active_jobs=0,
            )
            while not self._stop_event.is_set():
                try:
                    await self._store.reclaim_stale_jobs()
                    if hasattr(self._store, "reclaim_stale_patch_jobs"):
                        await self._store.reclaim_stale_patch_jobs()
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "stale lease reclaim failed",
                        extra={"worker_id": self._worker_id, "error_type": type(exc).__name__},
                    )

                claimed_any = False
                while not self._stop_event.is_set() and not self._semaphore.locked():
                    await self._semaphore.acquire()
                    try:
                        job = await self._store.claim_next_job(
                            worker_id=self._worker_id,
                            lease_timeout_sec=self._settings.effective_lease_timeout_sec,
                        )
                        patch_job = (
                            None
                            if job is not None or not hasattr(self._store, "claim_next_patch_job")
                            else await self._store.claim_next_patch_job(
                                worker_id=self._worker_id,
                                lease_timeout_sec=self._settings.effective_lease_timeout_sec,
                            )
                        )
                    except Exception:
                        self._semaphore.release()
                        raise
                    if job is None and patch_job is None:
                        self._semaphore.release()
                        break

                    claimed_any = True
                    if job is not None:
                        task = asyncio.create_task(
                            self._run_job_slot(job),
                            name=f"scan-job-{job.scan_id}",
                        )
                    else:
                        assert patch_job is not None
                        task = asyncio.create_task(
                            self._run_patch_job_slot(patch_job),
                            name=f"patch-job-{patch_job.patch_id}",
                        )
                    self._active_tasks.add(task)
                    task.add_done_callback(self._active_tasks.discard)

                if not claimed_any and not self._stop_event.is_set():
                    await self._wait_or_stop(self._settings.worker_poll_interval_sec)
        finally:
            self._stop_event.set()
            heartbeat_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await heartbeat_task
            await self._drain_active_tasks()
            with contextlib.suppress(Exception):
                await self._store.upsert_worker_heartbeat(
                    worker_id=self._worker_id,
                    status="stopping",
                    active_jobs=0,
                )
            logger.info("worker consumer stopped", extra={"worker_id": self._worker_id})

    async def _run_job_slot(self, job: ClaimedJob) -> None:
        try:
            await self._process_claimed_job(job)
        finally:
            self._semaphore.release()

    async def _process_claimed_job(self, job: ClaimedJob) -> None:
        logger.info(
            "claimed scan job",
            extra={
                "worker_id": self._worker_id,
                "job_id": job.job_id,
                "scan_id": job.scan_id,
                "workspace_id": job.workspace_id,
                "attempt": job.attempts,
            },
        )
        ctx = await self._store.load_scan_context(job)
        if ctx is None:
            await self._store.mark_execution_failed(
                job,
                worker_id=self._worker_id,
                error_code="SCAN_CONTEXT_MISSING",
                message="Scan or target domain no longer exists.",
            )
            return

        try:
            policy = build_policy_for_context(ctx, self._settings)
        except EgressError as exc:
            logger.warning(
                "scan rejected by policy guard",
                extra={
                    "worker_id": self._worker_id,
                    "scan_id": job.scan_id,
                    "workspace_id": job.workspace_id,
                    "error_code": exc.code,
                },
            )
            await self._store.mark_policy_rejected(
                job,
                worker_id=self._worker_id,
                error_code=exc.code,
                message=str(exc),
            )
            return

        auth_headers: dict[str, str] = {}
        if ctx.auth_config_type and ctx.auth_encrypted_value:
            try:
                decrypted = decrypt_auth_secret(
                    ctx.auth_encrypted_value,
                    raw_key=self._settings.encryption_key,
                    workspace_id=ctx.workspace_id,
                    domain_id=ctx.domain_id,
                    config_type=ctx.auth_config_type,
                )
                auth_headers = build_auth_headers(ctx.auth_config_type, decrypted)
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "failed to decrypt domain auth config",
                    extra={
                        "worker_id": self._worker_id,
                        "scan_id": job.scan_id,
                        "workspace_id": ctx.workspace_id,
                        "error_type": type(exc).__name__,
                    },
                )
                await self._store.mark_execution_failed(
                    job,
                    worker_id=self._worker_id,
                    error_code="AUTH_CONFIG_DECRYPT_FAILED",
                    message="Failed to decrypt domain test credentials.",
                )
                return

        lease_lost_or_cancelled = asyncio.Event()
        scan_task = asyncio.create_task(
            self._execute_red_agent(job, ctx, policy, auth_headers),
            name=f"red-agent-{job.scan_id}",
        )
        lease_task = asyncio.create_task(
            self._lease_renew_loop(job, scan_task, lease_lost_or_cancelled),
            name=f"lease-renew-{job.scan_id}",
        )
        try:
            await scan_task
        except asyncio.CancelledError:
            if lease_lost_or_cancelled.is_set():
                logger.info(
                    "scan aborted due to cancellation or lease loss",
                    extra={
                        "worker_id": self._worker_id,
                        "scan_id": job.scan_id,
                        "workspace_id": job.workspace_id,
                    },
                )
                return
            await self._store.release_on_shutdown(job, worker_id=self._worker_id)
            raise
        except EgressError as exc:
            logger.warning(
                "scan aborted by egress guard",
                extra={
                    "worker_id": self._worker_id,
                    "scan_id": job.scan_id,
                    "workspace_id": job.workspace_id,
                    "error_code": exc.code,
                },
            )
            await self._store.mark_execution_failed(
                job,
                worker_id=self._worker_id,
                error_code=exc.code,
                message=str(exc),
            )
        except LeaseLostError:
            logger.info(
                "scan completion skipped because lease was lost or cancelled",
                extra={
                    "worker_id": self._worker_id,
                    "scan_id": job.scan_id,
                    "workspace_id": job.workspace_id,
                },
            )
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "scan execution failed",
                extra={
                    "worker_id": self._worker_id,
                    "scan_id": job.scan_id,
                    "workspace_id": job.workspace_id,
                    "error_type": type(exc).__name__,
                },
            )
            await self._store.mark_execution_failed(
                job,
                worker_id=self._worker_id,
                error_code="SCAN_EXECUTION_FAILED",
                message=f"Scan failed ({type(exc).__name__}).",
            )
        finally:
            lease_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await lease_task

    async def _execute_red_agent(
        self,
        job: ClaimedJob,
        ctx: ScanTargetContext,
        policy: EgressPolicy,
        auth_headers: dict[str, str],
    ) -> None:
        llm_router = self._llm_router_factory(self._settings)
        # All outbound scan requests MUST go through GuardedClient.from_policy().
        client = GuardedClient.from_policy(policy)
        async with RedAgent(
            client,
            domain_id=ctx.domain_id,
            llm_router=llm_router,
            auth_headers=auth_headers,
            max_seconds=self._settings.effective_max_duration_sec,
            thread_id=f"scan:{job.scan_id}",
        ) as agent:
            result = await agent.run()

        async with self._store.pool.acquire() as conn:
            final_status = await persist_scan_result(
                conn,
                job_id=job.job_id,
                scan_id=job.scan_id,
                workspace_id=job.workspace_id,
                domain_id=ctx.domain_id,
                worker_id=self._worker_id,
                attempts=job.attempts,
                result=result,
            )

        logger.info(
            "scan persisted",
            extra={
                "worker_id": self._worker_id,
                "scan_id": job.scan_id,
                "workspace_id": job.workspace_id,
                "status": final_status,
                "findings_count": len(result.findings),
                "endpoints_scanned": result.coverage.endpoints_scanned,
                "llm_calls": result.llm_telemetry.calls,
            },
        )

    async def _lease_renew_loop(
        self,
        job: ClaimedJob,
        scan_task: asyncio.Task[None],
        lease_lost_or_cancelled: asyncio.Event,
    ) -> None:
        lease_timeout = self._settings.effective_lease_timeout_sec
        interval = max(1.0, lease_timeout / 3.0)
        while not scan_task.done():
            await asyncio.sleep(interval)
            if scan_task.done():
                break
            try:
                held, cancelled = await self._store.renew_lease(
                    job,
                    worker_id=self._worker_id,
                    lease_timeout_sec=lease_timeout,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "lease renewal failed",
                    extra={
                        "worker_id": self._worker_id,
                        "scan_id": job.scan_id,
                        "error_type": type(exc).__name__,
                    },
                )
                continue
            if cancelled or not held:
                lease_lost_or_cancelled.set()
                scan_task.cancel()
                return

    async def _heartbeat_loop(self) -> None:
        interval = max(1.0, self._settings.worker_heartbeat_interval_sec)
        while not self._stop_event.is_set():
            await self._wait_or_stop(interval)
            if self._stop_event.is_set():
                break
            try:
                active = len(self._active_tasks)
                await self._store.upsert_worker_heartbeat(
                    worker_id=self._worker_id,
                    status="busy" if active > 0 else "idle",
                    active_jobs=active,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "worker heartbeat update failed",
                    extra={"worker_id": self._worker_id, "error_type": type(exc).__name__},
                )

    async def _wait_or_stop(self, seconds: float) -> None:
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=seconds)
        except TimeoutError:
            return

    async def _drain_active_tasks(self) -> None:
        tasks = list(self._active_tasks)
        if not tasks:
            return
        logger.info(
            "draining active scan tasks before shutdown",
            extra={"worker_id": self._worker_id, "active_jobs": len(tasks)},
        )
        done, pending = await asyncio.wait(
            tasks,
            timeout=max(0.5, self._settings.worker_shutdown_grace_sec),
        )
        for task in done:
            with contextlib.suppress(BaseException):
                await task
        if pending:
            for task in pending:
                task.cancel()
            for task in pending:
                with contextlib.suppress(BaseException):
                    await task

    async def _run_patch_job_slot(self, job: ClaimedPatchJob) -> None:
        try:
            await self._process_claimed_patch_job(job)
        finally:
            self._semaphore.release()

    async def _process_claimed_patch_job(self, job: ClaimedPatchJob) -> None:
        logger.info(
            "claimed patch job",
            extra={
                "worker_id": self._worker_id,
                "job_id": job.job_id,
                "patch_id": job.patch_id,
                "finding_id": job.finding_id,
                "workspace_id": job.workspace_id,
                "attempt": job.attempts,
            },
        )
        ctx = await self._store.load_patch_context(job)
        if ctx is None:
            await self._store.mark_patch_failed(
                job,
                worker_id=self._worker_id,
                error_code="PATCH_CONTEXT_MISSING",
                message="Finding, verified domain, or active GitHub repo connection is missing.",
            )
            return

        router = self._llm_router_factory(self._settings)
        patch_budget = LLMBudget(
            max_tokens=min(router.budget.max_tokens, self._settings.effective_max_tokens),
            max_calls=min(
                router.budget.max_calls,
                max(1, self._settings.patch_max_llm_calls),
                self._settings.effective_max_llm_calls,
            ),
            max_seconds=min(
                self._settings.patch_max_duration_sec,
                self._settings.effective_max_duration_sec,
            ),
        )
        patch_router = LLMRouter(providers=router.providers, budget=patch_budget)
        github_client = self._github_client_factory(self._settings)
        agent = BlueAgent(
            router=patch_router,
            github_client=github_client,
            max_duration_seconds=min(
                self._settings.patch_max_duration_sec,
                self._settings.effective_max_duration_sec,
            ),
        )

        lease_lost_or_cancelled = asyncio.Event()
        patch_task = asyncio.create_task(
            agent.run(ctx),
            name=f"execute-patch-{job.patch_id}",
        )
        renew_task = asyncio.create_task(
            self._patch_lease_renew_loop(job, patch_task, lease_lost_or_cancelled),
            name=f"renew-patch-lease-{job.patch_id}",
        )
        try:
            result = await patch_task
        except asyncio.CancelledError:
            logger.warning(
                "patch job cancelled",
                extra={
                    "worker_id": self._worker_id,
                    "patch_id": job.patch_id,
                    "lease_lost": lease_lost_or_cancelled.is_set(),
                },
            )
            return
        except Exception as exc:  # noqa: BLE001
            logger.exception(
                "patch execution crashed",
                extra={
                    "worker_id": self._worker_id,
                    "patch_id": job.patch_id,
                    "error_type": type(exc).__name__,
                },
            )
            await self._store.mark_patch_failed(
                job,
                worker_id=self._worker_id,
                error_code="PATCH_EXECUTION_ERROR",
                message="Patch generation failed due to an unexpected internal error.",
            )
            return
        finally:
            renew_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await renew_task

        try:
            async with self._store.pool.acquire() as conn:
                persisted_status = await persist_patch_result(
                    conn,
                    job_id=job.job_id,
                    patch_id=job.patch_id,
                    finding_id=job.finding_id,
                    workspace_id=job.workspace_id,
                    worker_id=self._worker_id,
                    attempts=job.attempts,
                    result=result,
                )
        except LeaseLostError:
            logger.warning(
                "lost lease before patch persistence",
                extra={"worker_id": self._worker_id, "patch_id": job.patch_id},
            )
            return

        logger.info(
            "patch persisted",
            extra={
                "worker_id": self._worker_id,
                "patch_id": job.patch_id,
                "workspace_id": job.workspace_id,
                "status": persisted_status,
                "pr_number": result.pr_number,
                "is_draft": result.is_draft,
                "llm_calls": result.llm_calls,
            },
        )

    async def _patch_lease_renew_loop(
        self,
        job: ClaimedPatchJob,
        patch_task: asyncio.Task[object],
        lease_lost_or_cancelled: asyncio.Event,
    ) -> None:
        lease_timeout = self._settings.effective_lease_timeout_sec
        interval = max(1.0, lease_timeout / 3.0)
        while not patch_task.done():
            await asyncio.sleep(interval)
            if patch_task.done():
                break
            try:
                held, cancelled = await self._store.renew_patch_lease(
                    job,
                    worker_id=self._worker_id,
                    lease_timeout_sec=lease_timeout,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "patch lease renewal failed",
                    extra={
                        "worker_id": self._worker_id,
                        "patch_id": job.patch_id,
                        "error_type": type(exc).__name__,
                    },
                )
                continue
            if cancelled or not held:
                lease_lost_or_cancelled.set()
                patch_task.cancel()
                return
