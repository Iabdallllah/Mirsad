"""Worker Phase 2 Postgres queue, RedAgent execution, and DB/Log Canary integration tests."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import uuid
from collections.abc import AsyncIterator, Iterator

import asyncpg
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from mirsad_worker.agents import RedAgent
from mirsad_worker.agents.red import RedAgentResult
from mirsad_worker.config import WorkerSettings
from mirsad_worker.consumer import WorkerConsumer
from mirsad_worker.coverage import CoverageTracker
from mirsad_worker.egress import (
    EgressGuard,
    EgressPolicy,
    GuardedClient,
    ScanMode,
    TargetEnvironment,
    VerifiedTarget,
)
from mirsad_worker.llm import LLMBudget, LLMRequest, LLMRouter, MockLLMProvider
from mirsad_worker.logging import JsonSanitizingFormatter
from mirsad_worker.persistence import LeaseLostError, persist_scan_result
from mirsad_worker.queue import ScanQueueStore

from .conftest import MockResponse, MockSite, _no_sleep, _public_resolver
from .test_scan_pipeline import _configure_site

pytestmark = pytest.mark.integration

_TRACKED_DOMAINS: dict[int, list[str]] = {}

DB_URL = os.environ.get(
    "SUPABASE_DB_URL", "postgresql://postgres:postgres@127.0.0.1:54322/postgres"
)
TEST_ENCRYPTION_KEY_BYTES = bytes.fromhex(
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)
TEST_ENCRYPTION_KEY_HEX = TEST_ENCRYPTION_KEY_BYTES.hex()

DB_CANARIES = {
    "auth_bearer": "CANARY_DB_AUTH_BEARER_9f8e7d6c",
    "cookie": "CANARY_DB_COOKIE_2b8e4f6a",
    "password": "CANARY_DB_PASSWORD_7f3a9c1d",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUllfREJfSldUIn0.c2lnbmF0dXJl",
    "api_key": "sk_live_CANARYDB9f3a7c1e5b2d",
    "github": "ghp_CANARYDB9f3a7c1e5b2d4a6c",
    "aws": "AKIA9F3A7C1E5B2D4A6C",
    "email": "canary.db.7f3a9c1d@example.com",
    "phone": "+15550123456",
    "card": "4111111111111111",
    "private_key": "CANARY_DB_PRIVATE_KEY_5e2d4c6b",
}


def _encrypt_for_db(
    plaintext: str,
    *,
    workspace_id: str,
    domain_id: str,
    config_type: str,
) -> str:
    nonce = os.urandom(12)
    aad = f"{workspace_id}:{domain_id}:{config_type}".encode()
    ciphertext = AESGCM(TEST_ENCRYPTION_KEY_BYTES).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return "v1:" + base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def _triage_responder(request: LLMRequest) -> dict[str, object]:
    envelope = json.loads(request.payload_json)
    findings = envelope["data"]["findings"]
    return {
        "decisions": [
            {
                "finding_id": f["finding_id"],
                "priority": 1 if f["severity"] in {"critical", "high"} else 3,
                "rationale": f"Deterministic {f['vuln_type']} triage.",
                "recommended_action": (
                    "patch_now" if f["severity"] == "critical" else "manual_review"
                ),
            }
            for f in findings
        ],
        "summary": f"Triaged {len(findings)} finding(s).",
    }


def _mock_router_factory(settings: WorkerSettings) -> LLMRouter:
    budget = LLMBudget(
        max_tokens=settings.effective_max_tokens,
        max_calls=settings.effective_max_llm_calls,
        max_seconds=settings.effective_max_duration_sec,
    )
    return LLMRouter(providers=[MockLLMProvider([_triage_responder])], budget=budget)


@pytest.fixture()
async def db_pool() -> AsyncIterator[asyncpg.Pool]:
    pool = await asyncpg.create_pool(DB_URL, min_size=1, max_size=6, timeout=5.0)
    created_domain_ids: list[str] = []
    _TRACKED_DOMAINS[id(pool)] = created_domain_ids
    try:
        async with pool.acquire() as conn:
            await conn.execute(
                """
                update public.scan_jobs
                set status = 'cancelled', finished_at = now(), updated_at = now()
                where status in ('queued', 'leased')
                """
            )
            await conn.execute(
                """
                update public.scans
                set status = 'cancelled', finished_at = now(), updated_at = now()
                where status in ('queued', 'running')
                """
            )
        yield pool
    finally:
        _TRACKED_DOMAINS.pop(id(pool), None)
        if created_domain_ids:
            async with pool.acquire() as conn:
                await conn.execute(
                    "delete from public.domains where id = any($1::uuid[])",
                    created_domain_ids,
                )
        await pool.close()


@pytest.fixture()
def site() -> Iterator[MockSite]:
    server = MockSite()
    server.start()
    try:
        yield server
    finally:
        server.stop()


async def _create_tenant_domain_scan(
    pool: asyncpg.Pool,
    *,
    domain_name: str,
    environment: str = "staging",
    verification_status: str = "verified",
    consent: bool = True,
    policy_mode: str = "safe",
    scan_status: str = "queued",
    job_status: str = "queued",
    auth_bearer: str | None = None,
) -> dict[str, str]:
    user_id = str(uuid.uuid4())
    username = f"wrk-{uuid.uuid4().hex[:8]}"
    async with pool.acquire() as conn:
        await conn.execute(
            """
            insert into auth.users (
              id, instance_id, aud, role, email,
              raw_app_meta_data, raw_user_meta_data,
              email_confirmed_at, created_at, updated_at
            ) values (
              $1::uuid, '00000000-0000-0000-0000-000000000000',
              'authenticated', 'authenticated', $2,
              '{"provider": "github"}'::jsonb, $3::jsonb, now(), now(), now()
            )
            """,
            user_id,
            f"{username}@users.noreply.github.com",
            json.dumps({"user_name": username}),
        )
        workspace_id = str(
            await conn.fetchval(
                "select id from public.workspaces where owner_user_id = $1::uuid", user_id
            )
        )
        domain_id = str(
            await conn.fetchval(
                """
                insert into public.domains (
                  workspace_id, name, environment, verification_status, verified_at,
                  verification_method, consent_version, consent_at
                )
                values (
                  $1::uuid, $2, $3::public.environment, $4::public.verification_status,
                  case when $4 = 'verified' then now() else null end,
                  case
                    when $4 = 'verified' then 'dns_txt'::public.verification_method
                    else null
                  end,
                  case when $5 then '2026-11-v1' else null end,
                  case when $5 then now() else null end
                )
                returning id
                """,
                workspace_id,
                domain_name,
                environment,
                verification_status,
                consent,
            )
        )
        if auth_bearer is not None:
            enc = _encrypt_for_db(
                auth_bearer,
                workspace_id=workspace_id,
                domain_id=domain_id,
                config_type="bearer",
            )
            await conn.execute(
                """
                insert into public.domain_auth_configs (domain_id, type, encrypted_value)
                values ($1::uuid, 'bearer', $2)
                """,
                domain_id,
                enc,
            )

        scan_id = str(
            await conn.fetchval(
                """
                insert into public.scans (
                  workspace_id, domain_id, mode, policy_mode, environment, status
                )
                values (
                  $1::uuid, $2::uuid, 'black_box', $3, $4::public.environment,
                  $5::public.scan_status
                )
                returning id
                """,
                workspace_id,
                domain_id,
                policy_mode,
                environment,
                scan_status,
            )
        )
        job_id = str(
            await conn.fetchval(
                """
                insert into public.scan_jobs (
                  scan_id, workspace_id, status, priority, attempts, max_attempts
                )
                values ($1::uuid, $2::uuid, $3, 0, 0, 3)
                returning id
                """,
                scan_id,
                workspace_id,
                job_status,
            )
        )
    tracker = _TRACKED_DOMAINS.get(id(pool))
    if tracker is not None:
        tracker.append(domain_id)
    return {
        "user_id": user_id,
        "workspace_id": workspace_id,
        "domain_id": domain_id,
        "scan_id": scan_id,
        "job_id": job_id,
    }


def _install_guarded_test_transport(
    monkeypatch: pytest.MonkeyPatch,
    site: MockSite,
    recorded_policies: list[EgressPolicy],
) -> None:
    """Inject MockSite transport behind the REAL EgressGuard/EgressPolicy."""

    def _test_from_policy(
        cls: type[GuardedClient], policy: EgressPolicy, *, resolver: object = None
    ) -> GuardedClient:
        recorded_policies.append(policy)
        guard = EgressGuard(
            policy,
            resolver=_public_resolver,
            clock=lambda: 0.0,
            sleeper=_no_sleep,
        )
        return cls(guard, site.sender)

    monkeypatch.setattr(GuardedClient, "from_policy", classmethod(_test_from_policy))


async def test_worker_end_to_end_execution_persistence_dedup_and_canary_zero_leak(
    db_pool: asyncpg.Pool,
    site: MockSite,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_site(site)
    site.add(
        "/api/users",
        lambda m, p, q, h, b: MockResponse.json(
            json.dumps(
                {
                    "id": q.get("id", "1"),
                    "error": (
                        "You have an error in your SQL syntax;"
                        if "'" in q.get("id", "")
                        else "ok"
                    ),
                    "leaked_debug": {
                        "password": DB_CANARIES["password"],
                        "jwt": DB_CANARIES["jwt"],
                        "api_key": DB_CANARIES["api_key"],
                        "github": DB_CANARIES["github"],
                        "aws": DB_CANARIES["aws"],
                        "email": DB_CANARIES["email"],
                        "phone": DB_CANARIES["phone"],
                        "card": DB_CANARIES["card"],
                        "private_key": (
                            "-----BEGIN PRIVATE KEY-----\n"
                            f"{DB_CANARIES['private_key']}\n"
                            "-----END PRIVATE KEY-----"
                        ),
                    },
                }
            ),
            status=500 if "'" in q.get("id", "") else 200,
        ),
    )

    recorded_policies: list[EgressPolicy] = []
    _install_guarded_test_transport(monkeypatch, site, recorded_policies)

    domain_name = f"worker-{uuid.uuid4().hex[:8]}.example.com"
    ids = await _create_tenant_domain_scan(
        db_pool,
        domain_name=domain_name,
        environment="staging",
        policy_mode="safe",
        auth_bearer=DB_CANARIES["auth_bearer"],
    )

    worker_id = f"test-worker-{uuid.uuid4().hex[:8]}"
    settings = WorkerSettings(
        database_url=DB_URL,
        encryption_key=TEST_ENCRYPTION_KEY_HEX,
        _env_file=None,  # type: ignore[call-arg]
    )

    captured_logs: list[str] = []
    formatter = JsonSanitizingFormatter()

    class _Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            captured_logs.append(formatter.format(record))

    worker_logger = logging.getLogger("mirsad.worker")
    handler = _Capture()
    worker_logger.addHandler(handler)
    try:
        consumer = WorkerConsumer(
            ScanQueueStore(db_pool),
            settings,
            worker_id=worker_id,
            llm_router_factory=_mock_router_factory,
        )
        try:
            assert await consumer.run_once() is True
        finally:
            async with db_pool.acquire() as conn:
                await conn.execute(
                    "delete from public.worker_heartbeats where worker_id = $1", worker_id
                )
    finally:
        worker_logger.removeHandler(handler)

    assert len(recorded_policies) == 1
    assert recorded_policies[0].target.domain == domain_name
    assert any(
        req.headers.get("authorization") == f"Bearer {DB_CANARIES['auth_bearer']}"
        for req in site.requests
    )

    async with db_pool.acquire() as conn:
        scan_row = await conn.fetchrow(
            "select status, coverage::text, llm_calls from public.scans where id = $1::uuid",
            ids["scan_id"],
        )
        assert scan_row is not None
        assert scan_row["status"] == "completed"
        assert scan_row["llm_calls"] == 1
        coverage = json.loads(scan_row["coverage"])
        assert coverage["target"] == domain_name
        assert coverage["endpoints_scanned"] >= 1

        job_row = await conn.fetchrow(
            "select status, attempts, worker_id from public.scan_jobs where id = $1::uuid",
            ids["job_id"],
        )
        assert job_row is not None
        assert job_row["status"] == "completed"
        assert job_row["attempts"] == 1
        assert job_row["worker_id"] == worker_id

        finding_rows = await conn.fetch(
            """
            select id, fingerprint, status, title, description, impact,
                   evidence::text, octet_length(evidence::text) as ev_bytes
            from public.findings
            where workspace_id = $1::uuid and domain_id = $2::uuid
            """,
            ids["workspace_id"],
            ids["domain_id"],
        )
        assert len(finding_rows) >= 1
        for frow in finding_rows:
            assert int(frow["ev_bytes"]) <= 51_200

        event_rows = await conn.fetch(
            "select message, metadata::text from public.scan_events where scan_id = $1::uuid",
            ids["scan_id"],
        )
        audit_rows = await conn.fetch(
            "select action, metadata::text from public.audit_logs where workspace_id = $1::uuid",
            ids["workspace_id"],
        )

        first_finding_id = str(finding_rows[0]["id"])
        await conn.execute(
            "update public.findings set status = 'verified_fixed' where id = $1::uuid",
            first_finding_id,
        )
        if len(finding_rows) > 1:
            second_finding_id = str(finding_rows[1]["id"])
            await conn.execute(
                "update public.findings set status = 'false_positive' where id = $1::uuid",
                second_finding_id,
            )

        scan2_id = str(
            await conn.fetchval(
                """
                insert into public.scans (
                  workspace_id, domain_id, mode, policy_mode, environment, status
                )
                values ($1::uuid, $2::uuid, 'black_box', 'safe', 'staging', 'queued')
                returning id
                """,
                ids["workspace_id"],
                ids["domain_id"],
            )
        )
        await conn.execute(
            """
            insert into public.scan_jobs (
              scan_id, workspace_id, status, priority, attempts, max_attempts
            )
            values ($1::uuid, $2::uuid, 'queued', 0, 0, 3)
            """,
            scan2_id,
            ids["workspace_id"],
        )

    db_dump = "\n".join(
        [
            scan_row["coverage"] or "",
            *[
                f"{r['title']} {r['description']} {r['impact']} {r['evidence']}"
                for r in finding_rows
            ],
            *[f"{r['message']} {r['metadata']}" for r in event_rows],
            *[f"{r['action']} {r['metadata']}" for r in audit_rows],
        ]
    )
    log_dump = "\n".join(captured_logs)
    for name, canary in DB_CANARIES.items():
        assert canary not in db_dump, f"canary {name} survived into Postgres rows"
        assert canary not in log_dump, f"canary {name} survived into worker structured logs"

    try:
        assert await consumer.run_once() is True
    finally:
        async with db_pool.acquire() as conn:
            await conn.execute(
                "delete from public.worker_heartbeats where worker_id = $1", worker_id
            )

    async with db_pool.acquire() as conn:
        after_rows = await conn.fetch(
            """
            select id, status, last_seen_scan_id
            from public.findings
            where workspace_id = $1::uuid and domain_id = $2::uuid
            """,
            ids["workspace_id"],
            ids["domain_id"],
        )
        assert len(after_rows) == len(finding_rows)
        by_id = {str(r["id"]): r for r in after_rows}
        assert by_id[first_finding_id]["status"] == "regression"
        assert str(by_id[first_finding_id]["last_seen_scan_id"]) == scan2_id
        if len(finding_rows) > 1:
            assert by_id[second_finding_id]["status"] == "false_positive"

        sf_scan1 = await conn.fetch(
            """
            select finding_id, finding_status
            from public.scan_findings
            where scan_id = $1::uuid and workspace_id = $2::uuid
            """,
            ids["scan_id"],
            ids["workspace_id"],
        )
        sf_scan2 = await conn.fetch(
            """
            select finding_id, finding_status
            from public.scan_findings
            where scan_id = $1::uuid and workspace_id = $2::uuid
            """,
            scan2_id,
            ids["workspace_id"],
        )
        assert len(sf_scan1) == len(finding_rows)
        assert len(sf_scan2) == len(finding_rows)
        sf1_by_id = {str(r["finding_id"]): str(r["finding_status"]) for r in sf_scan1}
        sf2_by_id = {str(r["finding_id"]): str(r["finding_status"]) for r in sf_scan2}
        assert sf1_by_id[first_finding_id] == "open"
        assert sf2_by_id[first_finding_id] == "regression"


async def test_worker_skip_locked_concurrent_claims_and_stale_reclaim(
    db_pool: asyncpg.Pool,
) -> None:
    ids1 = await _create_tenant_domain_scan(
        db_pool, domain_name=f"c1-{uuid.uuid4().hex[:8]}.example.com"
    )
    ids2 = await _create_tenant_domain_scan(
        db_pool, domain_name=f"c2-{uuid.uuid4().hex[:8]}.example.com"
    )
    store = ScanQueueStore(db_pool)

    claim_a, claim_b = await asyncio.gather(
        store.claim_next_job(worker_id="w-a", lease_timeout_sec=120),
        store.claim_next_job(worker_id="w-b", lease_timeout_sec=120),
    )
    assert claim_a is not None and claim_b is not None
    assert claim_a.job_id != claim_b.job_id
    assert {claim_a.scan_id, claim_b.scan_id} == {ids1["scan_id"], ids2["scan_id"]}

    held_ok, cancelled = await store.renew_lease(claim_a, worker_id="w-a", lease_timeout_sec=120)
    assert held_ok is True and cancelled is False
    held_wrong, _ = await store.renew_lease(claim_a, worker_id="w-other", lease_timeout_sec=120)
    assert held_wrong is False

    async with db_pool.acquire() as conn:
        await conn.execute(
            """
            update public.scan_jobs
            set lease_expires_at = now() - interval '10 seconds'
            where id = $1::uuid
            """,
            claim_a.job_id,
        )
        await conn.execute(
            """
            update public.scan_jobs
            set lease_expires_at = now() - interval '10 seconds', attempts = 3
            where id = $1::uuid
            """,
            claim_b.job_id,
        )

    requeued, failed = await store.reclaim_stale_jobs()
    assert requeued >= 1
    assert failed >= 1

    async with db_pool.acquire() as conn:
        row_a = await conn.fetchrow(
            "select status, worker_id from public.scan_jobs where id = $1::uuid", claim_a.job_id
        )
        row_b = await conn.fetchrow(
            "select status, last_error from public.scan_jobs where id = $1::uuid", claim_b.job_id
        )
        scan_b = await conn.fetchrow(
            "select status, error_code from public.scans where id = $1::uuid", claim_b.scan_id
        )
        assert row_a is not None and row_a["status"] == "queued" and row_a["worker_id"] is None
        assert row_b is not None and row_b["status"] == "failed"
        assert row_b["last_error"] == "MAX_ATTEMPTS_EXCEEDED"
        assert scan_b is not None and scan_b["status"] == "failed"


async def test_worker_rejects_unverified_and_unconsented_db_jobs(
    db_pool: asyncpg.Pool,
    site: MockSite,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded_policies: list[EgressPolicy] = []
    _install_guarded_test_transport(monkeypatch, site, recorded_policies)

    await _create_tenant_domain_scan(
        db_pool,
        domain_name=f"unver-{uuid.uuid4().hex[:8]}.example.com",
        verification_status="pending",
        consent=True,
    )
    await _create_tenant_domain_scan(
        db_pool,
        domain_name=f"noconsent-{uuid.uuid4().hex[:8]}.example.com",
        verification_status="verified",
        consent=False,
    )

    worker_id = f"policy-check-{uuid.uuid4().hex[:8]}"
    consumer = WorkerConsumer(
        ScanQueueStore(db_pool),
        WorkerSettings(database_url=DB_URL, _env_file=None),  # type: ignore[call-arg]
        worker_id=worker_id,
        llm_router_factory=_mock_router_factory,
    )
    try:
        assert await consumer.run_once() is True
        assert await consumer.run_once() is True
    finally:
        async with db_pool.acquire() as conn:
            await conn.execute(
                "delete from public.worker_heartbeats where worker_id = $1", worker_id
            )

    assert recorded_policies == []
    assert site.requests == []


async def test_worker_rejects_deep_mode_when_domain_switched_to_production(
    db_pool: asyncpg.Pool,
    site: MockSite,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded_policies: list[EgressPolicy] = []
    _install_guarded_test_transport(monkeypatch, site, recorded_policies)

    ids = await _create_tenant_domain_scan(
        db_pool,
        domain_name=f"prodswitch-{uuid.uuid4().hex[:8]}.example.com",
        environment="staging",
        policy_mode="deep",
    )
    async with db_pool.acquire() as conn:
        await conn.execute(
            "update public.domains set environment = 'production' where id = $1::uuid",
            ids["domain_id"],
        )

    worker_id = f"prod-guard-{uuid.uuid4().hex[:8]}"
    consumer = WorkerConsumer(
        ScanQueueStore(db_pool),
        WorkerSettings(database_url=DB_URL, _env_file=None),  # type: ignore[call-arg]
        worker_id=worker_id,
        llm_router_factory=_mock_router_factory,
    )
    try:
        assert await consumer.run_once() is True
    finally:
        async with db_pool.acquire() as conn:
            await conn.execute(
                "delete from public.worker_heartbeats where worker_id = $1", worker_id
            )

    assert recorded_policies == []
    assert site.requests == []
    async with db_pool.acquire() as conn:
        row = await conn.fetchrow(
            "select status, error_code from public.scans where id = $1::uuid", ids["scan_id"]
        )
        assert row is not None
        assert row["status"] == "blocked"
        assert row["error_code"] == "EGRESS_MODE_NOT_ALLOWED"


async def test_worker_lease_fencing_blocks_stale_or_cancelled_persistence(
    db_pool: asyncpg.Pool,
) -> None:
    ids = await _create_tenant_domain_scan(
        db_pool, domain_name=f"fence-{uuid.uuid4().hex[:8]}.example.com"
    )
    store = ScanQueueStore(db_pool)
    job = await store.claim_next_job(worker_id="worker-old", lease_timeout_sec=120)
    assert job is not None

    tracker = CoverageTracker(
        target="fence.example.com",
        mode="safe",
        environment="staging",
        request_budget=10,
        endpoint_budget=10,
        recon_request_budget=2,
    )
    dummy_result = RedAgentResult(
        target="fence.example.com",
        mode="safe",
        thread_id=f"scan:{ids['scan_id']}",
        findings=(),
        prioritized_findings=(),
        triage_annotations=(),
        triage_summary="",
        coverage=tracker.finalize(requests_used=0),
        endpoints=(),
        llm_telemetry=LLMRouter(providers=(), budget=LLMBudget()).telemetry(),
        llm_status="degraded",
        llm_degraded=True,
        llm_degradation_reason="no_llm_provider",
        rejected_decisions=0,
        checkpoints=(),
    )

    async with db_pool.acquire() as conn:
        with pytest.raises(LeaseLostError):
            await persist_scan_result(
                conn,
                job_id=job.job_id,
                scan_id=job.scan_id,
                workspace_id=job.workspace_id,
                domain_id=ids["domain_id"],
                worker_id="worker-wrong",
                attempts=job.attempts,
                result=dummy_result,
            )

        await conn.execute(
            "update public.scans set status = 'cancelled', finished_at = now() where id = $1::uuid",
            job.scan_id,
        )
        with pytest.raises(LeaseLostError):
            await persist_scan_result(
                conn,
                job_id=job.job_id,
                scan_id=job.scan_id,
                workspace_id=job.workspace_id,
                domain_id=ids["domain_id"],
                worker_id="worker-old",
                attempts=job.attempts,
                result=dummy_result,
            )
        status = await conn.fetchval(
            "select status from public.scans where id = $1::uuid", job.scan_id
        )
        assert status == "cancelled"


async def test_worker_lease_fencing_refuses_persist_after_cancel_with_real_scan(
    db_pool: asyncpg.Pool,
    site: MockSite,
) -> None:
    _configure_site(site)
    domain_name = f"fence-real-{uuid.uuid4().hex[:8]}.example.com"
    ids = await _create_tenant_domain_scan(db_pool, domain_name=domain_name)

    store = ScanQueueStore(db_pool)
    job = await store.claim_next_job(worker_id="fence-worker", lease_timeout_sec=120)
    assert job is not None

    policy = EgressPolicy(
        target=VerifiedTarget(
            domain=domain_name,
            environment=TargetEnvironment.STAGING,
            ownership_verified=True,
            consent_granted=True,
        ),
        mode=ScanMode.SAFE,
    )
    guard = EgressGuard(policy, resolver=_public_resolver, clock=lambda: 0.0, sleeper=_no_sleep)
    client = GuardedClient(guard, site.sender)
    async with RedAgent(client, domain_id=ids["domain_id"], max_seconds=None) as agent:
        result = await agent.run()

    async with db_pool.acquire() as conn:
        await conn.execute(
            "update public.scans set status = 'cancelled', finished_at = now() where id = $1::uuid",
            ids["scan_id"],
        )
        with pytest.raises(LeaseLostError):
            await persist_scan_result(
                conn,
                job_id=job.job_id,
                scan_id=job.scan_id,
                workspace_id=job.workspace_id,
                domain_id=ids["domain_id"],
                worker_id="fence-worker",
                attempts=job.attempts,
                result=result,
            )
        scan_status = await conn.fetchval(
            "select status from public.scans where id = $1::uuid", ids["scan_id"]
        )
        assert scan_status == "cancelled"


async def test_worker_graceful_shutdown_stops_cleanly(db_pool: asyncpg.Pool) -> None:
    worker_id = f"shutdown-{uuid.uuid4().hex[:8]}"
    settings = WorkerSettings(
        database_url=DB_URL,
        worker_poll_interval_sec=0.05,
        worker_heartbeat_interval_sec=0.05,
        _env_file=None,  # type: ignore[call-arg]
    )
    consumer = WorkerConsumer(ScanQueueStore(db_pool), settings, worker_id=worker_id)

    async def _trigger_shutdown() -> None:
        await asyncio.sleep(0.1)
        consumer.request_shutdown()

    try:
        await asyncio.gather(consumer.run_forever(), _trigger_shutdown())
        async with db_pool.acquire() as conn:
            status = await conn.fetchval(
                "select status from public.worker_heartbeats where worker_id = $1", worker_id
            )
            assert status == "stopping"
    finally:
        async with db_pool.acquire() as conn:
            await conn.execute(
                "delete from public.worker_heartbeats where worker_id = $1", worker_id
            )
