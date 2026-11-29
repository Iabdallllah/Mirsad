"""Unit tests for WorkerSettings caps, policy enforcement, decryption, and sanitization."""

from __future__ import annotations

import base64
import json
import os
from datetime import UTC, datetime

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from mirsad_worker.config import WorkerSettings
from mirsad_worker.consumer import WorkerConsumer, build_policy_for_context
from mirsad_worker.coverage import CoverageTracker
from mirsad_worker.crypto import build_auth_headers, decrypt_auth_secret
from mirsad_worker.egress import (
    ConsentRequired,
    GuardedClient,
    ModeNotAllowed,
    ScanMode,
    TargetEnvironment,
    TargetNotVerified,
)
from mirsad_worker.findings import Confidence, Severity, VulnType, build_finding
from mirsad_worker.persistence import (
    MAX_DB_EVIDENCE_BYTES,
    prepare_sanitized_coverage,
    prepare_sanitized_finding,
)
from mirsad_worker.queue import ClaimedJob, ScanTargetContext


def _ctx(**overrides: object) -> ScanTargetContext:
    defaults: dict[str, object] = {
        "scan_id": "11111111-1111-1111-1111-111111111111",
        "workspace_id": "22222222-2222-2222-2222-222222222222",
        "domain_id": "33333333-3333-3333-3333-333333333333",
        "domain_name": "app.example.com",
        "domain_environment": "staging",
        "scan_environment": "staging",
        "verification_status": "verified",
        "verified_at": datetime.now(UTC),
        "consent_version": "2026-11-v1",
        "consent_at": datetime.now(UTC),
        "scan_mode": "black_box",
        "policy_mode": "safe",
        "trigger": "manual",
        "auth_config_type": None,
        "auth_encrypted_value": None,
    }
    defaults.update(overrides)
    return ScanTargetContext(**defaults)  # type: ignore[arg-type]


def test_worker_settings_caps_cannot_be_loosened(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCAN_MAX_DURATION_MIN", "999")
    monkeypatch.setenv("SCAN_MAX_TOKENS", "9999999")
    monkeypatch.setenv("SCAN_MAX_LLM_CALLS", "500")
    monkeypatch.setenv("SCAN_MAX_REQUESTS_SAFE", "9999")
    monkeypatch.setenv("SCAN_MAX_REQUESTS_DEEP", "9999")
    monkeypatch.setenv("WORKER_CONCURRENCY", "99")
    settings = WorkerSettings(_env_file=None)  # type: ignore[call-arg]
    assert settings.effective_max_duration_sec == 900.0
    assert settings.effective_max_tokens == 100_000
    assert settings.effective_max_llm_calls == 25
    assert settings.effective_max_requests_safe == 300
    assert settings.effective_max_requests_deep == 600
    assert settings.effective_concurrency == 3


def test_build_policy_rejects_unverified_and_missing_consent() -> None:
    settings = WorkerSettings(_env_file=None)  # type: ignore[call-arg]

    with pytest.raises(TargetNotVerified):
        build_policy_for_context(_ctx(verification_status="pending"), settings)

    with pytest.raises(TargetNotVerified):
        build_policy_for_context(_ctx(verified_at=None), settings)

    with pytest.raises(ConsentRequired):
        build_policy_for_context(_ctx(consent_at=None), settings)

    with pytest.raises(ConsentRequired):
        build_policy_for_context(_ctx(consent_version=""), settings)


def test_build_policy_rejects_deep_mode_on_production() -> None:
    settings = WorkerSettings(_env_file=None)  # type: ignore[call-arg]

    with pytest.raises(ModeNotAllowed):
        build_policy_for_context(
            _ctx(
                domain_environment="production",
                scan_environment="production",
                policy_mode="deep",
            ),
            settings,
        )

    # Even if scan_environment says staging while domain_environment became production, reject!
    with pytest.raises(ModeNotAllowed):
        build_policy_for_context(
            _ctx(domain_environment="production", scan_environment="staging", policy_mode="deep"),
            settings,
        )

    safe_prod = build_policy_for_context(
        _ctx(domain_environment="production", scan_environment="production", policy_mode="safe"),
        settings,
    )
    assert safe_prod.mode is ScanMode.SAFE
    assert safe_prod.target.environment is TargetEnvironment.PRODUCTION
    assert safe_prod.effective_max_requests <= 300


def test_worker_decrypt_auth_secret_and_aad() -> None:
    key = os.urandom(32)
    key_b64 = base64.urlsafe_b64encode(key).decode("ascii")
    nonce = os.urandom(12)
    aad = b"ws-1:dom-1:bearer"
    ciphertext = AESGCM(key).encrypt(nonce, b"secret-token-xyz", aad)
    stored = "v1:" + base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")

    decrypted = decrypt_auth_secret(
        stored,
        raw_key=key_b64,
        workspace_id="ws-1",
        domain_id="dom-1",
        config_type="bearer",
    )
    assert decrypted == "secret-token-xyz"
    assert build_auth_headers("bearer", decrypted) == {"Authorization": "Bearer secret-token-xyz"}
    assert build_auth_headers("cookie", "sid=abc") == {"Cookie": "sid=abc"}

    with pytest.raises(InvalidTag):
        decrypt_auth_secret(
            stored,
            raw_key=key_b64,
            workspace_id="ws-other",
            domain_id="dom-1",
            config_type="bearer",
        )


def test_prepare_sanitized_finding_and_coverage_redacts_and_caps() -> None:
    canary = "sk_live_CANARYWORKER1234567890"
    finding = build_finding(
        domain_id="33333333-3333-3333-3333-333333333333",
        vuln_type=VulnType.EXPOSED_SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        title=f"Secret exposed {canary}",
        description=f"Authorization: Bearer {canary}",
        impact=f"Contact admin@example.com with {canary}",
        owasp_category="A02:2021",
        endpoint_path="/.env",
        http_method="GET",
        parameter="",
        evidence={"blob": ("A" * 100_000) + canary, "token": canary},
    )
    prepared = prepare_sanitized_finding(finding)
    assert canary not in prepared.title
    assert canary not in prepared.description
    assert canary not in prepared.impact
    assert "admin@example.com" not in prepared.impact
    assert canary not in prepared.evidence_json
    assert len(prepared.evidence_json.encode("utf-8")) <= MAX_DB_EVIDENCE_BYTES

    tracker = CoverageTracker(
        target="app.example.com",
        mode="safe",
        environment="staging",
        request_budget=10,
        endpoint_budget=10,
        recon_request_budget=2,
    )
    tracker.add_note(f"token={canary}")
    receipt = tracker.finalize(requests_used=1)
    sanitized_cov = prepare_sanitized_coverage(receipt)
    assert canary not in json.dumps(sanitized_cov)


class _FakeRejectStore:
    def __init__(self, ctx: ScanTargetContext) -> None:
        self.ctx = ctx
        self.rejected: list[tuple[str, str]] = []
        self.heartbeats: list[str] = []

    async def reclaim_stale_jobs(self) -> tuple[int, int]:
        return 0, 0

    async def upsert_worker_heartbeat(self, **kwargs: object) -> None:
        self.heartbeats.append(str(kwargs.get("status")))

    async def claim_next_job(self, **kwargs: object) -> ClaimedJob | None:
        return ClaimedJob(
            job_id="job-1",
            scan_id=self.ctx.scan_id,
            workspace_id=self.ctx.workspace_id,
            attempts=1,
            max_attempts=3,
        )

    async def load_scan_context(self, job: ClaimedJob) -> ScanTargetContext:
        return self.ctx

    async def mark_policy_rejected(
        self, job: ClaimedJob, *, worker_id: str, error_code: str, message: str
    ) -> None:
        self.rejected.append((error_code, message))


async def test_consumer_rejects_invalid_policy_without_calling_guard_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = False

    def _forbid_from_policy(*args: object, **kwargs: object) -> object:
        nonlocal called
        called = True
        raise AssertionError("GuardedClient.from_policy must not be called for invalid policy")

    monkeypatch.setattr(GuardedClient, "from_policy", classmethod(_forbid_from_policy))

    store = _FakeRejectStore(_ctx(verification_status="pending"))
    consumer = WorkerConsumer(
        store,  # type: ignore[arg-type]
        WorkerSettings(_env_file=None),  # type: ignore[call-arg]
    )
    claimed = await consumer.run_once()
    assert claimed is True
    assert called is False
    assert len(store.rejected) == 1
    assert store.rejected[0][0] == "EGRESS_TARGET_NOT_VERIFIED"
