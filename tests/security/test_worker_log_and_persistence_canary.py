"""Log & persistence-boundary canary security tests (offline).

Ensures planted secrets never survive structured worker logs or DB persistence
payload preparation, and verifies production GuardedClient.from_policy rejects
private/loopback DNS answers with zero localhost bypasses.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence

import pytest

from mirsad_worker.coverage import CoverageTracker
from mirsad_worker.egress import (
    EgressPolicy,
    GuardedClient,
    PrivateAddressBlocked,
    ScanMode,
    TargetEnvironment,
    VerifiedTarget,
)
from mirsad_worker.findings import Confidence, Severity, VulnType, build_finding
from mirsad_worker.logging import JsonSanitizingFormatter
from mirsad_worker.persistence import (
    MAX_DB_EVIDENCE_BYTES,
    prepare_sanitized_coverage,
    prepare_sanitized_finding,
)

CANARIES = {
    "password": "CANARY_WLOG_PASSWORD_7f3a9c1d",
    "cookie": "CANARY_WLOG_COOKIE_2b8e4f6a",
    "bearer": "CANARY_WLOG_BEARER_9d1c3e5f",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUllfV0xPR19KV1QifQ.c2lnbmF0dXJl",
    "api": "sk_live_CANARYWLOG9f3a7c1e5b2d",
    "github": "ghp_CANARYWLOG9f3a7c1e5b2d4a6c",
    "aws": "AKIA9F3A7C1E5B2D4A6C",
    "email": "canary.wlog.7f3a9c1d@example.com",
    "phone": "+15550123456",
    "card": "4111111111111111",
    "private_key": "CANARY_WLOG_PRIVATE_KEY_5e2d4c6b",
}


def test_worker_structured_log_canary_zero_survival() -> None:
    formatter = JsonSanitizingFormatter()
    try:
        raise RuntimeError(f"Bearer {CANARIES['bearer']} api={CANARIES['api']}")
    except RuntimeError as exc:
        record = logging.LogRecord(
            name="mirsad.worker",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg=(
                f"password={CANARIES['password']} "
                f"Cookie: sid={CANARIES['cookie']} "
                f"jwt={CANARIES['jwt']} "
                f"gh={CANARIES['github']} aws={CANARIES['aws']} "
                f"email={CANARIES['email']} phone={CANARIES['phone']} card={CANARIES['card']} "
                "-----BEGIN PRIVATE KEY-----\n"
                f"{CANARIES['private_key']}\n"
                "-----END PRIVATE KEY-----"
            ),
            args=(),
            exc_info=(type(exc), exc, exc.__traceback__),
        )
        record.authorization = f"Bearer {CANARIES['bearer']}"
        record.auth_headers = {"Cookie": CANARIES["cookie"], "X-Api-Key": CANARIES["api"]}

    rendered = formatter.format(record)
    parsed = json.loads(rendered)
    assert parsed["level"] == "ERROR"
    for name, canary in CANARIES.items():
        assert canary not in rendered, f"canary {name} survived into worker structured log"


def test_worker_db_preparation_canary_zero_survival_and_size_capped() -> None:
    canary_blob = " ".join(
        [
            f"password={CANARIES['password']}",
            f"Authorization: Bearer {CANARIES['bearer']}",
            f"Cookie: sid={CANARIES['cookie']}",
            f"jwt={CANARIES['jwt']}",
            f"api={CANARIES['api']}",
            f"gh={CANARIES['github']}",
            f"aws={CANARIES['aws']}",
            f"email={CANARIES['email']}",
            f"phone={CANARIES['phone']}",
            f"card={CANARIES['card']}",
            "-----BEGIN RSA PRIVATE KEY-----",
            CANARIES["private_key"],
            "-----END RSA PRIVATE KEY-----",
        ]
    )
    finding = build_finding(
        domain_id="44444444-4444-4444-4444-444444444444",
        vuln_type=VulnType.EXPOSED_SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.CONFIRMED,
        title=f"Leak {canary_blob}",
        description=canary_blob,
        impact=canary_blob,
        owasp_category="A02:2021",
        endpoint_path="/debug",
        http_method="GET",
        parameter="token",
        evidence={"raw": canary_blob + ("X" * 80_000), "cookie": CANARIES["cookie"]},
    )
    prepared = prepare_sanitized_finding(finding)
    combined = "\n".join(
        [
            prepared.title,
            prepared.description,
            prepared.impact,
            prepared.evidence_json,
        ]
    )
    assert len(prepared.evidence_json.encode("utf-8")) <= MAX_DB_EVIDENCE_BYTES

    tracker = CoverageTracker(
        target="app.example.com",
        mode="safe",
        environment="staging",
        request_budget=10,
        endpoint_budget=10,
        recon_request_budget=2,
    )
    tracker.add_note(canary_blob)
    cov_json = json.dumps(prepare_sanitized_coverage(tracker.finalize(requests_used=1)))

    for name, canary in CANARIES.items():
        assert canary not in combined, f"canary {name} survived into prepared finding row"
        assert canary not in cov_json, f"canary {name} survived into prepared coverage receipt"


@pytest.mark.asyncio
async def test_guarded_client_from_policy_has_no_localhost_bypass() -> None:
    policy = EgressPolicy(
        target=VerifiedTarget(
            domain="app.example.com",
            environment=TargetEnvironment.STAGING,
            ownership_verified=True,
            consent_granted=True,
        ),
        mode=ScanMode.SAFE,
    )

    async def loopback_resolver(host: str, port: int) -> Sequence[str]:
        return ("127.0.0.1",)

    client = GuardedClient.from_policy(policy, resolver=loopback_resolver)
    try:
        with pytest.raises(PrivateAddressBlocked):
            await client.request("GET", "https://app.example.com/")
    finally:
        await client.aclose()
