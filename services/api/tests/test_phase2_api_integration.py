"""API Phase 2 integration tests against local Supabase Postgres."""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Sequence

import pytest
from conftest import INTEGRATION_JWT_SECRET, make_token
from httpx import AsyncClient

from app.logging import JsonSanitizingFormatter

pytestmark = pytest.mark.integration


class _StubDnsResolver:
    def __init__(self, mapping: dict[str, Sequence[str]]) -> None:
        self._mapping = mapping

    async def resolve_txt(self, qname: str) -> Sequence[str]:
        return self._mapping.get(qname, [])


class _StubWellKnownFetcher:
    def __init__(self, responses: dict[str, tuple[int, str]]) -> None:
        self._responses = responses

    async def fetch_verify_file(self, domain_name: str) -> tuple[int, str]:
        return self._responses.get(domain_name, (404, "not found"))


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _create_second_user(integration_app: object) -> dict[str, str]:
    pool = integration_app.state.pool  # type: ignore[attr-defined]
    user_id = str(uuid.uuid4())
    username = f"other-{uuid.uuid4().hex[:8]}"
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
        workspace_id = await conn.fetchval(
            "select id from public.workspaces where owner_user_id = $1::uuid", user_id
        )
    return {
        "user_id": user_id,
        "workspace_id": str(workspace_id),
        "token": make_token(user_id, INTEGRATION_JWT_SECRET),
    }


async def test_domain_onboarding_verification_consent_and_scan_gates(
    integration_client: AsyncClient,
    integration_app: object,
    integration_user: dict[str, str],
) -> None:
    headers = _auth(integration_user["token"])
    suffix = uuid.uuid4().hex[:8]
    staging_domain = f"staging-{suffix}.example.com"
    prod_domain = f"prod-{suffix}.example.com"

    # 1. Create staging & production domains (normalized input)
    r1 = await integration_client.post(
        "/api/v1/domains",
        headers=headers,
        json={"name": f"https://{staging_domain.upper()}/dashboard", "environment": "staging"},
    )
    assert r1.status_code == 201, r1.text
    dom1 = r1.json()
    assert dom1["name"] == staging_domain
    assert dom1["verification_status"] == "pending"
    assert dom1["consent_required"] is True
    record_name = dom1["verification"]["record_name"]
    record_value = dom1["verification"]["record_value"]
    assert record_name == f"_mirsad-challenge.{staging_domain}"
    assert record_value.startswith("mirsad-verify=")

    r2 = await integration_client.post(
        "/api/v1/domains",
        headers=headers,
        json={"name": prod_domain, "environment": "production"},
    )
    assert r2.status_code == 201, r2.text
    dom2 = r2.json()

    # 2. Enforce 2-domain beta limit
    r3 = await integration_client.post(
        "/api/v1/domains",
        headers=headers,
        json={"name": f"third-{suffix}.example.com", "environment": "staging"},
    )
    assert r3.status_code == 409
    assert r3.json()["error"]["code"] == "DOMAIN_LIMIT_REACHED"

    # 3. Cross-tenant isolation: another tenant cannot claim same domain or read dom1
    other = await _create_second_user(integration_app)
    other_headers = _auth(other["token"])
    dup = await integration_client.post(
        "/api/v1/domains",
        headers=other_headers,
        json={"name": staging_domain, "environment": "staging"},
    )
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "DOMAIN_ALREADY_CLAIMED"

    cross_get = await integration_client.get(
        f"/api/v1/domains/{dom1['id']}", headers=other_headers
    )
    assert cross_get.status_code == 404

    # 4. Scan blocked when unverified (even if consent is given first)
    consent_resp = await integration_client.post(
        f"/api/v1/domains/{dom1['id']}/consent",
        headers=headers,
        json={"accepted": True, "consent_version": "2026-11-v1"},
    )
    assert consent_resp.status_code == 200
    assert consent_resp.json()["consent_recorded"] is True

    unverified_scan = await integration_client.post(
        f"/api/v1/domains/{dom1['id']}/scans",
        headers=headers,
        json={"trigger": "manual"},
    )
    assert unverified_scan.status_code == 422
    assert unverified_scan.json()["error"]["code"] == "DOMAIN_NOT_VERIFIED"

    # 5. Verification failure -> specific reason, then retry succeeds
    integration_app.state.dns_txt_resolver = _StubDnsResolver({})  # type: ignore[attr-defined]
    integration_app.state.well_known_fetcher = _StubWellKnownFetcher({})  # type: ignore[attr-defined]
    fail_verify = await integration_client.post(
        f"/api/v1/domains/{dom1['id']}/verify",
        headers=headers,
        json={"method": "dns_txt"},
    )
    assert fail_verify.status_code == 200
    assert fail_verify.json()["verified"] is False
    assert fail_verify.json()["failure_reason"] == "dns_txt_not_found"

    integration_app.state.dns_txt_resolver = _StubDnsResolver(  # type: ignore[attr-defined]
        {record_name: [record_value]}
    )
    ok_verify = await integration_client.post(
        f"/api/v1/domains/{dom1['id']}/verify",
        headers=headers,
        json={"method": "dns_txt"},
    )
    assert ok_verify.status_code == 200
    assert ok_verify.json()["verified"] is True
    assert ok_verify.json()["verification_status"] == "verified"

    ver_detail = await integration_client.get(
        f"/api/v1/domains/{dom1['id']}/verification", headers=headers
    )
    assert ver_detail.status_code == 200
    assert len(ver_detail.json()["attempts"]) >= 2

    # 6. Verify production domain via well_known_file, check consent gate + Deep Mode rejection
    prod_file_val = dom2["verification"]["file_content"]
    integration_app.state.well_known_fetcher = _StubWellKnownFetcher(  # type: ignore[attr-defined]
        {prod_domain: (200, f"{prod_file_val}\n")}
    )
    ok_prod_verify = await integration_client.post(
        f"/api/v1/domains/{dom2['id']}/verify",
        headers=headers,
        json={"method": "well_known_file"},
    )
    assert ok_prod_verify.status_code == 200
    assert ok_prod_verify.json()["verified"] is True

    no_consent_scan = await integration_client.post(
        f"/api/v1/domains/{dom2['id']}/scans",
        headers=headers,
        json={"trigger": "manual"},
    )
    assert no_consent_scan.status_code == 422
    assert no_consent_scan.json()["error"]["code"] == "CONSENT_REQUIRED"

    # Bad consent version rejected
    bad_consent = await integration_client.post(
        f"/api/v1/domains/{dom2['id']}/consent",
        headers=headers,
        json={"accepted": True, "consent_version": "wrong-version"},
    )
    assert bad_consent.status_code == 422
    assert bad_consent.json()["error"]["code"] == "INVALID_CONSENT_VERSION"

    ok_prod_consent = await integration_client.post(
        f"/api/v1/domains/{dom2['id']}/consent",
        headers=headers,
        json={"accepted": True, "consent_version": "2026-11-v1"},
    )
    assert ok_prod_consent.status_code == 200

    # Deep Mode MUST be rejected on production targets
    deep_prod = await integration_client.post(
        f"/api/v1/domains/{dom2['id']}/scans",
        headers=headers,
        json={"trigger": "manual", "policy_mode": "deep"},
    )
    assert deep_prod.status_code == 422
    assert deep_prod.json()["error"]["code"] == "MODE_NOT_ALLOWED"

    # 7. Valid scan creation + Idempotency-Key + max 1 active scan + cancel + quota
    scan_resp = await integration_client.post(
        f"/api/v1/domains/{dom1['id']}/scans",
        headers={**headers, "Idempotency-Key": f"idem-{suffix}"},
        json={"trigger": "manual"},
    )
    assert scan_resp.status_code == 201, scan_resp.text
    scan_data = scan_resp.json()
    assert scan_data["status"] == "queued"
    assert scan_data["policy_mode"] == "deep"  # staging defaults to deep
    assert scan_data["quota"]["used"] == 1

    # Replay returns same scan_id and does NOT consume extra quota
    replay_resp = await integration_client.post(
        f"/api/v1/domains/{dom1['id']}/scans",
        headers={**headers, "Idempotency-Key": f"idem-{suffix}"},
        json={"trigger": "manual"},
    )
    assert replay_resp.status_code == 200
    assert replay_resp.json()["scan_id"] == scan_data["scan_id"]
    assert replay_resp.json()["quota"]["used"] == 1

    # Conflicting idempotency key fails 409
    conflict_resp = await integration_client.post(
        f"/api/v1/domains/{dom1['id']}/scans",
        headers={**headers, "Idempotency-Key": f"idem-{suffix}"},
        json={"trigger": "manual", "policy_mode": "safe"},
    )
    assert conflict_resp.status_code == 409

    # Second active scan in same workspace rejected 409
    concurrent_resp = await integration_client.post(
        f"/api/v1/domains/{dom2['id']}/scans",
        headers=headers,
        json={"trigger": "manual"},
    )
    assert concurrent_resp.status_code == 409
    assert concurrent_resp.json()["error"]["code"] == "SCAN_ALREADY_RUNNING"

    # Cross-tenant scan read/cancel blocked 404
    assert (
        await integration_client.get(
            f"/api/v1/scans/{scan_data['scan_id']}", headers=other_headers
        )
    ).status_code == 404
    assert (
        await integration_client.post(
            f"/api/v1/scans/{scan_data['scan_id']}/cancel", headers=other_headers
        )
    ).status_code == 404

    # Cancel active scan -> releases slot; can then queue Safe Mode scan on prod
    cancel_resp = await integration_client.post(
        f"/api/v1/scans/{scan_data['scan_id']}/cancel", headers=headers
    )
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["status"] == "cancelled"

    prod_scan = await integration_client.post(
        f"/api/v1/domains/{dom2['id']}/scans",
        headers=headers,
        json={"trigger": "manual"},
    )
    assert prod_scan.status_code == 201
    assert prod_scan.json()["policy_mode"] == "safe"
    assert prod_scan.json()["quota"]["used"] == 2

    # 8. Delete staging domain: cascades domain/scans while preserving audit_logs
    del_resp = await integration_client.delete(f"/api/v1/domains/{dom1['id']}", headers=headers)
    assert del_resp.status_code == 204
    assert (
        await integration_client.get(f"/api/v1/domains/{dom1['id']}", headers=headers)
    ).status_code == 404

    pool = integration_app.state.pool  # type: ignore[attr-defined]
    async with pool.acquire() as conn:
        audit_count = await conn.fetchval(
            """
            select count(*) from public.audit_logs
            where workspace_id = $1::uuid and resource_id = $2::uuid and action = 'domain.deleted'
            """,
            integration_user["workspace_id"],
            dom1["id"],
        )
        assert audit_count == 1

    # Clean up remaining prod domain so queued scan jobs do not leak to subsequent suites
    del_prod = await integration_client.delete(f"/api/v1/domains/{dom2['id']}", headers=headers)
    assert del_prod.status_code == 204


async def test_auth_config_encrypted_and_canary_absent_from_db_and_logs(
    integration_client: AsyncClient,
    integration_app: object,
    integration_user: dict[str, str],
) -> None:
    headers = _auth(integration_user["token"])
    suffix = uuid.uuid4().hex[:8]
    domain_name = f"canary-{suffix}.example.com"
    canary_bearer = f"CANARY_AUTH_BEARER_{suffix}_sk_live_9988776655"

    created = await integration_client.post(
        "/api/v1/domains",
        headers=headers,
        json={"name": domain_name, "environment": "staging"},
    )
    assert created.status_code == 201
    domain_id = created.json()["id"]

    # Capture structured API logs emitted during auth-config operations
    captured_records: list[str] = []
    formatter = JsonSanitizingFormatter()

    class _CaptureHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            captured_records.append(formatter.format(record))

    api_logger = logging.getLogger("mirsad.api")
    capture = _CaptureHandler()
    api_logger.addHandler(capture)
    try:
        put_resp = await integration_client.put(
            f"/api/v1/domains/{domain_id}/auth-config",
            headers=headers,
            json={"type": "bearer", "value": canary_bearer},
        )
        assert put_resp.status_code == 200
        body = put_resp.json()
        assert body["configured"] is True
        assert body["type"] == "bearer"
        assert canary_bearer not in put_resp.text

        get_resp = await integration_client.get(f"/api/v1/domains/{domain_id}", headers=headers)
        assert get_resp.status_code == 200
        assert canary_bearer not in get_resp.text
        assert get_resp.json()["auth_config"]["configured"] is True
    finally:
        api_logger.removeHandler(capture)

    # Verify stored DB ciphertext and audit logs contain zero plaintext canary
    pool = integration_app.state.pool  # type: ignore[attr-defined]
    async with pool.acquire() as conn:
        enc_val = await conn.fetchval(
            "select encrypted_value from public.domain_auth_configs where domain_id = $1::uuid",
            domain_id,
        )
        assert isinstance(enc_val, str) and enc_val.startswith("v1:")
        assert canary_bearer not in enc_val

        audit_rows = await conn.fetch(
            "select action, metadata::text from public.audit_logs where workspace_id = $1::uuid",
            integration_user["workspace_id"],
        )
        for row in audit_rows:
            assert canary_bearer not in (row["metadata"] or "")

    for line in captured_records:
        assert canary_bearer not in line


async def test_ready_reports_worker_heartbeat_states(
    integration_client: AsyncClient,
    integration_app: object,
) -> None:
    pool = integration_app.state.pool  # type: ignore[attr-defined]
    worker_id = f"ready-test-{uuid.uuid4().hex[:8]}"
    async with pool.acquire() as conn:
        await conn.execute("delete from public.worker_heartbeats")
        try:
            r_none = await integration_client.get("/ready")
            assert r_none.status_code == 200
            assert r_none.json()["worker"] == "not_deployed"

            await conn.execute(
                """
                insert into public.worker_heartbeats (
                  worker_id, status, active_jobs, last_heartbeat_at
                )
                values ($1, 'idle', 0, now() - interval '10 minutes')
                """,
                worker_id,
            )
            r_stale = await integration_client.get("/ready")
            assert r_stale.status_code == 200
            assert r_stale.json()["worker"] == "stale"

            await conn.execute(
                """
                update public.worker_heartbeats
                set last_heartbeat_at = now(), status = 'busy', active_jobs = 1
                where worker_id = $1
                """,
                worker_id,
            )
            r_healthy = await integration_client.get("/ready")
            assert r_healthy.status_code == 200
            assert r_healthy.json()["worker"] == "healthy"
        finally:
            await conn.execute(
                "delete from public.worker_heartbeats where worker_id = $1", worker_id
            )


async def test_findings_listing_filtering_and_status_update(
    integration_client: AsyncClient,
    integration_app: object,
    integration_user: dict[str, str],
) -> None:
    headers = _auth(integration_user["token"])
    suffix = uuid.uuid4().hex[:8]
    pool = integration_app.state.pool  # type: ignore[attr-defined]
    other = await _create_second_user(integration_app)

    async with pool.acquire() as conn:
        domain_id = await conn.fetchval(
            """
            insert into public.domains (
              workspace_id, name, environment, verification_status, verified_at,
              consent_version, consent_at
            )
            values ($1::uuid, $2, 'staging', 'verified', now(), '2026-11-v1', now())
            returning id
            """,
            integration_user["workspace_id"],
            f"findings-{suffix}.example.com",
        )
        scan_id = await conn.fetchval(
            """
            insert into public.scans (
              workspace_id, domain_id, mode, policy_mode, environment, status
            )
            values ($1::uuid, $2::uuid, 'black_box', 'safe', 'staging', 'completed')
            returning id
            """,
            integration_user["workspace_id"],
            domain_id,
        )
        finding_id = await conn.fetchval(
            """
            insert into public.findings (
              workspace_id, domain_id, first_seen_scan_id, last_seen_scan_id,
              fingerprint, vuln_type, severity, confidence, status,
              endpoint_path, http_method, parameter, title, evidence
            )
            values (
              $1::uuid, $2::uuid, $3::uuid, $3::uuid,
              $4, 'sql_injection', 'high', 'confirmed', 'open',
              '/api/users', 'GET', 'id', 'SQL Injection on /api/users',
              '{"sanitized": true}'::jsonb
            )
            returning id
            """,
            integration_user["workspace_id"],
            domain_id,
            scan_id,
            f"fp-{suffix}",
        )

    listed = await integration_client.get(
        f"/api/v1/findings?severity=high&domain_id={domain_id}",
        headers=headers,
    )
    assert listed.status_code == 200
    assert len(listed.json()["items"]) == 1
    assert listed.json()["items"][0]["id"] == str(finding_id)

    # Cross-tenant isolation on findings
    other_listed = await integration_client.get(
        "/api/v1/findings", headers=_auth(other["token"])
    )
    assert other_listed.status_code == 200
    assert other_listed.json()["items"] == []

    other_get = await integration_client.get(
        f"/api/v1/findings/{finding_id}", headers=_auth(other["token"])
    )
    assert other_get.status_code == 404

    patch_resp = await integration_client.patch(
        f"/api/v1/findings/{finding_id}",
        headers=headers,
        json={"status": "false_positive"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "false_positive"
