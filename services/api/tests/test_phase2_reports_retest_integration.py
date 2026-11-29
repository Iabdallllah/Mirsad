"""Integration tests for Phase 2 Scan Diff and Retest endpoints."""

from __future__ import annotations

import io
import json
import uuid
from pathlib import Path

import jsonschema
import pypdf
import pytest
from conftest import INTEGRATION_JWT_SECRET, make_token
from httpx import AsyncClient

_SARIF_SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "sarif-schema-2.1.0.json"

pytestmark = pytest.mark.integration


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _create_second_user(integration_app: object) -> dict[str, str]:
    pool = integration_app.state.pool  # type: ignore[attr-defined]
    user_id = str(uuid.uuid4())
    username = f"diffother-{uuid.uuid4().hex[:8]}"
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


async def test_scan_diff_multi_scan_and_cross_tenant_isolation(
    integration_client: AsyncClient,
    integration_app: object,
    integration_user: dict[str, str],
) -> None:
    headers = _auth(integration_user["token"])
    other = await _create_second_user(integration_app)
    other_headers = _auth(other["token"])
    suffix = uuid.uuid4().hex[:8]
    pool = integration_app.state.pool  # type: ignore[attr-defined]

    async with pool.acquire() as conn:
        domain_id = str(
            await conn.fetchval(
                """
                insert into public.domains (
                  workspace_id, name, environment, verification_status, verified_at,
                  consent_version, consent_at
                )
                values ($1::uuid, $2, 'staging', 'verified', now(), '2026-11-v1', now())
                returning id
                """,
                integration_user["workspace_id"],
                f"diff-{suffix}.example.com",
            )
        )
        other_domain_id = str(
            await conn.fetchval(
                """
                insert into public.domains (
                  workspace_id, name, environment, verification_status, verified_at,
                  consent_version, consent_at
                )
                values ($1::uuid, $2, 'staging', 'verified', now(), '2026-11-v1', now())
                returning id
                """,
                integration_user["workspace_id"],
                f"otherdom-{suffix}.example.com",
            )
        )
        other_dom_scan_id = str(
            await conn.fetchval(
                """
                insert into public.scans (
                  workspace_id, domain_id, mode, policy_mode, environment, status,
                  created_at, finished_at
                )
                values (
                  $1::uuid, $2::uuid, 'black_box', 'deep', 'staging', 'completed',
                  now() - interval '30 minutes', now() - interval '29 minutes'
                )
                returning id
                """,
                integration_user["workspace_id"],
                other_domain_id,
            )
        )

        scan1_id = str(
            await conn.fetchval(
                """
                insert into public.scans (
                  workspace_id, domain_id, mode, policy_mode, environment, status,
                  created_at, finished_at
                )
                values (
                  $1::uuid, $2::uuid, 'black_box', 'deep', 'staging', 'completed',
                  now() - interval '20 minutes', now() - interval '19 minutes'
                )
                returning id
                """,
                integration_user["workspace_id"],
                domain_id,
            )
        )
        scan2_id = str(
            await conn.fetchval(
                """
                insert into public.scans (
                  workspace_id, domain_id, mode, policy_mode, environment, status,
                  parent_scan_id, created_at, finished_at
                )
                values (
                  $1::uuid, $2::uuid, 'black_box', 'deep', 'staging', 'completed',
                  $3::uuid, now() - interval '10 minutes', now() - interval '9 minutes'
                )
                returning id
                """,
                integration_user["workspace_id"],
                domain_id,
                scan1_id,
            )
        )

        # Seed findings: persistent, verified_fixed, new, regression, and unverified not_observed
        async def seed_finding(
            *,
            fp: str,
            severity: str,
            confidence: str,
            status: str,
            first_scan: str,
            last_scan: str,
            title: str,
            verified: bool = False,
        ) -> str:
            return str(
                await conn.fetchval(
                    """
                    insert into public.findings (
                      workspace_id, domain_id, first_seen_scan_id, last_seen_scan_id,
                      fingerprint, vuln_type, severity, confidence, status,
                      endpoint_path, http_method, parameter, title, verified_at
                    )
                    values (
                      $1::uuid, $2::uuid, $3::uuid, $4::uuid,
                      $5, 'sql_injection', $6::public.severity, $7::public.confidence,
                      $8::public.finding_status, '/api/items', 'GET', 'q', $9,
                      case when $10 then now() else null end
                    )
                    returning id
                    """,
                    integration_user["workspace_id"],
                    domain_id,
                    first_scan,
                    last_scan,
                    fp,
                    severity,
                    confidence,
                    status,
                    title,
                    verified,
                )
            )

        async def seed_scan_finding(
            *,
            scan_id: str,
            finding_id: str,
            fp: str,
            severity: str,
            confidence: str,
            status_at_scan: str,
            title: str,
        ) -> None:
            await conn.execute(
                """
                insert into public.scan_findings (
                  workspace_id, domain_id, scan_id, finding_id,
                  fingerprint, vuln_type, severity, confidence, finding_status,
                  endpoint_path, http_method, parameter, title
                )
                values (
                  $1::uuid, $2::uuid, $3::uuid, $4::uuid,
                  $5, 'sql_injection', $6::public.severity, $7::public.confidence,
                  $8::public.finding_status, '/api/items', 'GET', 'q', $9
                )
                """,
                integration_user["workspace_id"],
                domain_id,
                scan_id,
                finding_id,
                fp,
                severity,
                confidence,
                status_at_scan,
                title,
            )

        f_persist = await seed_finding(
            fp=f"fp-persist-{suffix}",
            severity="high",
            confidence="confirmed",
            status="open",
            first_scan=scan1_id,
            last_scan=scan2_id,
            title="Persistent SQLi",
        )
        f_fixed = await seed_finding(
            fp=f"fp-fixed-{suffix}",
            severity="critical",
            confidence="confirmed",
            status="verified_fixed",
            first_scan=scan1_id,
            last_scan=scan1_id,
            title="Verified Fixed SQLi",
            verified=True,
        )
        f_not_obs = await seed_finding(
            fp=f"fp-notobs-{suffix}",
            severity="medium",
            confidence="confirmed",
            status="open",
            first_scan=scan1_id,
            last_scan=scan1_id,
            title="Not Observed Open Finding",
        )
        f_new = await seed_finding(
            fp=f"fp-new-{suffix}",
            severity="low",
            confidence="suspected",
            status="open",
            first_scan=scan2_id,
            last_scan=scan2_id,
            title="New Suspected Signal",
        )
        f_reg = await seed_finding(
            fp=f"fp-reg-{suffix}",
            severity="critical",
            confidence="confirmed",
            status="regression",
            first_scan=scan1_id,
            last_scan=scan2_id,
            title="Regressed Finding",
            verified=True,
        )

        # Scan 1 observed: persist, fixed, not_obs
        await seed_scan_finding(
            scan_id=scan1_id,
            finding_id=f_persist,
            fp=f"fp-persist-{suffix}",
            severity="high",
            confidence="confirmed",
            status_at_scan="open",
            title="Persistent SQLi",
        )
        await seed_scan_finding(
            scan_id=scan1_id,
            finding_id=f_fixed,
            fp=f"fp-fixed-{suffix}",
            severity="critical",
            confidence="confirmed",
            status_at_scan="open",
            title="Verified Fixed SQLi",
        )
        await seed_scan_finding(
            scan_id=scan1_id,
            finding_id=f_not_obs,
            fp=f"fp-notobs-{suffix}",
            severity="medium",
            confidence="confirmed",
            status_at_scan="open",
            title="Not Observed Open Finding",
        )

        # Scan 2 observed: persist, new, regression
        await seed_scan_finding(
            scan_id=scan2_id,
            finding_id=f_persist,
            fp=f"fp-persist-{suffix}",
            severity="high",
            confidence="confirmed",
            status_at_scan="open",
            title="Persistent SQLi",
        )
        await seed_scan_finding(
            scan_id=scan2_id,
            finding_id=f_new,
            fp=f"fp-new-{suffix}",
            severity="low",
            confidence="suspected",
            status_at_scan="open",
            title="New Suspected Signal",
        )
        await seed_scan_finding(
            scan_id=scan2_id,
            finding_id=f_reg,
            fp=f"fp-reg-{suffix}",
            severity="critical",
            confidence="confirmed",
            status_at_scan="regression",
            title="Regressed Finding",
        )

    # 1. Cross-tenant isolation: other tenant gets 404 on diff & retest
    assert (
        await integration_client.get(f"/api/v1/scans/{scan2_id}/diff", headers=other_headers)
    ).status_code == 404
    assert (
        await integration_client.post(f"/api/v1/scans/{scan2_id}/retest", headers=other_headers)
    ).status_code == 404

    # 2. Cross-domain baseline rejection (422) and self-comparison rejection (422)
    assert (
        await integration_client.get(
            f"/api/v1/scans/{scan2_id}/diff?base_scan_id={other_dom_scan_id}",
            headers=headers,
        )
    ).status_code == 422
    assert (
        await integration_client.get(
            f"/api/v1/scans/{scan2_id}/diff?base_scan_id={scan2_id}",
            headers=headers,
        )
    ).status_code == 422

    # 3. Deterministic scan diff for scan2
    diff_resp = await integration_client.get(f"/api/v1/scans/{scan2_id}/diff", headers=headers)
    assert diff_resp.status_code == 200, diff_resp.text
    diff = diff_resp.json()
    assert diff["comparison_ready"] is True
    assert diff["has_baseline"] is True
    assert diff["baseline_scan"]["id"] == scan1_id
    assert diff["summary"] == {
        "new_count": 1,
        "persistent_count": 1,
        "verified_fixed_count": 1,
        "regression_count": 1,
        "not_observed_count": 1,
        "confirmed_new_count": 0,
        "suspected_new_count": 1,
    }
    assert diff["new"][0]["fingerprint"] == f"fp-new-{suffix}"
    assert diff["persistent"][0]["fingerprint"] == f"fp-persist-{suffix}"
    assert diff["verified_fixed"][0]["fingerprint"] == f"fp-fixed-{suffix}"
    assert diff["regression"][0]["fingerprint"] == f"fp-reg-{suffix}"
    assert diff["not_observed"][0]["fingerprint"] == f"fp-notobs-{suffix}"


async def test_retest_enforces_idempotency_gates_and_no_deep_on_production(
    integration_client: AsyncClient,
    integration_app: object,
    integration_user: dict[str, str],
) -> None:
    headers = _auth(integration_user["token"])
    suffix = uuid.uuid4().hex[:8]
    pool = integration_app.state.pool  # type: ignore[attr-defined]

    async with pool.acquire() as conn:
        prod_domain_id = str(
            await conn.fetchval(
                """
                insert into public.domains (
                  workspace_id, name, environment, verification_status, verified_at,
                  consent_version, consent_at
                )
                values ($1::uuid, $2, 'production', 'verified', now(), '2026-11-v1', now())
                returning id
                """,
                integration_user["workspace_id"],
                f"retest-prod-{suffix}.example.com",
            )
        )
        prod_scan_id = str(
            await conn.fetchval(
                """
                insert into public.scans (
                  workspace_id, domain_id, mode, policy_mode, environment, status,
                  created_at, finished_at
                )
                values (
                  $1::uuid, $2::uuid, 'black_box', 'safe', 'production', 'completed',
                  now() - interval '10 minutes', now() - interval '9 minutes'
                )
                returning id
                """,
                integration_user["workspace_id"],
                prod_domain_id,
            )
        )

    # 1. Production Deep Mode MUST be rejected even on retest
    deep_reject = await integration_client.post(
        f"/api/v1/scans/{prod_scan_id}/retest",
        headers=headers,
        json={"policy_mode": "deep"},
    )
    assert deep_reject.status_code == 422
    assert deep_reject.json()["error"]["code"] == "MODE_NOT_ALLOWED"

    # 2. If domain loses consent or verification, retest MUST reject
    async with pool.acquire() as conn:
        await conn.execute(
            "update public.domains set consent_at = null where id = $1::uuid",
            prod_domain_id,
        )
    no_consent = await integration_client.post(
        f"/api/v1/scans/{prod_scan_id}/retest",
        headers=headers,
    )
    assert no_consent.status_code == 422
    assert no_consent.json()["error"]["code"] == "CONSENT_REQUIRED"

    async with pool.acquire() as conn:
        await conn.execute(
            """
            update public.domains
            set consent_at = now(), verification_status = 'pending', verified_at = null
            where id = $1::uuid
            """,
            prod_domain_id,
        )
    no_verify = await integration_client.post(
        f"/api/v1/scans/{prod_scan_id}/retest",
        headers=headers,
    )
    assert no_verify.status_code == 422
    assert no_verify.json()["error"]["code"] == "DOMAIN_NOT_VERIFIED"

    async with pool.acquire() as conn:
        await conn.execute(
            """
            update public.domains
            set verification_status = 'verified', verified_at = now()
            where id = $1::uuid
            """,
            prod_domain_id,
        )

    # 3. Retest succeeds with Safe Mode + parent_scan_id + Idempotency-Key
    retest_resp = await integration_client.post(
        f"/api/v1/scans/{prod_scan_id}/retest",
        headers={**headers, "Idempotency-Key": f"retest-{suffix}"},
    )
    assert retest_resp.status_code == 201, retest_resp.text
    retest_data = retest_resp.json()
    assert retest_data["parent_scan_id"] == prod_scan_id
    assert retest_data["policy_mode"] == "safe"
    assert retest_data["quota"]["used"] == 1

    # Replay returns 200 without charging extra quota
    replay = await integration_client.post(
        f"/api/v1/scans/{prod_scan_id}/retest",
        headers={**headers, "Idempotency-Key": f"retest-{suffix}"},
    )
    assert replay.status_code == 200
    assert replay.json()["scan_id"] == retest_data["scan_id"]
    assert replay.json()["quota"]["used"] == 1

    # Clean up queued scan so subsequent suites have no active scan
    await integration_client.delete(f"/api/v1/domains/{prod_domain_id}", headers=headers)


async def test_sarif_and_pdf_report_endpoints_enforce_tenant_isolation_and_state(
    integration_client: AsyncClient,
    integration_app: object,
    integration_user: dict[str, str],
) -> None:
    headers = _auth(integration_user["token"])
    other = await _create_second_user(integration_app)
    other_headers = _auth(other["token"])
    suffix = uuid.uuid4().hex[:8]
    pool = integration_app.state.pool  # type: ignore[attr-defined]

    async with pool.acquire() as conn:
        domain_id = str(
            await conn.fetchval(
                """
                insert into public.domains (
                  workspace_id, name, environment, verification_status, verified_at,
                  consent_version, consent_at
                )
                values ($1::uuid, $2, 'staging', 'verified', now(), '2026-11-v1', now())
                returning id
                """,
                integration_user["workspace_id"],
                f"reports-{suffix}.example.com",
            )
        )
        queued_scan_id = str(
            await conn.fetchval(
                """
                insert into public.scans (
                  workspace_id, domain_id, mode, policy_mode, environment, status
                )
                values ($1::uuid, $2::uuid, 'black_box', 'safe', 'staging', 'queued')
                returning id
                """,
                integration_user["workspace_id"],
                domain_id,
            )
        )
        completed_scan_id = str(
            await conn.fetchval(
                """
                insert into public.scans (
                  workspace_id, domain_id, mode, policy_mode, environment, status,
                  coverage, finished_at
                )
                values (
                  $1::uuid, $2::uuid, 'black_box', 'deep', 'staging', 'partial',
                  $3::jsonb, now()
                )
                returning id
                """,
                integration_user["workspace_id"],
                domain_id,
                json.dumps(
                    {
                        "target": f"reports-{suffix}.example.com",
                        "mode": "deep",
                        "environment": "staging",
                        "request_budget": 600,
                        "requests_used": 42,
                        "endpoints_discovered": 2,
                        "endpoints_scanned": 1,
                        "endpoints_skipped": 1,
                        "endpoints_capped": 0,
                        "endpoints_failed": 0,
                        "capped": False,
                        "reachable": True,
                        "skipped_by_reason": {"auth_required": 1},
                        "refusals_by_reason": {},
                        "entries": [
                            {
                                "method": "GET",
                                "path": "/api/items",
                                "source": "openapi",
                                "outcome": "scanned",
                                "status_code": 200,
                                "tests_run": 8,
                                "findings": 1,
                            },
                            {
                                "method": "GET",
                                "path": "/admin",
                                "source": "crawl",
                                "outcome": "skipped",
                                "reason": "auth_required",
                                "status_code": 401,
                                "tests_run": 0,
                                "findings": 0,
                            },
                        ],
                    }
                ),
            )
        )
        finding_id = str(
            await conn.fetchval(
                """
                insert into public.findings (
                  workspace_id, domain_id, first_seen_scan_id, last_seen_scan_id,
                  fingerprint, vuln_type, severity, confidence, status,
                  endpoint_path, http_method, parameter, title, description, evidence
                )
                values (
                  $1::uuid, $2::uuid, $3::uuid, $3::uuid,
                  $4, 'sql_injection', 'critical', 'confirmed', 'open',
                  '/api/items', 'GET', 'q', 'SQL Injection on /api/items',
                  'Error-based SQLi verified.',
                  '{"error_signature": "sqlite3.OperationalError"}'::jsonb
                )
                returning id
                """,
                integration_user["workspace_id"],
                domain_id,
                completed_scan_id,
                f"fp-rep-{suffix}",
            )
        )
        await conn.execute(
            """
            insert into public.scan_findings (
              workspace_id, domain_id, scan_id, finding_id,
              fingerprint, vuln_type, severity, confidence, finding_status,
              endpoint_path, http_method, parameter, title, description, evidence
            )
            values (
              $1::uuid, $2::uuid, $3::uuid, $4::uuid,
              $5, 'sql_injection', 'critical', 'confirmed', 'open',
              '/api/items', 'GET', 'q', 'SQL Injection on /api/items',
              'Error-based SQLi verified.',
              '{"error_signature": "sqlite3.OperationalError"}'::jsonb
            )
            """,
            integration_user["workspace_id"],
            domain_id,
            completed_scan_id,
            finding_id,
            f"fp-rep-{suffix}",
        )

    try:
        # Cross-tenant isolation: 404 for both SARIF and PDF
        assert (
            await integration_client.get(
                f"/api/v1/scans/{completed_scan_id}/report/sarif", headers=other_headers
            )
        ).status_code == 404
        assert (
            await integration_client.get(
                f"/api/v1/scans/{completed_scan_id}/report/pdf", headers=other_headers
            )
        ).status_code == 404

        # Queued scan rejected with 409 SCAN_NOT_FINISHED
        queued_resp = await integration_client.get(
            f"/api/v1/scans/{queued_scan_id}/report/pdf", headers=headers
        )
        assert queued_resp.status_code == 409
        assert queued_resp.json()["error"]["code"] == "SCAN_NOT_FINISHED"

        # Valid SARIF export
        sarif_resp = await integration_client.get(
            f"/api/v1/scans/{completed_scan_id}/report/sarif", headers=headers
        )
        assert sarif_resp.status_code == 200
        assert sarif_resp.headers["content-type"].startswith("application/sarif+json")
        assert sarif_resp.headers["cache-control"] == "no-store"
        assert sarif_resp.headers["x-content-type-options"] == "nosniff"
        assert sarif_resp.headers["content-disposition"].endswith('.sarif.json"')
        sarif_json = sarif_resp.json()
        schema = json.loads(_SARIF_SCHEMA_PATH.read_text(encoding="utf-8"))
        jsonschema.validate(instance=sarif_json, schema=schema)
        assert (
            sarif_json["runs"][0]["results"][0]["partialFingerprints"]["mirsad/v1"]
            == f"fp-rep-{suffix}"
        )

        # Valid PDF export
        pdf_resp = await integration_client.get(
            f"/api/v1/scans/{completed_scan_id}/report/pdf", headers=headers
        )
        assert pdf_resp.status_code == 200
        assert pdf_resp.headers["content-type"].startswith("application/pdf")
        assert pdf_resp.headers["cache-control"] == "no-store"
        assert pdf_resp.headers["x-content-type-options"] == "nosniff"
        assert pdf_resp.headers["content-disposition"].endswith('.pdf"')
        assert pdf_resp.content.startswith(b"%PDF-")

        reader = pypdf.PdfReader(io.BytesIO(pdf_resp.content))
        pdf_text = "\n".join((p.extract_text() or "") for p in reader.pages)
        assert f"reports-{suffix}.example.com" in pdf_text
        assert "auth_required" in pdf_text
        assert "SQL Injection on /api/items" in pdf_text
    finally:
        await integration_client.delete(f"/api/v1/domains/{domain_id}", headers=headers)
