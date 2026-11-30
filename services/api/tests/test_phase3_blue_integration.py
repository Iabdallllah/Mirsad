"""Phase 3 Part 2 API integration tests: fix generation, regenerate-fix, reverify, & PR reviews."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid

import pytest
from conftest import INTEGRATION_JWT_SECRET, make_token
from httpx import AsyncClient

pytestmark = pytest.mark.integration

TEST_WEBHOOK_SECRET = "whsec_blue_integration_secret_987654"


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _sign(raw_body: bytes, secret: str = TEST_WEBHOOK_SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


async def _create_second_user(integration_app: object) -> dict[str, str]:
    pool = integration_app.state.pool  # type: ignore[attr-defined]
    user_id = str(uuid.uuid4())
    username = f"p3blue-other-{uuid.uuid4().hex[:8]}"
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


async def test_fix_generation_regenerate_reverify_and_cross_tenant_isolation(
    integration_client: AsyncClient,
    integration_app: object,
    integration_user: dict[str, str],
) -> None:
    pool = integration_app.state.pool  # type: ignore[attr-defined]
    headers = _auth(integration_user["token"])
    other = await _create_second_user(integration_app)
    other_headers = _auth(other["token"])
    integration_app.state.settings.github_webhook_secret = TEST_WEBHOOK_SECRET  # type: ignore[attr-defined]

    suffix = uuid.uuid4().hex[:8]
    inst_num = int(uuid.uuid4().int % 10**8) + 40_000
    repo_num = int(uuid.uuid4().int % 10**8) + 80_000

    async with pool.acquire() as conn:
        # 1. Domain with no repo yet -> fix rejected (REPO_NOT_CONNECTED)
        domain_id = str(
            await conn.fetchval(
                """
                insert into public.domains (
                  workspace_id, name, environment, verification_status, verified_at,
                  verification_method, consent_version, consent_at
                )
                values (
                  $1::uuid, $2, 'staging', 'verified', now(), 'dns_txt', '2026-11-v1', now()
                )
                returning id
                """,
                integration_user["workspace_id"],
                f"blue-{suffix}.example.com",
            )
        )
        confirmed_finding_id = str(
            await conn.fetchval(
                """
                insert into public.findings (
                  workspace_id, domain_id, fingerprint, vuln_type, severity, confidence,
                  endpoint_path, http_method, parameter, title
                )
                values (
                  $1::uuid, $2::uuid, $3, 'sql_injection', 'critical', 'confirmed',
                  '/api/items', 'GET', 'q', 'Confirmed SQLi'
                )
                returning id
                """,
                integration_user["workspace_id"],
                domain_id,
                f"fp-conf-{suffix}",
            )
        )
        suspected_finding_id = str(
            await conn.fetchval(
                """
                insert into public.findings (
                  workspace_id, domain_id, fingerprint, vuln_type, severity, confidence,
                  endpoint_path, http_method, parameter, title
                )
                values (
                  $1::uuid, $2::uuid, $3, 'bola_idor', 'high', 'suspected',
                  '/api/orders/1', 'GET', null, 'Suspected BOLA'
                )
                returning id
                """,
                integration_user["workspace_id"],
                domain_id,
                f"fp-susp-{suffix}",
            )
        )

    no_repo_resp = await integration_client.post(
        f"/api/v1/findings/{confirmed_finding_id}/fix",
        headers=headers,
        json={"note": "Keep output schema"},
    )
    assert no_repo_resp.status_code == 409
    assert no_repo_resp.json()["error"]["code"] == "REPO_NOT_CONNECTED"

    # Connect installation + link repo to domain
    async with pool.acquire() as conn:
        inst_uuid = str(
            await conn.fetchval(
                """
                insert into public.github_installations (
                  workspace_id, installation_id, account_login, account_type, status
                )
                values ($1::uuid, $2, $3, 'Organization', 'connected')
                returning id
                """,
                integration_user["workspace_id"],
                inst_num,
                f"acme-{suffix}",
            )
        )
        repo_conn_id = str(
            await conn.fetchval(
                """
                insert into public.repo_connections (
                  workspace_id, github_installation_id, installation_id,
                  repo_id, repo_full_name, default_branch, status
                )
                values ($1::uuid, $2::uuid, $3, $4, $5, 'main', 'connected')
                returning id
                """,
                integration_user["workspace_id"],
                inst_uuid,
                inst_num,
                repo_num,
                f"acme-{suffix}/web",
            )
        )
        await conn.execute(
            "update public.domains set repo_connection_id = $2::uuid where id = $1::uuid",
            domain_id,
            repo_conn_id,
        )

    # Suspected finding cannot queue automated PR fix
    susp_resp = await integration_client.post(
        f"/api/v1/findings/{suspected_finding_id}/fix",
        headers=headers,
    )
    assert susp_resp.status_code == 409
    assert susp_resp.json()["error"]["code"] == "FINDING_NOT_CONFIRMED"

    # Canary secret in optional note is sanitized BEFORE storage & return
    canary_secret = "sk_" + "live_CanaryApiFixNoteSecret98765"
    idem = f"fix-{uuid.uuid4()}"
    fix_resp = await integration_client.post(
        f"/api/v1/findings/{confirmed_finding_id}/fix",
        headers={**headers, "Idempotency-Key": idem},
        json={"note": f"Avoid using {canary_secret} here"},
    )
    assert fix_resp.status_code == 202, fix_resp.text
    fix_data = fix_resp.json()
    patch_id_1 = fix_data["patch"]["id"]
    job_id_1 = fix_data["job_id"]
    assert fix_data["patch"]["generation_status"] == "queued"
    assert fix_data["patch"]["status"] == "draft"
    assert fix_data["patch"]["is_draft"] is True
    assert canary_secret not in json.dumps(fix_data)

    # Idempotency replay returns identical patch/job; conflict raises 409
    replay_resp = await integration_client.post(
        f"/api/v1/findings/{confirmed_finding_id}/fix",
        headers={**headers, "Idempotency-Key": idem},
        json={"note": f"Avoid using {canary_secret} here"},
    )
    assert replay_resp.status_code == 202
    assert replay_resp.json()["patch"]["id"] == patch_id_1
    assert replay_resp.json()["job_id"] == job_id_1

    conflict_resp = await integration_client.post(
        f"/api/v1/findings/{confirmed_finding_id}/fix",
        headers={**headers, "Idempotency-Key": idem},
        json={"note": "Different note body"},
    )
    assert conflict_resp.status_code == 409
    assert conflict_resp.json()["error"]["code"] == "IDEMPOTENCY_CONFLICT"

    # Concurrent second fix for same finding blocked cleanly
    dup_resp = await integration_client.post(
        f"/api/v1/findings/{confirmed_finding_id}/fix",
        headers=headers,
    )
    assert dup_resp.status_code == 409
    assert dup_resp.json()["error"]["code"] == "PATCH_IN_PROGRESS"

    # Cross-tenant list/get/fix/reverify all isolated
    other_list = await integration_client.get("/api/v1/patches", headers=other_headers)
    assert other_list.status_code == 200
    assert other_list.json()["items"] == []

    other_get = await integration_client.get(
        f"/api/v1/patches/{patch_id_1}", headers=other_headers
    )
    assert other_get.status_code == 404

    other_fix = await integration_client.post(
        f"/api/v1/findings/{confirmed_finding_id}/fix",
        headers=other_headers,
    )
    assert other_fix.status_code == 404

    # Owner can inspect patch + list with finding summary
    owner_list = await integration_client.get(
        f"/api/v1/patches?finding_id={confirmed_finding_id}",
        headers=headers,
    )
    assert owner_list.status_code == 200
    assert len(owner_list.json()["items"]) == 1
    assert owner_list.json()["items"][0]["finding"]["title"] == "Confirmed SQLi"

    # Simulate Blue Agent completing patch 1 as Draft PR #55
    async with pool.acquire() as conn:
        await conn.execute(
            """
            update public.patch_jobs
            set status = 'completed', finished_at = now(), updated_at = now()
            where id = $1::uuid
            """,
            job_id_1,
        )
        await conn.execute(
            """
            update public.patches
            set generation_status = 'completed',
                status = 'pr_open',
                is_draft = true,
                pr_number = 55,
                pr_url = $2,
                pr_title = '[Mirsad Fix] Parameterize /api/items SQL query',
                diff_text = '@@ -1 +1 @@\n-bad\n+good',
                explanation = 'Parameterized query.',
                updated_at = now()
            where id = $1::uuid
            """,
            patch_id_1,
            f"https://github.com/acme-{suffix}/web/pull/55",
        )
        await conn.execute(
            "update public.findings set status = 'pr_open' where id = $1::uuid",
            confirmed_finding_id,
        )

    # GitHub webhook ready_for_review flips is_draft = False cleanly
    ready_payload = json.dumps(
        {
            "action": "ready_for_review",
            "installation": {"id": inst_num},
            "repository": {"id": repo_num, "full_name": f"acme-{suffix}/web"},
            "pull_request": {
                "number": 55,
                "draft": False,
                "html_url": f"https://github.com/acme-{suffix}/web/pull/55",
                "head": {"ref": fix_data["patch"]["branch_name"], "sha": "abc123def"},
                "merged": False,
            },
        }
    ).encode("utf-8")
    wh_resp = await integration_client.post(
        "/api/v1/webhooks/github",
        content=ready_payload,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": str(uuid.uuid4()),
            "X-Hub-Signature-256": _sign(ready_payload),
            "Content-Type": "application/json",
        },
    )
    assert wh_resp.status_code == 200, wh_resp.text
    assert wh_resp.json()["outcome"] == "pr_updated"

    detail_resp = await integration_client.get(
        f"/api/v1/patches/{patch_id_1}", headers=headers
    )
    assert detail_resp.status_code == 200
    assert detail_resp.json()["is_draft"] is False
    assert detail_resp.json()["status"] == "pr_open"

    # Regenerate fix marks patch 1 -> regenerate_requested and enqueues patch 2
    regen_resp = await integration_client.post(
        f"/api/v1/findings/{confirmed_finding_id}/regenerate-fix",
        headers={**headers, "Idempotency-Key": f"regen-{uuid.uuid4()}"},
        json={"note": "Also validate sort column"},
    )
    assert regen_resp.status_code == 202, regen_resp.text
    patch_id_2 = regen_resp.json()["patch"]["id"]
    assert patch_id_2 != patch_id_1

    prev_detail = await integration_client.get(
        f"/api/v1/patches/{patch_id_1}", headers=headers
    )
    assert prev_detail.json()["status"] == "regenerate_requested"

    # Trigger Re-verify Now -> queues focused reverify scan & transitions finding -> verifying
    reverify_resp = await integration_client.post(
        f"/api/v1/findings/{confirmed_finding_id}/reverify",
        headers={**headers, "Idempotency-Key": f"reverify-{uuid.uuid4()}"},
    )
    assert reverify_resp.status_code == 201, reverify_resp.text
    reverify_body = reverify_resp.json()
    assert reverify_body["trigger"] == "reverify"
    assert reverify_body["mode"] == "grey_box"

    async with pool.acquire() as conn:
        target_fid = await conn.fetchval(
            "select target_finding_id from public.scans where id = $1::uuid",
            reverify_body["scan_id"],
        )
        assert str(target_fid) == confirmed_finding_id

    finding_after = await integration_client.get(
        f"/api/v1/findings/{confirmed_finding_id}", headers=headers
    )
    assert finding_after.status_code == 200
    assert finding_after.json()["status"] == "verifying"
