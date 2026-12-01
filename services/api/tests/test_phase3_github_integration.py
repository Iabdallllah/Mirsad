"""Phase 3 Part 1 integration tests: GitHub App, repo linking, webhooks, & canaries."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import uuid
from urllib.parse import parse_qs, urlparse

import pytest
from conftest import INTEGRATION_JWT_SECRET, make_token
from httpx import AsyncClient

from app.errors import ApiError
from app.github import GitHubInstallationInfo, GitHubRepositoryInfo
from app.logging import JsonSanitizingFormatter

pytestmark = pytest.mark.integration

TEST_WEBHOOK_SECRET = "whsec_integration_test_secret_9a8b7c6d5e4f"


class _StubGitHubClient:
    def __init__(
        self,
        installations: dict[int, GitHubInstallationInfo],
        repos: dict[int, list[GitHubRepositoryInfo]],
        user_installations: dict[str, list[int]] | None = None,
    ) -> None:
        self._installations = installations
        self._repos = repos
        self._user_installations = user_installations or {}
        self.deleted_installations: list[int] = []

    async def get_installation(self, installation_id: int) -> GitHubInstallationInfo:
        inst = self._installations.get(installation_id)
        if inst is None:
            raise ApiError(404, "GITHUB_INSTALLATION_NOT_FOUND", "GitHub installation not found.")
        return inst

    async def list_installation_repositories(
        self, installation_id: int
    ) -> list[GitHubRepositoryInfo]:
        return list(self._repos.get(installation_id, []))

    async def list_user_installations(self, oauth_code: str) -> list[int]:
        return list(self._user_installations.get(oauth_code, []))

    async def delete_installation(self, installation_id: int) -> None:
        self.deleted_installations.append(installation_id)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _sign(raw_body: bytes, secret: str = TEST_WEBHOOK_SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


async def _create_second_user(integration_app: object) -> dict[str, str]:
    pool = integration_app.state.pool  # type: ignore[attr-defined]
    user_id = str(uuid.uuid4())
    username = f"p3-other-{uuid.uuid4().hex[:8]}"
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
        "username": username,
        "workspace_id": str(workspace_id),
        "token": make_token(user_id, INTEGRATION_JWT_SECRET),
    }


async def test_workspace_rename_and_github_installation_repo_linking_flow(
    integration_client: AsyncClient,
    integration_app: object,
    integration_user: dict[str, str],
) -> None:
    headers = _auth(integration_user["token"])
    other = await _create_second_user(integration_app)
    other_headers = _auth(other["token"])

    # 1. Workspace rename + blank rejection
    rename_resp = await integration_client.patch(
        "/api/v1/workspace",
        headers=headers,
        json={"name": "Acme Security Team"},
    )
    assert rename_resp.status_code == 200, rename_resp.text
    assert rename_resp.json()["name"] == "Acme Security Team"

    blank_rename = await integration_client.patch(
        "/api/v1/workspace",
        headers=headers,
        json={"name": "   "},
    )
    assert blank_rename.status_code == 422

    # 2. Configure stub GitHub App client (100% offline)
    inst_id = int(uuid.uuid4().int % 10**8) + 10_000
    repo_id_1 = int(uuid.uuid4().int % 10**8) + 20_000
    repo_id_2 = repo_id_1 + 1
    stub = _StubGitHubClient(
        installations={
            inst_id: GitHubInstallationInfo(
                installation_id=inst_id,
                account_id=501,
                account_login="acme-org",
                account_type="Organization",
                repository_selection="selected",
                permissions={"contents": "write", "pull_requests": "write", "metadata": "read"},
                events=["push", "pull_request", "deployment_status", "check_suite", "installation"],
            )
        },
        repos={
            inst_id: [
                GitHubRepositoryInfo(
                    repo_id=repo_id_1,
                    repo_full_name="acme-org/api",
                    default_branch="main",
                    is_private=True,
                ),
                GitHubRepositoryInfo(
                    repo_id=repo_id_2,
                    repo_full_name="acme-org/web",
                    default_branch="main",
                    is_private=False,
                ),
            ]
        },
    )
    integration_app.state.github_client = stub  # type: ignore[attr-defined]
    integration_app.state.settings.github_app_slug = "mirsad-test-app"  # type: ignore[attr-defined]
    integration_app.state.settings.github_webhook_secret = TEST_WEBHOOK_SECRET  # type: ignore[attr-defined]

    # 3. Signed install URL + state validation
    url_resp = await integration_client.get("/api/v1/github/install-url", headers=headers)
    assert url_resp.status_code == 200, url_resp.text
    url_data = url_resp.json()
    assert url_data["configured"] is True
    assert (
        "https://github.com/apps/mirsad-test-app/installations/new?state="
        in url_data["install_url"]
    )
    state_token = parse_qs(urlparse(url_data["install_url"]).query)["state"][0]

    # Cross-tenant state rejection (other user cannot replay user A's state)
    cross_state = await integration_client.post(
        "/api/v1/github/installations",
        headers=other_headers,
        json={"installation_id": inst_id, "state": state_token},
    )
    assert cross_state.status_code == 403

    # Organization installation without state/code fails ownership check
    no_state = await integration_client.post(
        "/api/v1/github/installations",
        headers=headers,
        json={"installation_id": inst_id},
    )
    assert no_state.status_code == 403
    assert no_state.json()["error"]["code"] == "INSTALLATION_OWNERSHIP_UNVERIFIED"

    # Valid state connects installation and syncs repositories
    connect_resp = await integration_client.post(
        "/api/v1/github/installations",
        headers=headers,
        json={"installation_id": inst_id, "state": state_token, "setup_action": "install"},
    )
    assert connect_resp.status_code == 201, connect_resp.text
    inst_out = connect_resp.json()
    assert inst_out["installation_id"] == inst_id
    assert inst_out["account_login"] == "acme-org"
    assert inst_out["connected_repos_count"] == 2
    assert len(inst_out["repos"]) == 2
    inst_record_id = inst_out["id"]
    repo_conn_id = inst_out["repos"][0]["id"]

    # Another workspace cannot claim the same installation_id even with its own state
    other_url = await integration_client.get("/api/v1/github/install-url", headers=other_headers)
    other_state = parse_qs(urlparse(other_url.json()["install_url"]).query)["state"][0]
    hijack_resp = await integration_client.post(
        "/api/v1/github/installations",
        headers=other_headers,
        json={"installation_id": inst_id, "state": other_state},
    )
    assert hijack_resp.status_code == 409
    assert hijack_resp.json()["error"]["code"] == "INSTALLATION_ALREADY_LINKED"

    # Cross-tenant cannot list/sync/delete workspace A's installation
    assert (
        await integration_client.post(
            f"/api/v1/github/installations/{inst_record_id}/sync", headers=other_headers
        )
    ).status_code == 404
    # Even when GitHub App credentials are unconfigured, authorization runs first -> 404 (not 503)
    integration_app.state.github_client = None  # type: ignore[attr-defined]
    try:
        assert (
            await integration_client.post(
                f"/api/v1/github/installations/{inst_record_id}/sync", headers=other_headers
            )
        ).status_code == 404
    finally:
        integration_app.state.github_client = stub  # type: ignore[attr-defined]
    assert (
        await integration_client.delete(
            f"/api/v1/github/installations/{inst_record_id}", headers=other_headers
        )
    ).status_code == 404
    other_repos = await integration_client.get("/api/v1/repos", headers=other_headers)
    assert other_repos.json()["items"] == []

    # 4. Create domain: unverified domain cannot link repo
    dom_name = f"gh-{uuid.uuid4().hex[:8]}.example.com"
    dom_resp = await integration_client.post(
        "/api/v1/domains",
        headers=headers,
        json={"name": dom_name, "environment": "staging"},
    )
    assert dom_resp.status_code == 201
    domain_id = dom_resp.json()["id"]

    unverified_link = await integration_client.post(
        f"/api/v1/domains/{domain_id}/repo",
        headers=headers,
        json={"repo_connection_id": repo_conn_id},
    )
    assert unverified_link.status_code == 422
    assert unverified_link.json()["error"]["code"] == "DOMAIN_NOT_VERIFIED"

    # Verify + consent domain in DB (deterministic local harness)
    pool = integration_app.state.pool  # type: ignore[attr-defined]
    async with pool.acquire() as conn:
        await conn.execute(
            """
            update public.domains
            set verification_status = 'verified', verified_at = now(),
                verification_method = 'dns_txt', consent_version = '2026-11-v1',
                consent_at = now()
            where id = $1::uuid
            """,
            domain_id,
        )

    # Other tenant cannot link their domain to tenant A's repo_connection_id
    other_dom_resp = await integration_client.post(
        "/api/v1/domains",
        headers=other_headers,
        json={"name": f"other-{uuid.uuid4().hex[:8]}.example.com", "environment": "staging"},
    )
    other_domain_id = other_dom_resp.json()["id"]
    async with pool.acquire() as conn:
        await conn.execute(
            """
            update public.domains
            set verification_status = 'verified', verified_at = now(),
                verification_method = 'dns_txt'
            where id = $1::uuid
            """,
            other_domain_id,
        )
    cross_link = await integration_client.post(
        f"/api/v1/domains/{other_domain_id}/repo",
        headers=other_headers,
        json={"repo_connection_id": repo_conn_id},
    )
    assert cross_link.status_code == 404

    # Verified domain links successfully
    link_resp = await integration_client.post(
        f"/api/v1/domains/{domain_id}/repo",
        headers=headers,
        json={"repo_connection_id": repo_conn_id},
    )
    assert link_resp.status_code == 200, link_resp.text
    linked_dom = link_resp.json()
    assert linked_dom["repo_connection"]["id"] == repo_conn_id
    assert linked_dom["repo_connection"]["repo_full_name"] == "acme-org/api"
    assert linked_dom["repo_connection"]["status"] == "connected"

    # Sync with repo_id_2 removed marks repo_id_2 disconnected
    stub._repos[inst_id] = [stub._repos[inst_id][0]]
    sync_resp = await integration_client.post(
        f"/api/v1/github/installations/{inst_record_id}/sync", headers=headers
    )
    assert sync_resp.status_code == 200
    assert sync_resp.json()["connected_repos_count"] == 1

    # Unlink repo from domain -> grey_box scan fails 422 REPO_NOT_CONNECTED
    unlink_resp = await integration_client.delete(
        f"/api/v1/domains/{domain_id}/repo", headers=headers
    )
    assert unlink_resp.status_code == 204
    grey_blocked = await integration_client.post(
        f"/api/v1/domains/{domain_id}/scans",
        headers=headers,
        json={"trigger": "manual", "mode": "grey_box"},
    )
    assert grey_blocked.status_code == 422
    assert grey_blocked.json()["error"]["code"] == "REPO_NOT_CONNECTED"

    # Disconnect GitHub installation -> revokes via stub client and cleans up
    del_resp = await integration_client.delete(
        f"/api/v1/github/installations/{inst_record_id}", headers=headers
    )
    assert del_resp.status_code == 204
    assert inst_id in stub.deleted_installations


async def test_webhook_deduplication_push_pr_state_machine_and_canary_zero_leak(
    integration_client: AsyncClient,
    integration_app: object,
    integration_user: dict[str, str],
) -> None:
    headers = _auth(integration_user["token"])
    workspace_id = integration_user["workspace_id"]
    integration_app.state.settings.github_webhook_secret = TEST_WEBHOOK_SECRET  # type: ignore[attr-defined]

    # Seed verified+consented domain, installation, repo_connection, finding, and patch
    inst_id = int(uuid.uuid4().int % 10**8) + 50_000
    repo_id = int(uuid.uuid4().int % 10**8) + 60_000

    dom_resp = await integration_client.post(
        "/api/v1/domains",
        headers=headers,
        json={"name": f"wh-{uuid.uuid4().hex[:8]}.example.com", "environment": "staging"},
    )
    domain_id = dom_resp.json()["id"]

    pool = integration_app.state.pool  # type: ignore[attr-defined]
    async with pool.acquire() as conn:
        await conn.execute(
            """
            update public.domains
            set verification_status = 'verified', verified_at = now(),
                verification_method = 'dns_txt', consent_version = '2026-11-v1',
                consent_at = now()
            where id = $1::uuid
            """,
            domain_id,
        )
        inst_uuid = await conn.fetchval(
            """
            insert into public.github_installations (
              workspace_id, installation_id, account_login, account_type, status
            )
            values ($1::uuid, $2, 'acme-wh', 'Organization', 'connected')
            returning id
            """,
            workspace_id,
            inst_id,
        )
        rc_uuid = await conn.fetchval(
            """
            insert into public.repo_connections (
              workspace_id, github_installation_id, installation_id, repo_id,
              repo_full_name, default_branch, status
            )
            values ($1::uuid, $2::uuid, $3, $4, 'acme-wh/app', 'main', 'connected')
            returning id
            """,
            workspace_id,
            inst_uuid,
            inst_id,
            repo_id,
        )
        await conn.execute(
            "update public.domains set repo_connection_id = $2::uuid where id = $1::uuid",
            domain_id,
            rc_uuid,
        )

    # 1. Tampered / missing webhook signatures rejected before parsing
    ping_body = json.dumps({"zen": "Keep it logically awesome."}).encode("utf-8")
    assert (
        await integration_client.post(
            "/api/v1/webhooks/github",
            content=ping_body,
            headers={"X-GitHub-Event": "ping", "X-GitHub-Delivery": f"del-{uuid.uuid4()}"},
        )
    ).status_code == 401
    assert (
        await integration_client.post(
            "/api/v1/webhooks/github",
            content=ping_body,
            headers={
                "X-GitHub-Event": "ping",
                "X-GitHub-Delivery": f"del-{uuid.uuid4()}",
                "X-Hub-Signature-256": _sign(b'{"tampered":true}'),
            },
        )
    ).status_code == 403

    # 2. Valid push on default branch queues 1 scan; replaying same delivery ID does NOT duplicate
    push_delivery_id = f"del-push-{uuid.uuid4()}"
    canary_token = "ghs_CANARYWEBHOOKTOKEN1234567890"
    canary_email = "canary.pusher.99@example.com"
    canary_priv = "-----BEGIN RSA PRIVATE KEY-----\nCANARY_KEY\n-----END RSA PRIVATE KEY-----"
    push_payload = json.dumps(
        {
            "ref": "refs/heads/main",
            "after": "abcdef1234567890",
            "installation": {"id": inst_id},
            "repository": {"id": repo_id, "full_name": "acme-wh/app", "default_branch": "main"},
            "pusher": {"email": canary_email, "token": canary_token, "key": canary_priv},
        }
    ).encode("utf-8")

    push_resp = await integration_client.post(
        "/api/v1/webhooks/github",
        content=push_payload,
        headers={
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": push_delivery_id,
            "X-Hub-Signature-256": _sign(push_payload),
        },
    )
    assert push_resp.status_code == 200, push_resp.text
    assert push_resp.json()["status"] == "processed"
    assert push_resp.json()["outcome"] == "scan_enqueued"

    # Replay exact same X-GitHub-Delivery
    replay_resp = await integration_client.post(
        "/api/v1/webhooks/github",
        content=push_payload,
        headers={
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": push_delivery_id,
            "X-Hub-Signature-256": _sign(push_payload),
        },
    )
    assert replay_resp.status_code == 200
    assert replay_resp.json()["status"] == "duplicate"
    assert replay_resp.json()["outcome"] == "duplicate_delivery_ignored"

    # Verify exactly 1 scan was queued and quota is 1/5
    async with pool.acquire() as conn:
        scan_count = await conn.fetchval(
            "select count(*) from public.scans where workspace_id = $1::uuid",
            workspace_id,
        )
        scans_used = await conn.fetchval(
            "select scans_used from public.plan_limits where workspace_id = $1::uuid",
            workspace_id,
        )
        assert scan_count == 1
        assert scans_used == 1

        # Complete the scan so subsequent deployment_status reverify can enqueue cleanly
        scan_id = await conn.fetchval(
            "select id from public.scans where workspace_id = $1::uuid limit 1",
            workspace_id,
        )
        await conn.execute(
            "update public.scans set status = 'completed', finished_at = now() where id = $1::uuid",
            scan_id,
        )
        await conn.execute(
            """
            update public.scan_jobs
            set status = 'completed', finished_at = now()
            where scan_id = $1::uuid
            """,
            scan_id,
        )

        finding_id = await conn.fetchval(
            """
            insert into public.findings (
              workspace_id, domain_id, first_seen_scan_id, last_seen_scan_id,
              fingerprint, vuln_type, severity, confidence, status, title
            )
            values (
              $1::uuid, $2::uuid, $3::uuid, $3::uuid,
              $4, 'sql_injection', 'high', 'confirmed', 'pr_open', 'SQLi'
            )
            returning id
            """,
            workspace_id,
            domain_id,
            scan_id,
            f"fp-wh-{uuid.uuid4().hex[:8]}",
        )
        patch_id = await conn.fetchval(
            """
            insert into public.patches (
              workspace_id, finding_id, scan_id, repo_connection_id,
              branch_name, pr_number, status
            )
            values ($1::uuid, $2::uuid, $3::uuid, $4::uuid, 'mirsad/fix-1', 42, 'pr_open')
            returning id
            """,
            workspace_id,
            finding_id,
            scan_id,
            rc_uuid,
        )

    # 3. PR merged webhook -> patch=merged, finding=waiting_deploy; stale PR reopen ignored
    merged_body = json.dumps(
        {
            "action": "closed",
            "installation": {"id": inst_id},
            "repository": {"id": repo_id, "full_name": "acme-wh/app"},
            "pull_request": {
                "number": 42,
                "merged": True,
                "merge_commit_sha": "deadbeef1234",
                "head": {"ref": "mirsad/fix-1", "sha": "cafe1234"},
            },
        }
    ).encode("utf-8")
    merged_resp = await integration_client.post(
        "/api/v1/webhooks/github",
        content=merged_body,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": f"del-pr-merge-{uuid.uuid4()}",
            "X-Hub-Signature-256": _sign(merged_body),
        },
    )
    assert merged_resp.status_code == 200
    assert merged_resp.json()["outcome"] == "pr_merged"

    # Out-of-order synchronize/opened after merged must be ignored by state machine
    stale_body = json.dumps(
        {
            "action": "synchronize",
            "installation": {"id": inst_id},
            "repository": {"id": repo_id, "full_name": "acme-wh/app"},
            "pull_request": {"number": 42, "merged": False, "head": {"ref": "mirsad/fix-1"}},
        }
    ).encode("utf-8")
    stale_resp = await integration_client.post(
        "/api/v1/webhooks/github",
        content=stale_body,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": f"del-pr-stale-{uuid.uuid4()}",
            "X-Hub-Signature-256": _sign(stale_body),
        },
    )
    assert stale_resp.status_code == 200
    assert stale_resp.json()["outcome"] == "stale_event_ignored"

    # 4. deployment_status success queues focused reverify scan
    deploy_body = json.dumps(
        {
            "action": "created",
            "installation": {"id": inst_id},
            "repository": {"id": repo_id, "full_name": "acme-wh/app"},
            "deployment_status": {"state": "success"},
        }
    ).encode("utf-8")
    deploy_resp = await integration_client.post(
        "/api/v1/webhooks/github",
        content=deploy_body,
        headers={
            "X-GitHub-Event": "deployment_status",
            "X-GitHub-Delivery": f"del-dep-{uuid.uuid4()}",
            "X-Hub-Signature-256": _sign(deploy_body),
        },
    )
    assert deploy_resp.status_code == 200
    assert deploy_resp.json()["outcome"] == "reverify_enqueued"

    async with pool.acquire() as conn:
        patch_status = await conn.fetchval(
            "select status::text from public.patches where id = $1::uuid", patch_id
        )
        finding_status = await conn.fetchval(
            "select status::text from public.findings where id = $1::uuid", finding_id
        )
        assert patch_status == "merged"
        assert finding_status == "verifying"

        # 5. Canary zero-leak verification across DB tables + structured logs
        db_dump = json.dumps(
            {
                "deliveries": [
                    dict(r)
                    for r in await conn.fetch(
                        """
                        select delivery_id, event, action, status, outcome
                        from public.webhook_deliveries
                        """
                    )
                ],
                "audits": [
                    dict(r)
                    for r in await conn.fetch(
                        """
                        select action, metadata::text as metadata
                        from public.audit_logs
                        where workspace_id = $1::uuid
                        """,
                        workspace_id,
                    )
                ],
                "events": [
                    dict(r)
                    for r in await conn.fetch(
                        """
                        select se.message, se.metadata::text as metadata
                        from public.scan_events se
                        join public.scans s on s.id = se.scan_id
                        where s.workspace_id = $1::uuid
                        """,
                        workspace_id,
                    )
                ],
            },
            default=str,
        )
        for secret_val in (TEST_WEBHOOK_SECRET, canary_token, canary_email, "CANARY_KEY"):
            assert secret_val not in db_dump

    # 6. installation.deleted webhook disconnects installation & repos and clears domain link
    uninstall_body = json.dumps(
        {
            "action": "deleted",
            "installation": {"id": inst_id},
        }
    ).encode("utf-8")
    uninstall_resp = await integration_client.post(
        "/api/v1/webhooks/github",
        content=uninstall_body,
        headers={
            "X-GitHub-Event": "installation",
            "X-GitHub-Delivery": f"del-uninst-{uuid.uuid4()}",
            "X-Hub-Signature-256": _sign(uninstall_body),
        },
    )
    assert uninstall_resp.status_code == 200
    assert uninstall_resp.json()["outcome"] == "installation_disconnected"

    async with pool.acquire() as conn:
        inst_status = await conn.fetchval(
            "select status from public.github_installations where id = $1::uuid", inst_uuid
        )
        rc_status = await conn.fetchval(
            "select status from public.repo_connections where id = $1::uuid", rc_uuid
        )
        dom_repo = await conn.fetchval(
            "select repo_connection_id from public.domains where id = $1::uuid", domain_id
        )
        assert inst_status == "disconnected"
        assert rc_status == "disconnected"
        assert dom_repo is None

    # Verify structured logger redacts webhook secrets & installation tokens
    fmt = JsonSanitizingFormatter()
    rec = logging.LogRecord(
        "mirsad.api",
        logging.INFO,
        __file__,
        1,
        f"webhook_secret={TEST_WEBHOOK_SECRET} token={canary_token}",
        (),
        None,
    )
    formatted = fmt.format(rec)
    assert TEST_WEBHOOK_SECRET not in formatted
    assert canary_token not in formatted


async def test_connect_github_installation_rejects_unverified_matching_username(
    integration_client: AsyncClient,
    integration_app: object,
    integration_user: dict[str, str],
) -> None:
    """FINDING-01: matching profiles.github_username must never authorize installation linking."""

    headers = _auth(integration_user["token"])
    matching_username = integration_user["username"]
    user_inst_id = int(uuid.uuid4().int % 10**8) + 70_000
    org_inst_id = user_inst_id + 1

    stub = _StubGitHubClient(
        installations={
            user_inst_id: GitHubInstallationInfo(
                installation_id=user_inst_id,
                account_id=701,
                account_login=matching_username,
                account_type="User",
                repository_selection="all",
                permissions={"contents": "write", "pull_requests": "write", "metadata": "read"},
                events=["push", "pull_request"],
            ),
            org_inst_id: GitHubInstallationInfo(
                installation_id=org_inst_id,
                account_id=702,
                account_login=matching_username.upper(),
                account_type="Organization",
                repository_selection="selected",
                permissions={"contents": "write", "pull_requests": "write", "metadata": "read"},
                events=["push", "pull_request"],
            ),
        },
        repos={user_inst_id: [], org_inst_id: []},
        user_installations={
            "valid-oauth-code": [user_inst_id],
            "other-user-oauth-code": [999_999],
        },
    )
    integration_app.state.github_client = stub  # type: ignore[attr-defined]
    integration_app.state.settings.github_app_slug = "mirsad-test-app"  # type: ignore[attr-defined]

    # Even though profiles.github_username == account_login, missing state/code MUST reject.
    for payload in (
        {"installation_id": user_inst_id},
        {"installation_id": user_inst_id, "state": "   ", "code": "   "},
        {"installation_id": org_inst_id},
    ):
        resp = await integration_client.post(
            "/api/v1/github/installations",
            headers=headers,
            json=payload,
        )
        assert resp.status_code == 403, resp.text
        assert resp.json()["error"]["code"] == "INSTALLATION_OWNERSHIP_UNVERIFIED"

    # Tampered state must be rejected with 403.
    bad_state = await integration_client.post(
        "/api/v1/github/installations",
        headers=headers,
        json={"installation_id": user_inst_id, "state": "v1.tampered.0000"},
    )
    assert bad_state.status_code == 403

    # OAuth code that does not cover the requested installation_id must be rejected with 403.
    wrong_code = await integration_client.post(
        "/api/v1/github/installations",
        headers=headers,
        json={"installation_id": user_inst_id, "code": "other-user-oauth-code"},
    )
    assert wrong_code.status_code == 403
    assert wrong_code.json()["error"]["code"] == "FORBIDDEN"

    # Verified OAuth code exchange covering the installation_id succeeds.
    ok_code = await integration_client.post(
        "/api/v1/github/installations",
        headers=headers,
        json={"installation_id": user_inst_id, "code": "valid-oauth-code"},
    )
    assert ok_code.status_code == 201, ok_code.text
    assert ok_code.json()["installation_id"] == user_inst_id
