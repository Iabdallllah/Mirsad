"""Unit tests for GitHub App JWTs, state tokens, webhook HMAC, size caps, and HTTP client."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.errors import ApiError
from app.github import (
    HttpxGitHubAppClient,
    build_github_app_jwt,
    sign_github_install_state,
    verify_github_install_state,
    verify_github_webhook_signature,
)
from app.main import create_app


def _sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _generate_rsa_pem() -> tuple[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


def test_webhook_hmac_verification_matrix() -> None:
    secret = "test-webhook-secret-value"
    body = b'{"zen":"Keep it logically awesome."}'
    valid_sig = _sign(body, secret)

    verify_github_webhook_signature(body, valid_sig, secret)
    verify_github_webhook_signature(body, valid_sig.upper().replace("SHA256=", "sha256="), secret)

    with pytest.raises(ApiError) as missing_secret:
        verify_github_webhook_signature(body, valid_sig, None)
    assert missing_secret.value.status_code == 503

    with pytest.raises(ApiError) as missing_hdr:
        verify_github_webhook_signature(body, None, secret)
    assert missing_hdr.value.status_code == 401

    with pytest.raises(ApiError) as bad_fmt:
        verify_github_webhook_signature(body, "sha1=deadbeef", secret)
    assert bad_fmt.value.status_code == 401

    with pytest.raises(ApiError) as wrong_sig:
        verify_github_webhook_signature(body, _sign(b'{"tampered":true}', secret), secret)
    assert wrong_sig.value.status_code == 403


def test_github_app_jwt_signing_and_claims() -> None:
    priv_pem, pub_pem = _generate_rsa_pem()
    escaped_env_pem = priv_pem.replace("\n", "\\n")
    token = build_github_app_jwt(app_id="123456", private_key_pem=escaped_env_pem, now_ts=2_000_000)

    decoded = jwt.decode(token, pub_pem, algorithms=["RS256"], options={"verify_exp": False})
    assert decoded["iss"] == "123456"
    assert decoded["iat"] == 2_000_000 - 60
    assert decoded["exp"] == 2_000_000 + 540


def test_github_install_state_binding_and_expiry() -> None:
    key = b"0" * 32
    state, _ = sign_github_install_state(
        workspace_id="ws-1", user_id="user-1", signing_key=key, ttl_seconds=300, now_ts=1_000
    )

    verify_github_install_state(
        state, workspace_id="ws-1", user_id="user-1", signing_key=key, now_ts=1_100
    )

    with pytest.raises(ApiError) as expired:
        verify_github_install_state(
            state, workspace_id="ws-1", user_id="user-1", signing_key=key, now_ts=1_400
        )
    assert expired.value.code == "GITHUB_STATE_EXPIRED"

    with pytest.raises(ApiError) as wrong_ws:
        verify_github_install_state(
            state, workspace_id="ws-2", user_id="user-1", signing_key=key, now_ts=1_100
        )
    assert wrong_ws.value.status_code == 403

    with pytest.raises(ApiError) as wrong_user:
        verify_github_install_state(
            state, workspace_id="ws-1", user_id="user-2", signing_key=key, now_ts=1_100
        )
    assert wrong_user.value.status_code == 403

    tampered = state[:-4] + ("abcd" if not state.endswith("abcd") else "ef01")
    with pytest.raises(ApiError) as bad_sig:
        verify_github_install_state(
            tampered, workspace_id="ws-1", user_id="user-1", signing_key=key, now_ts=1_100
        )
    assert bad_sig.value.status_code == 403


async def test_webhook_endpoint_verifies_hmac_before_json_and_enforces_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "unit-webhook-secret-999"
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", "unit-test-secret-not-a-real-value-0123456789")
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", secret)
    monkeypatch.setenv("GITHUB_WEBHOOK_MAX_BYTES", "256")

    app = create_app()
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # Invalid JSON + invalid signature MUST fail with 403 BEFORE JSON parse
            malformed = b"{not-json"
            bad_resp = await client.post(
                "/api/v1/webhooks/github",
                content=malformed,
                headers={
                    "X-GitHub-Event": "ping",
                    "X-GitHub-Delivery": "del-bad-1",
                    "X-Hub-Signature-256": _sign(b"different", secret),
                },
            )
            assert bad_resp.status_code == 403
            assert bad_resp.json()["error"]["code"] == "WEBHOOK_SIGNATURE_INVALID"

            # Valid signature + malformed JSON returns 400 BAD_REQUEST
            valid_malformed = await client.post(
                "/api/v1/webhooks/github",
                content=malformed,
                headers={
                    "X-GitHub-Event": "ping",
                    "X-GitHub-Delivery": "del-bad-2",
                    "X-Hub-Signature-256": _sign(malformed, secret),
                },
            )
            assert valid_malformed.status_code == 400

            # Missing signature returns 401
            no_sig = await client.post(
                "/api/v1/webhooks/github",
                content=b'{"zen":"ok"}',
                headers={"X-GitHub-Event": "ping", "X-GitHub-Delivery": "del-no-sig"},
            )
            assert no_sig.status_code == 401

            # Oversized payload returns 413 PAYLOAD_TOO_LARGE
            big = b'{"data":"' + (b"x" * 300) + b'"}'
            big_resp = await client.post(
                "/api/v1/webhooks/github",
                content=big,
                headers={
                    "X-GitHub-Event": "ping",
                    "X-GitHub-Delivery": "del-big",
                    "X-Hub-Signature-256": _sign(big, secret),
                },
            )
            assert big_resp.status_code == 413
            assert big_resp.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


async def test_httpx_github_app_client_mints_ephemeral_token_offline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv_pem, _ = _generate_rsa_pem()
    seen_calls: list[tuple[str, str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_calls.append((request.method, request.url.path, request.headers.get("authorization")))
        if request.url.path == "/app/installations/777":
            return httpx.Response(
                200,
                json={
                    "id": 777,
                    "repository_selection": "selected",
                    "account": {"id": 99, "login": "acme-sec", "type": "Organization"},
                    "permissions": {"contents": "write", "pull_requests": "write"},
                    "events": ["push", "pull_request"],
                    "suspended_at": None,
                },
            )
        if request.url.path == "/app/installations/777/access_tokens":
            return httpx.Response(201, json={"token": "ghs_ephemeralTestToken1234567890"})
        if request.url.path == "/installation/repositories":
            assert request.headers.get("authorization") == "Bearer ghs_ephemeralTestToken1234567890"
            return httpx.Response(
                200,
                json={
                    "repositories": [
                        {
                            "id": 5001,
                            "full_name": "acme-sec/web-app",
                            "default_branch": "main",
                            "private": True,
                        }
                    ]
                },
            )
        return httpx.Response(404)

    settings = Settings(
        app_env="development",
        github_app_id="42",
        github_app_private_key=priv_pem,
        github_api_base_url="https://api.github.test",
    )
    client_impl = HttpxGitHubAppClient(settings)

    orig_async_client = httpx.AsyncClient

    def mock_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(handler)
        return orig_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", mock_async_client)

    inst = await client_impl.get_installation(777)
    assert inst.account_login == "acme-sec"
    assert inst.account_type == "Organization"

    repos = await client_impl.list_installation_repositories(777)
    assert len(repos) == 1
    assert repos[0].repo_full_name == "acme-sec/web-app"
    assert repos[0].is_private is True
    assert any(path == "/app/installations/777/access_tokens" for _, path, _ in seen_calls)
