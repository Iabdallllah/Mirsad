"""Unit tests for AES-256-GCM credential encryption and API log canary redaction."""

from __future__ import annotations

import base64
import json
import logging
import os

import pytest
from cryptography.exceptions import InvalidTag

from app.crypto import (
    decrypt_auth_secret,
    decrypt_github_secret,
    encrypt_auth_secret,
    encrypt_github_secret,
)
from app.errors import ApiError
from app.logging import JsonSanitizingFormatter

TEST_KEY = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")

CANARIES = {
    "password": "CANARY_API_PASSWORD_7f3a9c1d",
    "cookie": "CANARY_API_COOKIE_2b8e4f6a",
    "bearer": "CANARY_API_BEARER_9d1c3e5f",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUllfQVBJX0pXVCJ9.c2lnbmF0dXJl",
    "api": "sk_live_CANARYAPI9f3a7c1e5b2d",
    "github": "ghp_CANARYGITHUB9f3a7c1e5b2d4a6c",
    "github_install": "ghs_CANARYINSTALL9f3a7c1e5b2d4a6c",
    "github_pat": "github_pat_CANARYPAT9f3a7c1e5b2d4a6c8e0f",
    "aws": "AKIA9F3A7C1E5B2D4A6C",
    "email": "canary.api.7f3a9c1d@example.com",
    "phone": "+15550123456",
    "card": "4111111111111111",
    "private_key": "CANARY_API_PRIVATE_KEY_5e2d4c6b",
}


def test_encrypt_decrypt_roundtrip_and_aad_binding() -> None:
    encrypted = encrypt_auth_secret(
        "Bearer canary-secret-token",
        raw_key=TEST_KEY,
        workspace_id="ws-1",
        domain_id="dom-1",
        config_type="bearer",
    )
    assert "canary-secret-token" not in encrypted
    assert encrypted.startswith("v1:")

    decrypted = decrypt_auth_secret(
        encrypted,
        raw_key=TEST_KEY,
        workspace_id="ws-1",
        domain_id="dom-1",
        config_type="bearer",
    )
    assert decrypted == "Bearer canary-secret-token"

    with pytest.raises(InvalidTag):
        decrypt_auth_secret(
            encrypted,
            raw_key=TEST_KEY,
            workspace_id="ws-2",
            domain_id="dom-1",
            config_type="bearer",
        )


def test_github_secret_encrypt_decrypt_and_workspace_aad_binding() -> None:
    encrypted = encrypt_github_secret(
        "whsec_canary_github_secret",
        raw_key=TEST_KEY,
        workspace_id="ws-1",
        installation_id=4242,
        credential_type="webhook_secret",
    )
    assert "whsec_canary_github_secret" not in encrypted
    assert encrypted.startswith("v1:")

    decrypted = decrypt_github_secret(
        encrypted,
        raw_key=TEST_KEY,
        workspace_id="ws-1",
        installation_id=4242,
        credential_type="webhook_secret",
    )
    assert decrypted == "whsec_canary_github_secret"

    with pytest.raises(InvalidTag):
        decrypt_github_secret(
            encrypted,
            raw_key=TEST_KEY,
            workspace_id="ws-2",
            installation_id=4242,
            credential_type="webhook_secret",
        )


def test_missing_encryption_key_fails_closed_503() -> None:
    with pytest.raises(ApiError) as exc:
        encrypt_auth_secret(
            "secret",
            raw_key=None,
            workspace_id="ws-1",
            domain_id="dom-1",
            config_type="cookie",
        )
    assert exc.value.status_code == 503
    assert exc.value.code == "DEPENDENCY_UNAVAILABLE"


def test_api_structured_log_canary_zero_leak() -> None:
    formatter = JsonSanitizingFormatter()
    try:
        raise RuntimeError(
            f"Bearer {CANARIES['bearer']} sk={CANARIES['api']} email={CANARIES['email']}"
        )
    except RuntimeError as exc:
        record = logging.LogRecord(
            name="mirsad.api",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg=(
                f"password={CANARIES['password']} "
                f"Cookie: session={CANARIES['cookie']} "
                f"jwt={CANARIES['jwt']} "
                f"gh={CANARIES['github']} ghs={CANARIES['github_install']} "
                f"pat={CANARIES['github_pat']} aws={CANARIES['aws']} "
                f"phone={CANARIES['phone']} card={CANARIES['card']} "
                "-----BEGIN RSA PRIVATE KEY-----\n"
                f"{CANARIES['private_key']}\n"
                "-----END RSA PRIVATE KEY-----"
            ),
            args=(),
            exc_info=(type(exc), exc, exc.__traceback__),
        )
        record.authorization = f"Bearer {CANARIES['bearer']}"
        record.nested = {
            "cookie": CANARIES["cookie"],
            "api_key": CANARIES["api"],
            "raw_note": f"contact {CANARIES['email']}",
        }

    rendered = formatter.format(record)
    parsed = json.loads(rendered)
    assert parsed["level"] == "ERROR"
    assert parsed["exception_type"] == "RuntimeError"

    for name, canary in CANARIES.items():
        assert canary not in rendered, f"canary {name} survived into API structured logs"
