"""AES-256-GCM encryption for workspace-bound secrets (plan.md §9.4, AGENTS.md §4).

Customer test credentials and any persisted GitHub installation/app secrets
are encrypted before persistence and bound to workspace context via
Authenticated Associated Data (AAD) so ciphertext cannot be replayed across
workspaces or resources.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.errors import ApiError

_FORMAT_PREFIX = "v1:"
_NONCE_BYTES = 12


def parse_encryption_key(raw_key: str | None) -> bytes:
    """Decode a 32-byte AES-256 key from hex (64 chars) or base64/urlsafe-base64."""

    if not raw_key or not raw_key.strip():
        raise ApiError(
            503,
            "DEPENDENCY_UNAVAILABLE",
            "Credential encryption is not configured on this deployment.",
        )

    candidate = raw_key.strip()
    key_bytes: bytes | None = None

    if len(candidate) == 64:
        try:
            key_bytes = bytes.fromhex(candidate)
        except ValueError:
            key_bytes = None

    if key_bytes is None:
        padded = candidate + ("=" * ((4 - len(candidate) % 4) % 4))
        try:
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            if len(decoded) == 32:
                key_bytes = decoded
        except (binascii.Error, ValueError, UnicodeEncodeError):
            key_bytes = None

    if key_bytes is None or len(key_bytes) != 32:
        raise ApiError(
            503,
            "DEPENDENCY_UNAVAILABLE",
            "Credential encryption key configuration is invalid.",
        )
    return key_bytes


def _encrypt_with_aad(plaintext: str, *, raw_key: str | None, aad: bytes) -> str:
    if not plaintext:
        raise ValueError("plaintext credential cannot be empty")
    key = parse_encryption_key(raw_key)
    nonce = os.urandom(_NONCE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"{_FORMAT_PREFIX}{encoded}"


def _decrypt_with_aad(stored: str, *, raw_key: str | None, aad: bytes) -> str:
    if not stored.startswith(_FORMAT_PREFIX):
        raise ValueError("unsupported encrypted credential format")
    key = parse_encryption_key(raw_key)
    payload = base64.urlsafe_b64decode(stored[len(_FORMAT_PREFIX) :].encode("ascii"))
    if len(payload) <= _NONCE_BYTES + 16:
        raise ValueError("encrypted credential payload is truncated")
    nonce = payload[:_NONCE_BYTES]
    ciphertext = payload[_NONCE_BYTES:]
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    return plaintext.decode("utf-8")


def encrypt_auth_secret(
    plaintext: str,
    *,
    raw_key: str | None,
    workspace_id: str,
    domain_id: str,
    config_type: str,
) -> str:
    """Encrypt a customer test cookie/Bearer token with AES-256-GCM."""

    aad = f"{workspace_id}:{domain_id}:{config_type}".encode()
    return _encrypt_with_aad(plaintext, raw_key=raw_key, aad=aad)


def decrypt_auth_secret(
    stored: str,
    *,
    raw_key: str | None,
    workspace_id: str,
    domain_id: str,
    config_type: str,
) -> str:
    """Decrypt a stored credential; fails closed on tampering or wrong AAD."""

    aad = f"{workspace_id}:{domain_id}:{config_type}".encode()
    return _decrypt_with_aad(stored, raw_key=raw_key, aad=aad)


def encrypt_github_secret(
    plaintext: str,
    *,
    raw_key: str | None,
    workspace_id: str,
    installation_id: int | str,
    credential_type: str,
) -> str:
    """Encrypt a workspace-scoped GitHub installation credential with AES-256-GCM."""

    aad = f"github:{workspace_id}:{installation_id}:{credential_type}".encode()
    return _encrypt_with_aad(plaintext, raw_key=raw_key, aad=aad)


def decrypt_github_secret(
    stored: str,
    *,
    raw_key: str | None,
    workspace_id: str,
    installation_id: int | str,
    credential_type: str,
) -> str:
    """Decrypt a workspace-scoped GitHub installation credential; fails closed on wrong AAD."""

    aad = f"github:{workspace_id}:{installation_id}:{credential_type}".encode()
    return _decrypt_with_aad(stored, raw_key=raw_key, aad=aad)


def derive_state_signing_key(
    *,
    encryption_key: str | None,
    webhook_secret: str | None,
    jwt_secret: str | None,
) -> bytes:
    """Derive a domain-separated HMAC key for signed GitHub App install state tokens."""

    if encryption_key and encryption_key.strip():
        material = parse_encryption_key(encryption_key)
    elif webhook_secret and webhook_secret.strip():
        material = webhook_secret.strip().encode("utf-8")
    elif jwt_secret and jwt_secret.strip():
        material = jwt_secret.strip().encode("utf-8")
    else:
        raise ApiError(
            503,
            "DEPENDENCY_UNAVAILABLE",
            "State signing secret is not configured on this deployment.",
        )
    return hashlib.sha256(b"mirsad-github-state-v1:" + material).digest()
