"""AES-256-GCM encryption for customer test credentials (plan.md §9.4, AGENTS.md §4).

Test cookies and Bearer tokens are encrypted before persistence and bound to
``workspace_id:domain_id:type`` as Authenticated Associated Data (AAD) so
ciphertext cannot be replayed across workspaces or domains.
"""

from __future__ import annotations

import base64
import binascii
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


def encrypt_auth_secret(
    plaintext: str,
    *,
    raw_key: str | None,
    workspace_id: str,
    domain_id: str,
    config_type: str,
) -> str:
    """Encrypt a customer test cookie/Bearer token with AES-256-GCM."""

    if not plaintext:
        raise ValueError("plaintext credential cannot be empty")
    key = parse_encryption_key(raw_key)
    nonce = os.urandom(_NONCE_BYTES)
    aad = f"{workspace_id}:{domain_id}:{config_type}".encode()
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"{_FORMAT_PREFIX}{encoded}"


def decrypt_auth_secret(
    stored: str,
    *,
    raw_key: str | None,
    workspace_id: str,
    domain_id: str,
    config_type: str,
) -> str:
    """Decrypt a stored credential; fails closed on tampering or wrong AAD."""

    if not stored.startswith(_FORMAT_PREFIX):
        raise ValueError("unsupported encrypted credential format")
    key = parse_encryption_key(raw_key)
    payload = base64.urlsafe_b64decode(stored[len(_FORMAT_PREFIX) :].encode("ascii"))
    if len(payload) <= _NONCE_BYTES + 16:
        raise ValueError("encrypted credential payload is truncated")
    nonce = payload[:_NONCE_BYTES]
    ciphertext = payload[_NONCE_BYTES:]
    aad = f"{workspace_id}:{domain_id}:{config_type}".encode()
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    return plaintext.decode("utf-8")
