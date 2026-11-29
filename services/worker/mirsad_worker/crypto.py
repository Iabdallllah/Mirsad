"""In-memory AES-256-GCM decryption for domain test credentials (plan.md §9.4)."""

from __future__ import annotations

import base64
import binascii

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_FORMAT_PREFIX = "v1:"
_NONCE_BYTES = 12


def _parse_key(raw_key: str | None) -> bytes:
    if not raw_key or not raw_key.strip():
        raise RuntimeError("ENCRYPTION_KEY is required to decrypt domain auth credentials.")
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
        raise RuntimeError("ENCRYPTION_KEY configuration is invalid.")
    return key_bytes


def decrypt_auth_secret(
    stored: str,
    *,
    raw_key: str | None,
    workspace_id: str,
    domain_id: str,
    config_type: str,
) -> str:
    """Decrypt a stored credential bound to ``workspace_id:domain_id:type``."""

    if not stored.startswith(_FORMAT_PREFIX):
        raise ValueError("Unsupported encrypted credential format.")
    key = _parse_key(raw_key)
    payload = base64.urlsafe_b64decode(stored[len(_FORMAT_PREFIX) :].encode("ascii"))
    if len(payload) <= _NONCE_BYTES + 16:
        raise ValueError("Encrypted credential payload is truncated.")
    nonce = payload[:_NONCE_BYTES]
    ciphertext = payload[_NONCE_BYTES:]
    aad = f"{workspace_id}:{domain_id}:{config_type}".encode()
    return AESGCM(key).decrypt(nonce, ciphertext, aad).decode("utf-8")


def build_auth_headers(config_type: str, secret_value: str) -> dict[str, str]:
    """Convert a decrypted credential into scan request headers (in-memory only)."""

    if config_type == "bearer":
        token = secret_value.strip()
        if token.lower().startswith("bearer "):
            return {"Authorization": token}
        return {"Authorization": f"Bearer {token}"}
    if config_type == "cookie":
        return {"Cookie": secret_value.strip()}
    raise ValueError(f"Unsupported auth config type: {config_type}")
