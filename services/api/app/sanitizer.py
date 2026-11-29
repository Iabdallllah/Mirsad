"""Deterministic PII/secret sanitizer for API logs and audit metadata (AGENTS.md §7).

Mirrors the worker sanitizer rules so structured API logs, error details, and
audit records never persist or emit Authorization/Cookie headers, JWTs, API
keys, card numbers, emails, phones, or private keys.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"
REDACTED_EMAIL = "[REDACTED_EMAIL]"
REDACTED_PHONE = "[REDACTED_PHONE]"
REDACTED_CARD = "[REDACTED_CARD]"
REDACTED_JWT = "[REDACTED_JWT]"
REDACTED_PRIVATE_KEY = "[REDACTED_PRIVATE_KEY]"
REDACTED_BINARY = "[BINARY_DATA_REDACTED]"

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)

_ASSIGNMENT_RE = re.compile(
    r"""
    (?P<key>
        (?:
            password|passwd|pwd|secret|token|api[ _-]?key|apikey|x[ _-]?key|
            authorization|cookie|session|jwt|client[ _-]?secret|
            access[ _-]?key|refresh[ _-]?token|private[ _-]?key|
            credential|card[ _-]?number|cvv|cvc|ssn|
            auth[ _-]?code|oauth[ _-]?code|passcode|
            database[ _-]?url|db[ _-]?url|dsn|connection[ _-]?string|
            redis[ _-]?url|smtp[ _-]?url|webhook[ _-]?secret|
            signing[ _-]?key|encryption[ _-]?key
        )
        [A-Za-z0-9_. -]{0,64}
    )
    (?P<keyquote>["']?)
    (?P<sep>\s*[:=]\s*)
    (?P<value>
        "(?:[^"\\]|\\.)*"
        | '(?:[^'\\]|\\.)*'
        | [^\r\n]+
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(?:Bearer|Basic|Digest|Token)\s+[A-Za-z0-9._~+/=-]{6,}"
)
_API_KEY_RE = re.compile(
    r"""
    (?<![A-Za-z0-9])(?:sk|pk|rk)[_-](?:(?:live|test|proj)_)?[A-Za-z0-9_-]{8,}
    |(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}
    |(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}
    |(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])
    |(?<![A-Za-z0-9])ASIA[0-9A-Z]{16}(?![A-Za-z0-9])
    |(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9])
    |(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}
    |(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{20,}
    |(?<![A-Za-z0-9])GOCSPX-[A-Za-z0-9_-]{20,}
    |(?<![A-Za-z0-9])whsec_[A-Za-z0-9_-]{10,}
    """,
    re.VERBOSE,
)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    r"(?![A-Za-z0-9.-])"
)
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_URL_USERINFO_RE = re.compile(r"(?i)\b(https?://)([^\s/@?#]+)@")
_E164_RE = re.compile(r"(?<![\d+])\+\d{7,15}(?!\d)")
_PHONE_FORMATTED_RE = re.compile(
    r"(?<!\d)(?:\(\d{3}\)\s?|\d{3}[-. ])\d{3}[-. ]\d{4}(?!\d)"
)
_PHONE_INTERNATIONAL_RE = re.compile(
    r"(?<!\d)\+\d{1,3}(?:[\s.-]?\d{2,4}){2,4}(?!\d)"
)

_SENSITIVE_KEYS = frozenset(
    {
        "access_key",
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "auth_code",
        "auth_token",
        "authorization",
        "authorization_code",
        "aws_access_key_id",
        "aws_secret_access_key",
        "card_number",
        "client_secret",
        "connection_string",
        "cookie",
        "credit_card",
        "csrf_token",
        "cvc",
        "cvv",
        "database_url",
        "db_url",
        "dsn",
        "encryption_key",
        "id_token",
        "jwt",
        "key",
        "oauth_code",
        "one_time_password",
        "otp",
        "passcode",
        "passwd",
        "password",
        "pin",
        "private_key",
        "proxy_authorization",
        "pwd",
        "redis_url",
        "refresh_token",
        "secret",
        "secret_key",
        "session",
        "session_id",
        "sessionid",
        "set_cookie",
        "signing_key",
        "smtp_url",
        "ssn",
        "token",
        "webhook_secret",
        "x_api_key",
        "x_auth_token",
        "x_key",
        "xsrf_token",
    }
)
_SENSITIVE_KEY_PARTS = (
    "access_key",
    "api_key",
    "apikey",
    "auth_code",
    "authorization",
    "authorization_code",
    "card_number",
    "connection_string",
    "cookie",
    "credential",
    "credit_card",
    "cvc",
    "cvv",
    "database_url",
    "encryption_key",
    "jwt",
    "oauth_code",
    "passcode",
    "password",
    "passwd",
    "private_key",
    "secret",
    "session",
    "signing_key",
    "ssn",
    "token",
    "webhook_secret",
)


def _normalize_key(key: str) -> str:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key)
    return re.sub(r"[^a-z0-9]+", "_", spaced.lower()).strip("_")


def is_sensitive_key(key: str) -> bool:
    normalized = _normalize_key(key)
    if not normalized:
        return False
    if normalized in _SENSITIVE_KEYS:
        return True
    return any(part in normalized for part in _SENSITIVE_KEY_PARTS)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for index, char in enumerate(digits):
        value = int(char)
        if index % 2 == parity:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


_PATH_HEX_TOKEN_RE = re.compile(r"(?<=/)([0-9a-fA-F]{32,})(?=[/?#\s\"']|$)")
_PATH_MIXED_TOKEN_RE = re.compile(r"(?<=/)([A-Za-z0-9_-]{32,})(?=[/?#\s\"']|$)")


def _redact_path_tokens_in_text(value: str) -> str:
    value = _PATH_HEX_TOKEN_RE.sub(REDACTED, value)

    def _replace_mixed(match: re.Match[str]) -> str:
        seg = match.group(1)
        if (
            any(ch.isdigit() for ch in seg)
            and any(ch.isupper() for ch in seg)
            and any(ch.islower() for ch in seg)
        ):
            return REDACTED
        return seg

    return _PATH_MIXED_TOKEN_RE.sub(_replace_mixed, value)


def sanitize_text(value: str) -> str:
    """Redact credentials and PII embedded in free-form text."""

    if not isinstance(value, str):
        raise TypeError("sanitize_text expects a string")

    result = _PRIVATE_KEY_RE.sub(REDACTED_PRIVATE_KEY, value)
    result = _URL_USERINFO_RE.sub(rf"\1{REDACTED}@", result)
    result = _redact_path_tokens_in_text(result)
    result = _ASSIGNMENT_RE.sub(
        lambda m: f"{m.group('key')}{m.group('keyquote')}{m.group('sep')}{REDACTED}",
        result,
    )
    result = _JWT_RE.sub(REDACTED_JWT, result)
    result = _AUTH_SCHEME_RE.sub(lambda m: f"{m.group(0).split()[0]} {REDACTED}", result)
    result = _API_KEY_RE.sub(REDACTED, result)
    result = _EMAIL_RE.sub(REDACTED_EMAIL, result)
    result = _CARD_RE.sub(
        lambda m: REDACTED_CARD if _luhn_valid(re.sub(r"\D", "", m.group(0))) else m.group(0),
        result,
    )
    result = _E164_RE.sub(REDACTED_PHONE, result)
    result = _PHONE_INTERNATIONAL_RE.sub(REDACTED_PHONE, result)
    return _PHONE_FORMATTED_RE.sub(REDACTED_PHONE, result)


_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_MIXED_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,}$")


def _sanitize_path_segment(segment: str) -> str:
    sanitized = sanitize_text(segment)
    if _UUID_RE.fullmatch(segment) or _HEX_TOKEN_RE.fullmatch(segment):
        return REDACTED
    if (
        _MIXED_TOKEN_RE.fullmatch(segment)
        and any(char.isdigit() for char in segment)
        and any(char.isupper() for char in segment)
        and any(char.islower() for char in segment)
    ):
        return REDACTED
    return sanitized


def _sanitize_path(path: str) -> str:
    if not path:
        return path
    return "/".join(_sanitize_path_segment(segment) for segment in path.split("/"))


def sanitize_url(url: str) -> str:
    """Drop userinfo and redact sensitive query parameters and token-like path segments."""

    if not isinstance(url, str) or not url:
        return REDACTED
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return REDACTED
    if not parsed.scheme or host is None:
        return sanitize_text(url)
    netloc_host = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc_host = f"{netloc_host}:{port}"
    sanitized_query = urlencode(
        [
            (
                sanitize_text(key),
                REDACTED if is_sensitive_key(key) else sanitize_text(val),
            )
            for key, val in parse_qsl(parsed.query, keep_blank_values=True)
        ],
        doseq=True,
        quote_via=quote,
        safe="[]",
    )
    return urlunsplit(
        (parsed.scheme, netloc_host, _sanitize_path(parsed.path), sanitized_query, "")
    )


def sanitize_data(value: Any) -> Any:
    """Recursively sanitize JSON-like data while preserving structure."""

    if isinstance(value, str):
        if value.startswith(("http://", "https://")) and not any(ch.isspace() for ch in value):
            return sanitize_url(value)
        if value.startswith("/") and "?" in value and not any(ch.isspace() for ch in value):
            path_part, query_part = value.split("?", 1)
            sanitized_q = urlencode(
                [
                    (
                        sanitize_text(key),
                        REDACTED if is_sensitive_key(key) else sanitize_text(val),
                    )
                    for key, val in parse_qsl(query_part, keep_blank_values=True)
                ],
                doseq=True,
                quote_via=quote,
                safe="[]",
            )
            cleaned_path = _sanitize_path(path_part)
            return f"{cleaned_path}?{sanitized_q}" if sanitized_q else cleaned_path
        return sanitize_text(value)
    if isinstance(value, bytes):
        return REDACTED_BINARY
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for raw_key, raw_value in value.items():
            key = str(raw_key)
            safe_key = sanitize_text(key)
            sanitized[safe_key] = REDACTED if is_sensitive_key(key) else sanitize_data(raw_value)
        return sanitized
    if isinstance(value, list | tuple | set | frozenset):
        return [sanitize_data(item) for item in value]
    return value
