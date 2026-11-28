"""Deterministic finding fingerprints (plan.md §8.3).

The formula is fixed by the plan:

``sha256(domain_id + "|" + vuln_type + "|" + normalized_endpoint + "|" + param_name)``

Only stable, scan-independent inputs are allowed. Response bodies, timestamps,
request counts, and discovery order must never influence a fingerprint.
"""

from __future__ import annotations

import hashlib
import re
from enum import Enum
from urllib.parse import urlsplit

_NUMERIC_SEGMENT = re.compile(r"^\d+$")
_NUMERIC_WITH_EXTENSION = re.compile(r"^(?P<base>\d+)(?P<extension>\.[A-Za-z0-9]{1,10})$")
_UUID_SEGMENT = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_LONG_HEX_SEGMENT = re.compile(r"^[0-9a-fA-F]{16,}$")


def _enum_value(value: str | Enum) -> str:
    if isinstance(value, Enum):
        return str(value.value)
    return value


def normalize_endpoint_path(path: str) -> str:
    """Normalize object identifiers out of an endpoint path.

    ``/users/123`` and ``/users/456`` both become ``/users/{id}``. UUIDs and
    long hexadecimal identifiers are treated the same way. Query strings and
    fragments are discarded; callers pass a path, not a full URL.
    """

    if not isinstance(path, str):
        raise TypeError("path must be a string")

    raw = path.strip()
    if not raw:
        raise ValueError("path cannot be empty")

    if "://" in raw:
        parsed = urlsplit(raw)
        raw = parsed.path or "/"

    raw = raw.split("?", 1)[0].split("#", 1)[0]
    if not raw.startswith("/"):
        raw = f"/{raw}"

    segments = [segment for segment in raw.split("/") if segment]
    normalized: list[str] = []
    for segment in segments:
        normalized.append(_normalize_segment(segment))

    result = "/" + "/".join(normalized) if normalized else "/"
    # The fingerprint delimiter must not appear inside a component.
    return result.replace("|", "%7C")


def normalize_parameter_name(name: str | None) -> str:
    """Normalize a parameter name for stable deduplication."""

    if name is None:
        return ""
    if not isinstance(name, str):
        raise TypeError("parameter name must be a string or None")
    return name.strip().lower().replace("|", "%7C")


def compute_fingerprint(
    *,
    domain_id: str,
    vuln_type: str | Enum,
    endpoint_path: str,
    parameter: str | None,
) -> str:
    """Return the plan-mandated SHA-256 fingerprint."""

    if not isinstance(domain_id, str) or not domain_id.strip():
        raise ValueError("domain_id is required for a finding fingerprint")

    vuln = _enum_value(vuln_type).strip()
    if not vuln:
        raise ValueError("vuln_type is required for a finding fingerprint")

    normalized_path = normalize_endpoint_path(endpoint_path)
    normalized_parameter = normalize_parameter_name(parameter)
    payload = "|".join(
        (
            domain_id.strip().replace("|", "%7C"),
            vuln.replace("|", "%7C"),
            normalized_path,
            normalized_parameter,
        )
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _normalize_segment(segment: str) -> str:
    if _NUMERIC_SEGMENT.fullmatch(segment):
        return "{id}"
    if _UUID_SEGMENT.fullmatch(segment) or _LONG_HEX_SEGMENT.fullmatch(segment):
        return "{id}"
    numeric_extension = _NUMERIC_WITH_EXTENSION.fullmatch(segment)
    if numeric_extension is not None:
        return "{id}" + numeric_extension.group("extension")
    return segment
