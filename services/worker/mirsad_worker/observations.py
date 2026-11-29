"""Ephemeral, sanitized target HTTP observations for LLM triage context.

Raw HTTP bodies and headers never enter long-term storage or raw LLM prompts
(AGENTS.md §7, §8). This collector immediately sanitizes and bounds each
distinct response into a ``TargetObservation`` before anything downstream
can inspect it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .egress import GuardedResponse
from .fingerprint import normalize_endpoint_path
from .sanitizer import sanitize_body, sanitize_header_items, sanitize_text

MAX_OBSERVATION_ENTRIES = 16
MAX_OBSERVATION_HEADERS = 20
MAX_OBSERVATION_HEADER_CHARS = 256
MAX_OBSERVATION_BODY_CHARS = 500
_RAW_BODY_SCAN_LIMIT = 16_000


@dataclass(frozen=True)
class TargetObservation:
    """Sanitized, size-bounded summary of one target HTTP response."""

    method: str
    path: str
    status_code: int
    content_type: str | None
    headers: tuple[tuple[str, str], ...]
    body_excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "status_code": self.status_code,
            "content_type": self.content_type,
            "headers": [
                {"name": name, "value": value} for name, value in self.headers
            ],
            "body_excerpt": self.body_excerpt,
        }


@dataclass
class ObservationCollector:
    """Bounded in-memory collector of sanitized target HTTP observations."""

    max_entries: int = MAX_OBSERVATION_ENTRIES
    max_body_chars: int = MAX_OBSERVATION_BODY_CHARS
    max_headers: int = MAX_OBSERVATION_HEADERS
    _entries: dict[tuple[str, str, int], TargetObservation] = field(
        default_factory=dict,
        init=False,
        repr=False,
    )

    def __post_init__(self) -> None:
        if self.max_entries < 1:
            raise ValueError("max_entries must be positive")
        if self.max_body_chars < 0:
            raise ValueError("max_body_chars cannot be negative")
        if self.max_headers < 0:
            raise ValueError("max_headers cannot be negative")

    def record(self, method: str, response: GuardedResponse) -> None:
        """Sanitize and record one distinct ``(method, path, status_code)``."""

        normalized_method = method.upper()
        normalized_path = _normalized_path_of(response.url)
        key = (normalized_method, normalized_path, response.status_code)
        if key in self._entries:
            return
        if len(self._entries) >= self.max_entries:
            return

        content_type = _media_type(response.header("content-type"))
        sanitized_headers = tuple(
            (
                sanitize_text(name)[:64],
                value[:MAX_OBSERVATION_HEADER_CHARS],
            )
            for name, value in sanitize_header_items(response.headers)[: self.max_headers]
        )
        raw_sample = response.text[:_RAW_BODY_SCAN_LIMIT]
        sanitized_body = sanitize_body(raw_sample, content_type)
        # Re-sanitize after slicing so a partial token near the slice boundary
        # cannot leave raw text fragments behind.
        excerpt = sanitize_text(sanitized_body[: self.max_body_chars])

        self._entries[key] = TargetObservation(
            method=normalized_method,
            path=normalized_path,
            status_code=response.status_code,
            content_type=content_type,
            headers=sanitized_headers,
            body_excerpt=excerpt,
        )

    def snapshot(self) -> tuple[TargetObservation, ...]:
        return tuple(self._entries.values())


def _normalized_path_of(url: str) -> str:
    try:
        raw_path = urlsplit(url).path or "/"
        return normalize_endpoint_path(raw_path)
    except ValueError:
        return "/"


def _media_type(value: str | None) -> str | None:
    if not value:
        return None
    return value.split(";", 1)[0].strip().lower()
