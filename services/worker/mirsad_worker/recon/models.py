"""Recon data structures (Phase 1, plan.md §3.2, §11.2)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any
from urllib.parse import urlencode

from ..fingerprint import normalize_endpoint_path

DEFAULT_PARAM_VALUE = "1"


class DestructivePath(str, Enum):
    """How a path may be touched without changing customer state."""

    NONE = "none"
    ALWAYS = "always"
    MUTATING = "mutating"


@dataclass(frozen=True)
class RawLink:
    """A same-host candidate discovered by HTML, JS, sitemap, OpenAPI, or input."""

    method: str
    url: str
    source: str
    query_params: tuple[str, ...] = ()
    body_params: tuple[str, ...] = ()
    content_type: str | None = None
    path_param_names: tuple[str, ...] = ()
    path_param_positions: tuple[int, ...] = ()


@dataclass(frozen=True)
class HtmlExtraction:
    links: tuple[RawLink, ...]
    script_urls: tuple[str, ...]
    inline_scripts: tuple[str, ...]


@dataclass(frozen=True)
class SitemapDocument:
    is_index: bool
    locations: tuple[str, ...]


@dataclass(frozen=True)
class ManualExtraction:
    links: tuple[RawLink, ...]
    invalid_count: int


@dataclass(frozen=True)
class Endpoint:
    """A concrete endpoint the playbook engine may exercise."""

    method: str
    scheme: str
    host: str
    port: int
    path: str
    query_params: tuple[str, ...] = ()
    body_params: tuple[str, ...] = ()
    content_type: str | None = None
    source: str = "html"
    path_param_names: tuple[str, ...] = ()
    path_param_positions: tuple[int, ...] = ()

    @property
    def normalized_path(self) -> str:
        return normalize_endpoint_path(self.path)

    @property
    def url(self) -> str:
        default_port = 80 if self.scheme == "http" else 443
        netloc = self.host if self.port == default_port else f"{self.host}:{self.port}"
        query = urlencode(
            [(name, DEFAULT_PARAM_VALUE) for name in self.query_params]
        )
        suffix = f"?{query}" if query else ""
        return f"{self.scheme}://{netloc}{self.path}{suffix}"

    @property
    def dedup_key(self) -> tuple[str, str, tuple[str, ...], tuple[str, ...]]:
        return (
            self.method.upper(),
            self.normalized_path,
            tuple(sorted(set(self.query_params))),
            tuple(sorted(set(self.body_params))),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "normalized_path": self.normalized_path,
            "source": self.source,
            "query_params": list(self.query_params),
            "body_params": list(self.body_params),
            "content_type": self.content_type,
            "path_param_names": list(self.path_param_names),
        }
