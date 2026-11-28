"""Deterministic recon and crawling (Phase 1, plan.md §3.2)."""

from __future__ import annotations

from .crawler import ReconCrawler
from .extract import (
    classify_destructive_path,
    extract_links_from_html,
    extract_links_from_javascript,
    extract_openapi_endpoints,
    is_discovery_file,
    is_static_asset,
    normalize_same_host_link,
    parse_manual_endpoints,
    parse_openapi_json,
    parse_sitemap,
)
from .models import (
    DestructivePath,
    Endpoint,
    HtmlExtraction,
    ManualExtraction,
    RawLink,
    SitemapDocument,
)

__all__ = [
    "DestructivePath",
    "Endpoint",
    "HtmlExtraction",
    "ManualExtraction",
    "RawLink",
    "ReconCrawler",
    "SitemapDocument",
    "classify_destructive_path",
    "extract_links_from_html",
    "extract_links_from_javascript",
    "extract_openapi_endpoints",
    "is_discovery_file",
    "is_static_asset",
    "normalize_same_host_link",
    "parse_manual_endpoints",
    "parse_openapi_json",
    "parse_sitemap",
]
