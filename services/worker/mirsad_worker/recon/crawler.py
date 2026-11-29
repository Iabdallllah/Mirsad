"""Deterministic recon crawler (Phase 1, plan.md §3.2, §11.2).

The crawler never creates its own HTTP client. It receives a
``GuardedClient`` built by ``GuardedClient.from_policy`` in production (tests
inject an isolated loopback transport). Every request is therefore
host-locked, DNS-vetted, rate-limited, and budgeted by the egress guard.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlsplit

from ..budget import ScanBudget
from ..coverage import CoverageTracker, DiscoveryStatus, SkipReason
from ..egress import (
    ALLOWED_PORTS,
    EgressError,
    GuardedClient,
    GuardedResponse,
    RequestBudgetExhausted,
    ScanMode,
)
from ..fingerprint import normalize_endpoint_path
from ..observations import ObservationCollector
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
from .models import DestructivePath, Endpoint, RawLink

_SOURCE_PRIORITY = {
    "openapi": 0,
    "manual": 1,
    "seed": 2,
    "sitemap": 3,
    "html": 4,
    "inline_script": 5,
    "javascript": 6,
}

_PAGE_SUFFIXES = frozenset(
    {".asp", ".aspx", ".do", ".htm", ".html", ".jsp", ".php", ".xhtml"}
)
_API_PREFIXES = ("/api/", "/v1/", "/v2/", "/v3/", "/graphql")

_HTML_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,"
    "application/json;q=0.8,*/*;q=0.1"
)
_JSON_ACCEPT = "application/json,application/*+json;q=0.9,*/*;q=0.1"
_TEXT_ACCEPT = "text/plain,application/xml,text/xml;q=0.9,*/*;q=0.1"
_JS_ACCEPT = "application/javascript,text/javascript,*/*;q=0.1"


@dataclass(frozen=True)
class _FetchResult:
    response: GuardedResponse | None = None
    error_code: str | None = None
    skipped_reason: SkipReason | None = None


class ReconCrawler:
    """Discover same-host endpoints and record an honest coverage trail."""

    def __init__(
        self,
        client: GuardedClient,
        coverage: CoverageTracker,
        budget: ScanBudget,
        *,
        seed_url: str | None = None,
        manual_endpoints: Sequence[str] = (),
        openapi_document: Mapping[str, Any] | str | None = None,
        max_html_pages: int = 10,
        max_js_files: int = 10,
        max_sitemaps: int = 3,
        max_depth: int = 2,
        auth_headers: Mapping[str, str] | None = None,
        observations: ObservationCollector | None = None,
    ) -> None:
        self._client = client
        self._coverage = coverage
        self._budget = budget
        self._manual_endpoints = tuple(manual_endpoints)
        self._openapi_document = openapi_document
        self._max_html_pages = max(1, max_html_pages)
        self._max_js_files = max(0, max_js_files)
        self._max_sitemaps = max(0, max_sitemaps)
        self._max_depth = max(0, max_depth)
        self._auth_headers = dict(auth_headers or {})
        self._observations = observations

        domain = client.guard.policy.target.domain
        resolved_seed = seed_url or f"https://{domain}/"
        parsed_seed = urlsplit(resolved_seed)
        if parsed_seed.scheme not in {"http", "https"} or not parsed_seed.netloc:
            raise ValueError("seed_url must be an absolute http(s) URL")
        self._seed_url = resolved_seed
        self._base_url = f"{parsed_seed.scheme}://{parsed_seed.netloc}"

        self._candidates: dict[tuple[str, str], Endpoint] = {}
        self._page_queue: deque[tuple[str, int]] = deque()
        self._page_queue_seen: set[str] = set()
        self._script_queue: deque[str] = deque()
        self._script_queue_seen: set[str] = set()
        self._sitemap_queue: deque[str] = deque()
        self._sitemap_seen: set[str] = set()
        self._html_visited: set[str] = set()
        self._html_pages_fetched = 0
        self._js_fetched = 0
        self._sitemaps_fetched = 0
        self._received_response = False

    async def crawl(self) -> tuple[Endpoint, ...]:
        """Run all discovery sources and return scannable endpoints."""

        seed = await self._fetch_page(self._seed_url, accept=_HTML_ACCEPT)
        self._record_fetch("seed", "/", seed)
        if seed.response is not None and seed.response.status_code < 400:
            self._html_pages_fetched = 1
            self._add_link(
                RawLink(method="GET", url=self._seed_url, source="seed")
            )
            if _is_html(seed.response):
                self._process_html(seed.response, self._seed_url, depth=0)
            elif _is_json(seed.response):
                self._try_root_openapi(seed.response, "/")

        await self._discover_robots()
        await self._discover_sitemaps()
        await self._discover_openapi()
        self._add_manual_endpoints()
        await self._discover_scripts()
        await self._crawl_html_pages()

        if not self._received_response:
            self._coverage.set_reachable(False)
            self._coverage.cap(SkipReason.TARGET_UNREACHABLE)

        return self._finalize_candidates()

    async def _discover_robots(self) -> None:
        path = "/robots.txt"
        result = await self._fetch_page(f"{self._base_url}{path}", accept=_TEXT_ACCEPT)
        self._record_fetch("robots", path, result)
        response = result.response
        if response is None or response.status_code != 200:
            return
        for line in response.text.splitlines():
            key, separator, value = line.partition(":")
            if not separator or key.strip().lower() != "sitemap":
                continue
            link = normalize_same_host_link(
                self._base_url,
                value.strip(),
                method="GET",
                source="sitemap",
            )
            if link is None:
                self._coverage.record_skip(SkipReason.OUT_OF_SCOPE)
                continue
            self._enqueue_sitemap(link.url)

    async def _discover_sitemaps(self) -> None:
        for default_path in ("/sitemap.xml", "/sitemap_index.xml"):
            self._enqueue_sitemap(f"{self._base_url}{default_path}")

        while self._sitemap_queue:
            if self._sitemaps_fetched >= self._max_sitemaps:
                self._coverage.cap(SkipReason.MAX_SITEMAPS_REACHED)
                self._coverage.record_skip(SkipReason.MAX_SITEMAPS_REACHED)
                return

            url = self._sitemap_queue.popleft()
            if url in self._sitemap_seen:
                continue
            self._sitemap_seen.add(url)
            path = _path_of(url)
            result = await self._fetch_page(url, accept=_TEXT_ACCEPT)
            self._record_fetch("sitemap", path, result)
            response = result.response
            if response is None or response.status_code != 200:
                continue

            self._sitemaps_fetched += 1
            try:
                document = parse_sitemap(response.text)
            except ValueError:
                self._coverage.record_discovery(
                    kind="sitemap",
                    path=path,
                    status=DiscoveryStatus.FAILED,
                    detail="invalid_sitemap",
                )
                continue

            if document.is_index:
                for location in document.locations:
                    link = normalize_same_host_link(
                        self._base_url,
                        location,
                        method="GET",
                        source="sitemap",
                    )
                    if link is None:
                        self._coverage.record_skip(SkipReason.OUT_OF_SCOPE)
                        continue
                    self._enqueue_sitemap(link.url)
                continue

            for location in document.locations:
                link = normalize_same_host_link(
                    self._base_url,
                    location,
                    method="GET",
                    source="sitemap",
                )
                if link is None:
                    self._coverage.record_skip(SkipReason.OUT_OF_SCOPE)
                    continue
                accepted = self._add_link(link)
                if accepted and link.method == "GET" and self._looks_like_page(link.url):
                    self._enqueue_page(link.url, depth=1)

    async def _discover_openapi(self) -> None:
        found = False
        for path in ("/openapi.json", "/swagger.json"):
            result = await self._fetch_page(
                f"{self._base_url}{path}", accept=_JSON_ACCEPT
            )
            self._record_fetch("openapi", path, result)
            response = result.response
            if response is None or response.status_code != 200:
                continue
            try:
                document = parse_openapi_json(response.text)
            except ValueError:
                self._coverage.record_discovery(
                    kind="openapi",
                    path=path,
                    status=DiscoveryStatus.FAILED,
                    detail="invalid_openapi",
                )
                continue
            links = extract_openapi_endpoints(document, self._base_url)
            for link in links:
                self._add_link(link)
            self._coverage.record_discovery(
                kind="openapi",
                path=path,
                status=DiscoveryStatus.FOUND,
                detail=f"{len(links)} endpoints",
            )
            found = True
            break

        if found or self._openapi_document is None:
            return

        try:
            document = self._load_openapi_document(self._openapi_document)
            links = extract_openapi_endpoints(document, self._base_url)
        except ValueError:
            self._coverage.record_discovery(
                kind="openapi",
                path="(fallback)",
                status=DiscoveryStatus.FAILED,
                detail="invalid_openapi_fallback",
            )
            return

        for link in links:
            self._add_link(link)
        self._coverage.record_discovery(
            kind="openapi",
            path="(fallback)",
            status=DiscoveryStatus.FALLBACK,
            detail=f"{len(links)} endpoints",
        )

    def _add_manual_endpoints(self) -> None:
        if not self._manual_endpoints:
            return
        extraction = parse_manual_endpoints(self._manual_endpoints, self._base_url)
        for link in extraction.links:
            self._add_link(link)
        self._coverage.record_discovery(
            kind="manual",
            path="(input)",
            status=DiscoveryStatus.FOUND,
            detail=f"{len(extraction.links)} endpoints",
        )
        if extraction.invalid_count:
            self._coverage.record_discovery(
                kind="manual",
                path="(input)",
                status=DiscoveryStatus.FAILED,
                detail=f"{extraction.invalid_count} invalid entries",
            )

    async def _discover_scripts(self) -> None:
        while self._script_queue:
            if self._js_fetched >= self._max_js_files:
                self._coverage.cap(SkipReason.MAX_JS_FILES_REACHED)
                self._coverage.record_skip(SkipReason.MAX_JS_FILES_REACHED)
                return

            url = self._script_queue.popleft()
            if url in self._html_visited:
                continue
            path = _path_of(url)
            result = await self._fetch_page(url, accept=_JS_ACCEPT)
            self._record_fetch("js", path, result)
            response = result.response
            if response is None or response.status_code != 200:
                continue
            self._js_fetched += 1
            if not _is_javascript(response, path):
                self._coverage.record_discovery(
                    kind="js",
                    path=path,
                    status=DiscoveryStatus.SKIPPED,
                    detail="unsupported_content_type",
                )
                continue
            links = extract_links_from_javascript(response.text, url)
            for link in links:
                self._add_link(link)
            self._coverage.record_discovery(
                kind="js",
                path=path,
                status=DiscoveryStatus.FOUND,
                detail=f"{len(links)} links",
            )

    async def _crawl_html_pages(self) -> None:
        while self._page_queue:
            if self._html_pages_fetched >= self._max_html_pages:
                self._coverage.cap(SkipReason.MAX_HTML_PAGES_REACHED)
                self._coverage.record_skip(SkipReason.MAX_HTML_PAGES_REACHED)
                return

            url, depth = self._page_queue.popleft()
            if url in self._html_visited or depth > self._max_depth:
                continue
            path = _path_of(url)
            result = await self._fetch_page(url, accept=_HTML_ACCEPT)
            self._record_fetch("html", path, result)
            response = result.response
            if response is None or response.status_code >= 400:
                continue
            self._html_pages_fetched += 1
            if not _is_html(response):
                self._coverage.record_discovery(
                    kind="html",
                    path=path,
                    status=DiscoveryStatus.SKIPPED,
                    detail="unsupported_content_type",
                )
                continue
            self._process_html(response, url, depth=depth)

    def _process_html(self, response: GuardedResponse, url: str, *, depth: int) -> None:
        final_url = response.url or url
        self._html_visited.add(url)
        self._html_visited.add(final_url)
        extraction = extract_links_from_html(response.text, final_url)
        for link in extraction.links:
            accepted = self._add_link(link)
            if (
                accepted
                and link.method == "GET"
                and self._looks_like_page(link.url)
            ):
                self._enqueue_page(link.url, depth=depth + 1)

        for script_url in extraction.script_urls:
            self._enqueue_script(script_url)

        for inline in extraction.inline_scripts:
            for link in extract_links_from_javascript(
                inline, final_url, source="inline_script"
            ):
                self._add_link(link)

    def _try_root_openapi(self, response: GuardedResponse, path: str) -> None:
        try:
            document = parse_openapi_json(response.text)
        except ValueError:
            return
        links = extract_openapi_endpoints(document, self._base_url)
        for link in links:
            self._add_link(link)
        self._coverage.record_discovery(
            kind="openapi",
            path=path,
            status=DiscoveryStatus.FOUND,
            detail=f"{len(links)} endpoints",
        )

    def _add_link(self, link: RawLink) -> bool:
        parsed = urlsplit(link.url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        if scheme not in {"http", "https"} or host is None:
            self._coverage.record_skip(SkipReason.OUT_OF_SCOPE)
            return False
        if host.lower().rstrip(".") != self._client.guard.policy.target.domain:
            self._coverage.record_skip(SkipReason.OUT_OF_SCOPE)
            return False

        try:
            port = parsed.port or (80 if scheme == "http" else 443)
        except ValueError:
            self._coverage.record_skip(SkipReason.URL_INVALID)
            return False
        if port not in ALLOWED_PORTS:
            self._coverage.record_skip(SkipReason.OUT_OF_SCOPE)
            return False
        path = parsed.path or "/"
        method = link.method.upper()

        if is_discovery_file(path):
            return False
        if is_static_asset(path):
            self._coverage.record_skip(SkipReason.STATIC_ASSET)
            return False

        destructive = classify_destructive_path(path)
        if destructive is DestructivePath.ALWAYS:
            self._coverage.mark_skipped(
                method=method,
                path=normalize_endpoint_path(path),
                source=link.source,
                reason=SkipReason.DESTRUCTIVE_PATH_SKIPPED,
            )
            return False
        if destructive is DestructivePath.MUTATING and method not in {
            "GET",
            "HEAD",
            "OPTIONS",
        }:
            self._coverage.mark_skipped(
                method=method,
                path=normalize_endpoint_path(path),
                source=link.source,
                reason=SkipReason.DESTRUCTIVE_PATH_SKIPPED,
            )
            return False

        policy = self._client.guard.policy
        if method not in policy.allowed_methods:
            reason = (
                SkipReason.SAFE_MODE_METHOD_BLOCKED
                if policy.mode is ScanMode.SAFE
                else SkipReason.METHOD_NOT_ALLOWED
            )
            self._coverage.mark_skipped(
                method=method,
                path=normalize_endpoint_path(path),
                source=link.source,
                reason=reason,
            )
            return False

        endpoint = Endpoint(
            method=method,
            scheme=scheme,
            host=host,
            port=port,
            path=path,
            query_params=link.query_params,
            body_params=link.body_params,
            content_type=link.content_type,
            source=link.source,
            path_param_names=link.path_param_names,
            path_param_positions=link.path_param_positions,
        )
        key = (method, endpoint.normalized_path)
        existing = self._candidates.get(key)
        if existing is None:
            self._candidates[key] = endpoint
            self._coverage.register_endpoint(
                method=method,
                path=endpoint.normalized_path,
                source=link.source,
            )
            return True

        merged = _merge_endpoints(existing, endpoint)
        self._candidates[key] = merged
        return True

    def _finalize_candidates(self) -> tuple[Endpoint, ...]:
        ordered = sorted(
            self._candidates.values(),
            key=lambda endpoint: (
                _SOURCE_PRIORITY.get(endpoint.source, 99),
                endpoint.normalized_path,
                endpoint.method,
                endpoint.path,
            ),
        )
        kept: list[Endpoint] = []
        for index, endpoint in enumerate(ordered):
            if index >= self._budget.max_endpoints:
                self._coverage.mark_capped(
                    method=endpoint.method,
                    path=endpoint.normalized_path,
                    source=endpoint.source,
                    reason=SkipReason.MAX_ENDPOINTS_REACHED,
                )
                continue
            kept.append(endpoint)
        if len(kept) < len(ordered):
            self._coverage.cap(SkipReason.MAX_ENDPOINTS_REACHED)
        return tuple(kept)

    def _enqueue_page(self, url: str, *, depth: int) -> None:
        if depth > self._max_depth or url in self._page_queue_seen:
            return
        if url in self._html_visited or not self._looks_like_page(url):
            return
        self._page_queue_seen.add(url)
        self._page_queue.append((url, depth))

    def _enqueue_script(self, url: str) -> None:
        if url in self._script_queue_seen or url in self._html_visited:
            return
        self._script_queue_seen.add(url)
        self._script_queue.append(url)

    def _enqueue_sitemap(self, url: str) -> None:
        if url in self._sitemap_seen:
            return
        self._sitemap_queue.append(url)

    def _looks_like_page(self, url: str) -> bool:
        path = _path_of(url).lower()
        if is_static_asset(path) or is_discovery_file(path):
            return False
        if path.startswith(_API_PREFIXES):
            return False
        if path == "/" or path.endswith("/"):
            return True
        suffix = ""
        last_segment = path.rsplit("/", 1)[-1]
        if "." in last_segment:
            suffix = f".{last_segment.rsplit('.', 1)[-1]}"
        return not suffix or suffix in _PAGE_SUFFIXES

    async def _fetch_page(self, url: str, *, accept: str) -> _FetchResult:
        if not self._budget.recon_allowed():
            reason = (
                SkipReason.TIME_BUDGET_EXHAUSTED
                if self._budget.expired()
                else SkipReason.REQUEST_BUDGET_EXHAUSTED
            )
            self._coverage.cap(reason)
            return _FetchResult(skipped_reason=reason)

        headers = dict(self._auth_headers)
        headers["Accept"] = accept
        try:
            response = await self._client.request("GET", url, headers=headers)
        except RequestBudgetExhausted:
            self._coverage.cap(SkipReason.REQUEST_BUDGET_EXHAUSTED)
            return _FetchResult(skipped_reason=SkipReason.REQUEST_BUDGET_EXHAUSTED)
        except EgressError as exc:
            return _FetchResult(error_code=exc.code)

        self._coverage.record_recon_request()
        self._received_response = True
        if self._observations is not None:
            self._observations.record("GET", response)
        return _FetchResult(response=response)

    def _record_fetch(
        self,
        kind: str,
        path: str,
        result: _FetchResult,
        *,
        found_detail: str = "",
    ) -> None:
        if result.skipped_reason is not None:
            self._coverage.record_discovery(
                kind=kind,
                path=path,
                status=DiscoveryStatus.SKIPPED,
                detail=result.skipped_reason.value,
            )
            return
        if result.error_code is not None:
            self._coverage.record_discovery(
                kind=kind,
                path=path,
                status=DiscoveryStatus.FAILED,
                detail=result.error_code,
            )
            return
        response = result.response
        if response is None:
            return
        if response.status_code == 404:
            self._coverage.record_discovery(
                kind=kind,
                path=path,
                status=DiscoveryStatus.NOT_FOUND,
                detail="http_404",
            )
        elif response.status_code >= 400:
            self._coverage.record_discovery(
                kind=kind,
                path=path,
                status=DiscoveryStatus.FAILED,
                detail=f"http_{response.status_code}",
            )
        else:
            self._coverage.record_discovery(
                kind=kind,
                path=path,
                status=DiscoveryStatus.FOUND,
                detail=found_detail or f"http_{response.status_code}",
            )

    @staticmethod
    def _load_openapi_document(
        document: Mapping[str, Any] | str,
    ) -> Mapping[str, Any]:
        if isinstance(document, str):
            return parse_openapi_json(document)
        if "openapi" not in document and "swagger" not in document:
            raise ValueError("fallback document is not OpenAPI or Swagger")
        return document


def _merge_endpoints(existing: Endpoint, candidate: Endpoint) -> Endpoint:
    base = (
        candidate
        if _SOURCE_PRIORITY.get(candidate.source, 99)
        < _SOURCE_PRIORITY.get(existing.source, 99)
        else existing
    )
    return replace(
        base,
        query_params=tuple(sorted(set(existing.query_params) | set(candidate.query_params))),
        body_params=tuple(sorted(set(existing.body_params) | set(candidate.body_params))),
        path_param_names=tuple(
            dict.fromkeys((*existing.path_param_names, *candidate.path_param_names))
        ),
        path_param_positions=tuple(
            dict.fromkeys(
                (*existing.path_param_positions, *candidate.path_param_positions)
            )
        ),
    )


def _path_of(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return "/"


def _content_type(response: GuardedResponse) -> str:
    return (response.header("content-type") or "").split(";", 1)[0].strip().lower()


def _is_html(response: GuardedResponse) -> bool:
    media_type = _content_type(response)
    if media_type in {"text/html", "application/xhtml+xml"}:
        return True
    return not media_type and response.text.lstrip().lower().startswith("<!doctype html")


def _is_json(response: GuardedResponse) -> bool:
    media_type = _content_type(response)
    return media_type == "application/json" or media_type.endswith("+json")


def _is_javascript(response: GuardedResponse, path: str) -> bool:
    media_type = _content_type(response)
    if media_type in {
        "application/javascript",
        "application/x-javascript",
        "text/javascript",
    }:
        return True
    return path.lower().endswith(".js")
