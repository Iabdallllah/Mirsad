"""Recon crawler integration tests against a real loopback HTTP server."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from mirsad_worker.budget import ScanBudget
from mirsad_worker.coverage import CoverageTracker, SkipReason
from mirsad_worker.egress import ScanMode
from mirsad_worker.recon import Endpoint, ReconCrawler

from .conftest import MockResponse, MockSite, make_client


def _route(response: MockResponse) -> Callable[..., MockResponse]:
    def handler(
        method: str,
        path: str,
        query: dict[str, str],
        headers: dict[str, str],
        body: bytes,
    ) -> MockResponse:
        return response

    return handler


def _json_route(payload: str) -> Callable[..., MockResponse]:
    return _route(MockResponse.json(payload))


def _configure_site(site: MockSite) -> None:
    site.add(
        "/",
        _route(
            MockResponse.html(
                """
                <html><body>
                  <a href="/about">About</a>
                  <a href="/api/users?id=7">Users</a>
                  <a href="/users/1">User</a>
                  <a href="/logout">Logout</a>
                  <a href="https://evil.example.net/secret">Evil</a>
                  <a href="/assets/site.css">CSS</a>
                  <form action="/search" method="get"><input name="q"></form>
                  <form action="/login" method="post"><input name="name"></form>
                  <script src="/app.js"></script>
                </body></html>
                """
            )
        ),
    )
    site.add("/about", _route(MockResponse.html("<html><body>About</body></html>")))
    site.add("/api/users", _json_route('{"id": "7", "name": "alice"}'))
    site.add("/users/1", _json_route('{"id": "1", "name": "alice"}'))
    site.add("/search", _route(MockResponse.html("<html><body>Search</body></html>")))
    site.add("/sitemap-page", _route(MockResponse.html("<html><body>Sitemap</body></html>")))
    site.add(
        "/app.js",
        _route(
            MockResponse(
                headers=(("Content-Type", "application/javascript"),),
                body=b"fetch('/api/from-js'); axios.get('/api/axios');",
            )
        ),
    )
    site.add("/api/from-js", _json_route('{"ok": true}'))
    site.add("/api/axios", _json_route('{"ok": true}'))
    site.add(
        "/robots.txt",
        _route(
            MockResponse.text(
                "User-agent: *\nSitemap: https://app.example.com/sitemap.xml\n"
            )
        ),
    )
    site.add(
        "/sitemap.xml",
        _route(
            MockResponse(
                headers=(("Content-Type", "application/xml"),),
                body=(
                    b'<?xml version="1.0"?><urlset>'
                    b"<url><loc>https://app.example.com/about</loc></url>"
                    b"<url><loc>https://app.example.com/sitemap-page</loc></url>"
                    b"<url><loc>https://evil.example.net/secret</loc></url>"
                    b"</urlset>"
                ),
            )
        ),
    )
    site.add(
        "/openapi.json",
        _route(
            MockResponse.json(
                """
                {
                  "openapi": "3.0.0",
                  "servers": [{"url": "/api"}],
                  "paths": {
                    "/openapi/{id}": {
                      "get": {"parameters": [{"name": "id", "in": "path"}]}
                    }
                  }
                }
                """
            )
        ),
    )
    site.add("/api/openapi/1", _json_route('{"id": "1"}'))


def _tracker(client: Any, *, endpoint_budget: int = 50, recon_reserve: int = 80) -> CoverageTracker:
    policy = client.guard.policy
    return CoverageTracker(
        target=policy.target.domain,
        mode=policy.mode.value,
        environment=policy.target.environment.value,
        request_budget=policy.effective_max_requests,
        endpoint_budget=endpoint_budget,
        recon_request_budget=recon_reserve,
    )


def _budget(
    client: Any,
    *,
    recon_reserve: int = 80,
    max_seconds: float | None = None,
    clock: Any = None,
) -> ScanBudget:
    kwargs: dict[str, Any] = {}
    if clock is not None:
        kwargs["clock"] = clock
    return ScanBudget(
        guard=client.guard,
        recon_reserve=recon_reserve,
        max_endpoints=50,
        max_seconds=max_seconds,
        **kwargs,
    )


def _keys(endpoints: tuple[Endpoint, ...]) -> set[tuple[str, str]]:
    return {(endpoint.method, endpoint.normalized_path) for endpoint in endpoints}


@pytest.mark.asyncio
async def test_safe_crawl_discovers_same_host_endpoints_and_skips_unsafe_ones(
    site: MockSite,
) -> None:
    _configure_site(site)
    client = make_client(site, mode=ScanMode.SAFE)
    coverage = _tracker(client)
    crawler = ReconCrawler(client, coverage, _budget(client))

    endpoints = await crawler.crawl()
    keys = _keys(endpoints)

    assert ("GET", "/") in keys
    assert ("GET", "/about") in keys
    assert ("GET", "/api/users") in keys
    assert ("GET", "/users/{id}") in keys
    assert ("GET", "/search") in keys
    assert ("GET", "/sitemap-page") in keys
    assert ("GET", "/api/from-js") in keys
    assert ("GET", "/api/axios") in keys
    assert ("GET", "/api/openapi/{id}") in keys
    assert ("POST", "/login") not in keys
    assert ("GET", "/logout") not in keys

    requested = site.requested_paths()
    assert "/logout" not in requested
    assert "/assets/site.css" not in requested
    assert "/secret" not in requested
    assert all(request.method == "GET" for request in site.requests)

    receipt = coverage.finalize(requests_used=client.guard.requests_made)
    assert receipt.reachable is True
    assert receipt.endpoints_discovered >= len(endpoints)
    assert receipt.endpoints_scanned == 0
    assert receipt.skipped_by_reason["destructive_path_skipped"] >= 1
    assert receipt.skipped_by_reason["safe_mode_method_blocked"] >= 1
    assert receipt.skipped_by_reason["static_asset"] >= 1
    assert receipt.requests_used == client.guard.requests_made
    assert receipt.recon_requests_used > 0


@pytest.mark.asyncio
async def test_deep_crawl_keeps_post_endpoint_but_sends_no_mutating_request(
    site: MockSite,
) -> None:
    _configure_site(site)
    client = make_client(site, mode=ScanMode.DEEP)
    coverage = _tracker(client)
    crawler = ReconCrawler(client, coverage, _budget(client))

    endpoints = await crawler.crawl()
    keys = _keys(endpoints)

    assert ("POST", "/login") in keys
    assert site.requested_paths().count("/login") == 0
    assert all(request.headers.get("host") == "app.example.com" for request in site.requests)
    receipt = coverage.finalize(requests_used=client.guard.requests_made)
    assert receipt.mode == "deep"


@pytest.mark.asyncio
async def test_recon_reserve_caps_discovery_without_exceeding_budget(
    site: MockSite,
) -> None:
    _configure_site(site)
    client = make_client(site, mode=ScanMode.SAFE, max_requests=20)
    coverage = _tracker(client, recon_reserve=3)
    crawler = ReconCrawler(client, coverage, _budget(client, recon_reserve=3))

    await crawler.crawl()
    receipt = coverage.finalize(requests_used=client.guard.requests_made)

    assert client.guard.requests_made <= 3
    assert receipt.capped is True
    assert receipt.cap_reason is SkipReason.REQUEST_BUDGET_EXHAUSTED


@pytest.mark.asyncio
async def test_time_budget_stops_recon_before_first_request(site: MockSite) -> None:
    _configure_site(site)
    client = make_client(site, mode=ScanMode.SAFE)
    coverage = _tracker(client)

    class FakeClock:
        def __init__(self) -> None:
            self.value = 0.0

        def __call__(self) -> float:
            self.value += 1.0
            return self.value

    crawler = ReconCrawler(
        client,
        coverage,
        _budget(client, max_seconds=0.001, clock=FakeClock()),
    )

    endpoints = await crawler.crawl()
    receipt = coverage.finalize(requests_used=client.guard.requests_made)

    assert endpoints == ()
    assert client.guard.requests_made == 0
    assert receipt.cap_reason is SkipReason.TIME_BUDGET_EXHAUSTED


@pytest.mark.asyncio
async def test_manual_and_openapi_fallback_are_used_when_discovery_files_are_missing(
    site: MockSite,
) -> None:
    site.add("/", _route(MockResponse.html("<html><body>Home</body></html>")))
    site.add("/manual", _json_route('{"ok": true}'))
    site.add("/fallback/1", _json_route('{"ok": true}'))
    client = make_client(site, mode=ScanMode.SAFE)
    coverage = _tracker(client)
    crawler = ReconCrawler(
        client,
        coverage,
        _budget(client),
        manual_endpoints=["GET /manual"],
        openapi_document={
            "openapi": "3.0.0",
            "paths": {"/fallback/{id}": {"get": {}}},
        },
    )

    endpoints = await crawler.crawl()
    keys = _keys(endpoints)

    assert ("GET", "/manual") in keys
    assert ("GET", "/fallback/{id}") in keys
    receipt = coverage.finalize(requests_used=client.guard.requests_made)
    assert any(record.kind == "manual" for record in receipt.discovery)
    assert any(
        record.kind == "openapi" and record.status.value == "fallback"
        for record in receipt.discovery
    )


@pytest.mark.asyncio
async def test_sitemap_index_is_followed_within_limit(site: MockSite) -> None:
    site.add("/", _route(MockResponse.html("<html><body>Home</body></html>")))
    site.add(
        "/sitemap.xml",
        _route(
            MockResponse(
                headers=(("Content-Type", "application/xml"),),
                body=(
                    b'<?xml version="1.0"?><sitemapindex>'
                    b"<sitemap><loc>https://app.example.com/sitemap-1.xml</loc></sitemap>"
                    b"</sitemapindex>"
                ),
            )
        ),
    )
    site.add(
        "/sitemap-1.xml",
        _route(
            MockResponse(
                headers=(("Content-Type", "application/xml"),),
                body=(
                    b'<?xml version="1.0"?><urlset>'
                    b"<url><loc>https://app.example.com/from-sitemap</loc></url>"
                    b"</urlset>"
                ),
            )
        ),
    )
    site.add(
        "/from-sitemap",
        _route(MockResponse.html("<html><body>From sitemap</body></html>")),
    )
    client = make_client(site, mode=ScanMode.SAFE)
    coverage = _tracker(client)
    crawler = ReconCrawler(client, coverage, _budget(client), max_sitemaps=3)

    endpoints = await crawler.crawl()

    assert ("GET", "/from-sitemap") in _keys(endpoints)
    assert "/sitemap-1.xml" in site.requested_paths()
