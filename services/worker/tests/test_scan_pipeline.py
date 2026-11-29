"""End-to-end deterministic scan tests against a loopback mock application."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

from mirsad_worker.coverage import CoverageOutcome, SkipReason
from mirsad_worker.egress import ScanMode
from mirsad_worker.findings import Confidence, VulnType
from mirsad_worker.scan import DeterministicScanEngine

from .conftest import CANARY, MockResponse, MockSite, make_client

DOMAIN_ID = "11111111-2222-3333-4444-555555555555"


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


def _html(body: str, *, status: int = 200) -> Callable[..., MockResponse]:
    return _route(MockResponse.html(body, status=status))


def _json(body: str, *, status: int = 200) -> Callable[..., MockResponse]:
    return _route(MockResponse.json(body, status=status))


def _configure_site(site: MockSite) -> None:
    site.add(
        "/",
        _route(
            MockResponse(
                headers=(
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Server", "TestServer/1.2.3"),
                    ("Set-Cookie", f"session={CANARY}; Path=/"),
                ),
                body=b"""
                <html><body>
                  <a href="/api/users?id=1">Users API</a>
                  <a href="/search?q=hello">Search</a>
                  <a href="/users/1">User</a>
                  <a href="/docs">Docs</a>
                  <a href="/private">Private</a>
                  <a href="/logout">Logout</a>
                  <form action="/login" method="post"><input name="name"></form>
                  <script src="/assets/app.css"></script>
                </body></html>
                """,
            )
        ),
    )
    site.add("/docs", _html("<html><body>Documentation</body></html>"))
    site.add("/private", _html("<html><body>Unauthorized</body></html>", status=401))
    site.add("/logout", _html("<html><body>Bye</body></html>"))

    def users(
        method: str,
        path: str,
        query: dict[str, str],
        headers: dict[str, str],
        body: bytes,
    ) -> MockResponse:
        identifier = query.get("id", "")
        if "'" in identifier or '"' in identifier:
            return MockResponse.html(
                "You have an error in your SQL syntax; check the manual.",
                status=500,
            )
        name = "bob" if identifier == "2" else "alice"
        return MockResponse.json(
            json.dumps({"id": identifier or "1", "name": name, "email": f"{name}@example.com"})
        )

    site.add("/api/users", users)

    def search(
        method: str,
        path: str,
        query: dict[str, str],
        headers: dict[str, str],
        body: bytes,
    ) -> MockResponse:
        value = query.get("q", "")
        if "' AND '1'='1" in value:
            return MockResponse.html("<html><body>Search results</body></html>")
        if "' AND '1'='2" in value:
            return MockResponse.html("<html><body>No results</body></html>")
        if "<mirsad-xss" in value:
            return MockResponse.html(f"<html><body>Results: {value}</body></html>")
        if "'" in value or '"' in value:
            return MockResponse.html("<html><body>No results</body></html>")
        return MockResponse.html("<html><body>Search results</body></html>")

    site.add("/search", search)

    def user_object(
        method: str,
        path: str,
        query: dict[str, str],
        headers: dict[str, str],
        body: bytes,
    ) -> MockResponse:
        identifier = path.rsplit("/", 1)[-1]
        name = "bob" if identifier == "2" else "alice"
        return MockResponse.json(
            json.dumps({"id": identifier, "name": name, "email": f"{name}@example.com"})
        )

    site.add("/users/1", user_object)
    site.add("/users/2", user_object)

    site.add(
        "/.env",
        _route(
            MockResponse.text(
                f"SECRET_KEY={CANARY}\nDB_PASSWORD=super-secret-value\n"
            )
        ),
    )
    site.add(
        "/actuator/env",
        _json('{"propertySources": [{"name": "applicationConfig"}]}'),
    )
    site.add(
        "/debug/vars",
        _json('{"cmdline": ["app"], "memstats": {"Alloc": 1}}'),
    )
    site.add(
        "/metrics",
        _route(
            MockResponse.text(
                "# HELP http_requests_total Total requests\n"
                "# TYPE http_requests_total counter\n"
                "http_requests_total 1\n"
            )
        ),
    )


def _engine(
    site: MockSite,
    *,
    mode: ScanMode = ScanMode.SAFE,
    **kwargs: Any,
) -> DeterministicScanEngine:
    client = make_client(site, mode=mode)
    return DeterministicScanEngine(
        client,
        domain_id=DOMAIN_ID,
        max_seconds=None,
        **kwargs,
    )


@pytest.mark.asyncio
async def test_safe_scan_finds_expected_deterministic_vulnerabilities(
    site: MockSite,
) -> None:
    _configure_site(site)
    engine = _engine(site)
    result = await engine.run()

    vuln_types = {finding.vuln_type for finding in result.findings}
    assert VulnType.SQL_INJECTION in vuln_types
    assert VulnType.REFLECTED_XSS in vuln_types
    assert VulnType.BOLA_IDOR in vuln_types
    assert VulnType.EXPOSED_SECRET in vuln_types
    assert VulnType.DEBUG_ENDPOINT in vuln_types
    assert VulnType.SECURITY_MISCONFIGURATION in vuln_types

    sqli = [f for f in result.findings if f.vuln_type is VulnType.SQL_INJECTION]
    xss = [f for f in result.findings if f.vuln_type is VulnType.REFLECTED_XSS]
    bola = [f for f in result.findings if f.vuln_type is VulnType.BOLA_IDOR]
    assert sqli and all(f.confidence is Confidence.CONFIRMED for f in sqli)
    assert xss and all(f.confidence is Confidence.CONFIRMED for f in xss)
    assert bola and all(f.confidence is Confidence.SUSPECTED for f in bola)

    assert result.coverage.mode == "safe"
    assert result.coverage.endpoints_scanned >= 3
    assert result.coverage.requests_used == engine._client.guard.requests_made
    assert all(request.method == "GET" for request in site.requests)
    assert "/logout" not in site.requested_paths()


@pytest.mark.asyncio
async def test_site_wide_headers_are_reported_once_per_origin(
    site: MockSite,
) -> None:
    _configure_site(site)
    result = await _engine(site).run()

    header_findings = [
        finding
        for finding in result.findings
        if finding.vuln_type is VulnType.SECURITY_MISCONFIGURATION
        and finding.evidence.get("kind") == "security_header"
    ]
    site_wide = [
        finding
        for finding in header_findings
        if finding.evidence.get("scope") == "origin"
    ]

    assert site_wide
    assert len({finding.parameter for finding in site_wide}) == len(site_wide)
    assert all(finding.endpoint_path == "/" for finding in site_wide)
    assert all(
        finding.evidence["affected_endpoints"] >= 1 for finding in site_wide
    )

    # Endpoint-scoped observations (cookies, CORS) stay on their endpoint.
    scoped = [
        finding for finding in header_findings if finding not in site_wide
    ]
    assert all(finding.evidence.get("scope") != "origin" for finding in scoped)


@pytest.mark.asyncio
async def test_fingerprints_and_evidence_are_stable_across_repeated_runs(
    site: MockSite,
) -> None:
    _configure_site(site)
    first = await _engine(site).run()
    second = await _engine(site).run()

    first_findings = [finding.to_dict() for finding in first.findings]
    second_findings = [finding.to_dict() for finding in second.findings]

    assert first_findings == second_findings
    assert first.coverage.endpoints_scanned == second.coverage.endpoints_scanned


@pytest.mark.asyncio
async def test_canary_never_leaks_through_recon_playbooks_or_coverage(
    site: MockSite,
) -> None:
    _configure_site(site)
    result = await _engine(site).run()
    serialized = json.dumps(result.to_dict(), sort_keys=True)

    assert CANARY not in serialized
    assert "super-secret-value" not in serialized
    assert "SECRET_KEY" not in serialized
    assert "DB_PASSWORD" not in serialized

    env_finding = next(
        finding
        for finding in result.findings
        if finding.vuln_type is VulnType.EXPOSED_SECRET
    )
    assert env_finding.evidence["body_stored"] is False
    assert "body_sha256" in env_finding.evidence


@pytest.mark.asyncio
async def test_safe_and_deep_modes_report_different_coverage_honestly(
    site: MockSite,
) -> None:
    _configure_site(site)
    safe = await _engine(site, mode=ScanMode.SAFE).run()
    deep = await _engine(site, mode=ScanMode.DEEP).run()

    safe_keys = {(endpoint.method, endpoint.normalized_path) for endpoint in safe.endpoints}
    deep_keys = {(endpoint.method, endpoint.normalized_path) for endpoint in deep.endpoints}

    assert ("POST", "/login") not in safe_keys
    assert ("POST", "/login") in deep_keys
    assert safe.coverage.mode == "safe"
    assert deep.coverage.mode == "deep"
    assert safe.coverage.skipped_by_reason.get("safe_mode_method_blocked", 0) >= 1
    assert deep.coverage.skipped_by_reason.get("not_applicable", 0) >= 1
    assert all(request.method == "GET" for request in site.requests)


@pytest.mark.asyncio
async def test_scan_caps_cleanly_at_the_request_budget(site: MockSite) -> None:
    _configure_site(site)
    client = make_client(site, mode=ScanMode.SAFE, max_requests=6)
    engine = DeterministicScanEngine(
        client,
        domain_id=DOMAIN_ID,
        max_seconds=None,
        recon_reserve=1,
    )
    result = await engine.run()

    assert client.guard.requests_made <= 6
    assert result.coverage.capped is True
    assert result.coverage.cap_reason is SkipReason.REQUEST_BUDGET_EXHAUSTED
    assert result.coverage.requests_used == client.guard.requests_made


@pytest.mark.asyncio
async def test_scan_caps_cleanly_at_the_time_budget(site: MockSite) -> None:
    _configure_site(site)

    class FakeClock:
        def __init__(self) -> None:
            self.value = 0.0

        def __call__(self) -> float:
            self.value += 1.0
            return self.value

    client = make_client(site, mode=ScanMode.SAFE)
    engine = DeterministicScanEngine(
        client,
        domain_id=DOMAIN_ID,
        max_seconds=0.001,
        clock=FakeClock(),
    )
    result = await engine.run()

    assert client.guard.requests_made == 0
    assert result.coverage.capped is True
    assert result.coverage.cap_reason is SkipReason.TIME_BUDGET_EXHAUSTED
    assert result.findings == ()


@pytest.mark.asyncio
async def test_auth_required_endpoint_is_reported_as_skipped(site: MockSite) -> None:
    _configure_site(site)
    result = await _engine(site).run()

    entry = next(
        entry for entry in result.coverage.entries if entry.path == "/private"
    )
    assert entry.outcome is CoverageOutcome.SKIPPED
    assert entry.reason is SkipReason.AUTH_REQUIRED
    assert entry.status_code == 401
    assert all(
        finding.endpoint_path != "/private"
        for finding in result.findings
        if finding.vuln_type is VulnType.SQL_INJECTION
    )
