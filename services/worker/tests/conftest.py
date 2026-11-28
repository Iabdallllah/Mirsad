"""Shared test fixtures: a real loopback HTTP server behind the egress guard.

Production code never gets a localhost bypass. Tests inject a sender that
rewrites the already-authorized verified-host URL to the loopback server; the
guard still validates the host, DNS answer, port, method, and budget first.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx
import pytest

from mirsad_worker.egress import (
    EgressGuard,
    EgressPolicy,
    GuardedClient,
    ScanMode,
    TargetEnvironment,
    VerifiedTarget,
)

DOMAIN = "app.example.com"
PUBLIC_IP = "93.184.216.34"
CANARY = "CANARY_PIPELINE_7f3a9c1d"

Route = Callable[
    [str, str, dict[str, str], dict[str, str], bytes],
    "MockResponse",
]


@dataclass(frozen=True)
class MockResponse:
    status: int = 200
    headers: tuple[tuple[str, str], ...] = (("Content-Type", "text/html; charset=utf-8"),)
    body: bytes = b""

    @classmethod
    def html(cls, body: str, *, status: int = 200) -> MockResponse:
        return cls(
            status=status,
            headers=(("Content-Type", "text/html; charset=utf-8"),),
            body=body.encode("utf-8"),
        )

    @classmethod
    def json(cls, body: str, *, status: int = 200) -> MockResponse:
        return cls(
            status=status,
            headers=(("Content-Type", "application/json"),),
            body=body.encode("utf-8"),
        )

    @classmethod
    def text(cls, body: str, *, status: int = 200) -> MockResponse:
        return cls(
            status=status,
            headers=(("Content-Type", "text/plain; charset=utf-8"),),
            body=body.encode("utf-8"),
        )


@dataclass(frozen=True)
class RecordedRequest:
    method: str
    path: str
    query: str
    headers: dict[str, str]
    body: bytes


@dataclass
class MockSite:
    """Threaded loopback HTTP server with scripted routes."""

    routes: dict[str, Route] = field(default_factory=dict)
    requests: list[RecordedRequest] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _server: ThreadingHTTPServer | None = field(default=None, repr=False)
    _thread: threading.Thread | None = field(default=None, repr=False)

    def add(self, path: str, route: Route) -> None:
        self.routes[path] = route

    def start(self) -> None:
        handler = _make_handler(self)
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._server = server
        self._thread = thread

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._server = None
        self._thread = None

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("mock site is not running")
        return int(self._server.server_address[1])

    def record(self, request: RecordedRequest) -> None:
        with self._lock:
            self.requests.append(request)

    def requested_paths(self) -> list[str]:
        with self._lock:
            return [request.path for request in self.requests]

    def requested_urls(self) -> list[str]:
        with self._lock:
            return [
                f"{request.path}?{request.query}" if request.query else request.path
                for request in self.requests
            ]

    async def sender(self, request: httpx.Request) -> httpx.Response:
        target = (
            f"http://127.0.0.1:{self.port}"
            f"{request.url.raw_path.decode('ascii', errors='replace')}"
        )
        async with httpx.AsyncClient(trust_env=False, timeout=10.0) as client:
            response = await client.request(
                request.method,
                target,
                headers=dict(request.headers),
                content=request.content,
            )
        return httpx.Response(
            status_code=response.status_code,
            headers=response.headers,
            content=response.content,
            request=request,
        )


def _make_handler(site: MockSite) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            self._handle("GET")

        def do_HEAD(self) -> None:
            self._handle("HEAD")

        def do_OPTIONS(self) -> None:
            self._handle("OPTIONS")

        def do_POST(self) -> None:
            self._handle("POST")

        def do_PUT(self) -> None:
            self._handle("PUT")

        def do_PATCH(self) -> None:
            self._handle("PATCH")

        def do_DELETE(self) -> None:
            self._handle("DELETE")

        def _handle(self, method: str) -> None:
            parsed = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            site.record(
                RecordedRequest(
                    method=method,
                    path=parsed.path,
                    query=parsed.query,
                    headers={key.lower(): value for key, value in self.headers.items()},
                    body=body,
                )
            )
            route = site.routes.get(parsed.path)
            if route is None:
                response = MockResponse.text("not found", status=404)
            else:
                response = route(
                    method,
                    parsed.path,
                    dict(parse_qsl(parsed.query, keep_blank_values=True)),
                    {key.lower(): value for key, value in self.headers.items()},
                    body,
                )
            self.send_response(response.status)
            for name, value in response.headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(response.body)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(response.body)

        def log_message(self, format: str, *args: Any) -> None:
            return None

    return Handler


async def _public_resolver(host: str, port: int) -> tuple[str, ...]:
    return (PUBLIC_IP,)


async def _no_sleep(seconds: float) -> None:
    return None


def make_client(
    site: MockSite,
    *,
    mode: ScanMode = ScanMode.SAFE,
    environment: TargetEnvironment = TargetEnvironment.STAGING,
    max_requests: int | None = None,
    requests_per_second: float | None = None,
) -> GuardedClient:
    policy = EgressPolicy(
        target=VerifiedTarget(
            domain=DOMAIN,
            environment=environment,
            ownership_verified=True,
            consent_granted=True,
        ),
        mode=mode,
        max_requests=max_requests,
        requests_per_second=requests_per_second,
    )
    guard = EgressGuard(
        policy,
        resolver=_public_resolver,
        clock=lambda: 0.0,
        sleeper=_no_sleep,
    )
    return GuardedClient(guard, site.sender)


@pytest.fixture
def site() -> Iterator[MockSite]:
    server = MockSite()
    server.start()
    try:
        yield server
    finally:
        server.stop()
