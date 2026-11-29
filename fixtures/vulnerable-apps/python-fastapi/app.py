"""Vulnerable + negative-control Python FastAPI fixture for the Phase 1 Golden Suite.

Exposes 9 planted OWASP Web & API Top 10 vulnerabilities alongside 5 hardened
negative-control endpoints when ``hardened=False``, and only the hardened
negative-control surface when ``hardened=True``.

All values are synthetic fixture records; no real secrets are included.
"""

from __future__ import annotations

import html
import sqlite3
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

_PRODUCTS = (
    (1, "Widget Alpha", "hardware", 19.99),
    (2, "Widget Beta", "hardware", 29.99),
    (3, "Notebook One", "stationery", 9.50),
)

_CATALOG = (
    (1, "books", "AppSec Handbook", "Practical defensive patterns for web services."),
    (2, "books", "API Security Guide", "Authorization and schema validation checklist."),
    (3, "books", "HTTP Hardening Notes", "Headers, cookies, and transport security basics."),
    (4, "books", "Threat Modeling Primer", "Structured security review workflows."),
)

_ORDERS = {
    "1": {"id": 1, "owner": "alice", "total": 120.50, "status": "shipped"},
    "2": {"id": 2, "owner": "bob", "total": 990.00, "status": "processing"},
}

_INVOICES = {
    "1": {"account_id": 1, "invoice_number": "INV-1001", "amount": 420.00, "currency": "USD"},
    "2": {"account_id": 2, "invoice_number": "INV-2002", "amount": 815.00, "currency": "USD"},
}


def _init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE products (id INTEGER, name TEXT, category TEXT, price REAL)")
    conn.executemany("INSERT INTO products VALUES (?, ?, ?, ?)", _PRODUCTS)
    conn.execute("CREATE TABLE catalog (id INTEGER, section TEXT, title TEXT, summary TEXT)")
    conn.executemany("INSERT INTO catalog VALUES (?, ?, ?, ?)", _CATALOG)
    conn.commit()
    return conn


def create_app(*, hardened: bool = False) -> FastAPI:
    """Build the FastAPI Golden fixture app."""

    app = FastAPI(title="Mirsad Golden FastAPI Fixture", version="0.1.0")
    db = _init_db()

    @app.middleware("http")
    async def add_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
        content_type = response.headers.get("content-type", "")
        if "text/html" in content_type.lower():
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; frame-ancestors 'none'",
            )
            response.headers.setdefault("X-Frame-Options", "DENY")
        return response

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        if hardened:
            links = [
                '<a href="/api/safe/products?q=widget">Safe Products</a>',
                '<a href="/safe/echo?message=hello">Safe Echo</a>',
                '<a href="/api/safe/orders/1">Safe Orders</a>',
                '<a href="/api/safe/invoices?account_id=1">Safe Invoices</a>',
                '<a href="/safe/session">Safe Session</a>',
            ]
        else:
            links = [
                '<a href="/api/products?q=widget">Products</a>',
                '<a href="/api/catalog?category=books">Catalog</a>',
                '<a href="/search?query=hello">Search</a>',
                '<a href="/api/orders/1">Orders</a>',
                '<a href="/api/invoices?account_id=1">Invoices</a>',
                '<a href="/api/account/export">Account Export</a>',
                '<a href="/session/issue">Session Issue</a>',
                '<a href="/api/safe/products?q=widget">Safe Products</a>',
                '<a href="/safe/echo?message=hello">Safe Echo</a>',
                '<a href="/api/safe/orders/1">Safe Orders</a>',
                '<a href="/api/safe/invoices?account_id=1">Safe Invoices</a>',
                '<a href="/safe/session">Safe Session</a>',
            ]
        return HTMLResponse(
            "<html><body><h1>FastAPI Fixture</h1>" + "".join(links) + "</body></html>"
        )

    # --- 5 Hardened Negative Control Endpoints (always registered) ---

    @app.get("/api/safe/products")
    def safe_products(q: str = Query(default="widget")) -> JSONResponse:
        rows = db.execute(
            "SELECT id, name, price FROM products WHERE name LIKE ?",
            (f"%{q}%",),
        ).fetchall()
        return JSONResponse(
            {
                "items": [
                    {"id": row[0], "name": row[1], "price": row[2]}
                    for row in rows
                ]
            }
        )

    @app.get("/safe/echo", response_class=HTMLResponse)
    def safe_echo(message: str = Query(default="hello")) -> HTMLResponse:
        escaped = html.escape(message, quote=True)
        return HTMLResponse(f"<html><body><p>Echo: {escaped}</p></body></html>")

    @app.get("/api/safe/orders/{order_id}")
    def safe_orders(order_id: int) -> JSONResponse:
        return JSONResponse(
            {"error": "authentication required", "order_id": order_id},
            status_code=401,
        )

    @app.get("/api/safe/invoices")
    def safe_invoices(account_id: str = Query(default="1")) -> JSONResponse:
        return JSONResponse(
            {"error": "forbidden", "account_id": account_id},
            status_code=403,
        )

    @app.get("/safe/session")
    def safe_session() -> JSONResponse:
        response = JSONResponse({"status": "ok", "session": "issued"})
        response.set_cookie(
            key="sid",
            value="fixture-safe-session",
            path="/",
            httponly=True,
            secure=True,
            samesite="lax",
        )
        return response

    if hardened:
        return app

    # --- 9 Planted OWASP Web & API Top 10 Vulnerabilities ---

    @app.get("/api/products")
    def vulnerable_products(q: str = Query(default="1")) -> JSONResponse:
        sql = f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%'"
        try:
            rows = db.execute(sql).fetchall()
        except sqlite3.Error as exc:
            return JSONResponse(
                {"detail": f"sqlite3.OperationalError: {exc}"},
                status_code=500,
            )
        return JSONResponse(
            {
                "items": [
                    {"id": row[0], "name": row[1], "price": row[2]}
                    for row in rows
                ]
            }
        )

    @app.get("/api/catalog")
    def vulnerable_catalog(category: str = Query(default="1")) -> JSONResponse:
        sql = f"SELECT id, title, summary FROM catalog WHERE section != '{category}'"
        try:
            rows = db.execute(sql).fetchall()
        except sqlite3.Error:
            # Blind SQLi: database errors are swallowed rather than returned.
            return JSONResponse({"items": []})
        return JSONResponse(
            {
                "items": [
                    {"id": row[0], "title": row[1], "summary": row[2]}
                    for row in rows
                ]
            }
        )

    @app.get("/search", response_class=HTMLResponse)
    def vulnerable_search(query: str = Query(default="hello")) -> HTMLResponse:
        return HTMLResponse(
            f"<html><body><h1>Search Results</h1><p>Query: {query}</p></body></html>"
        )

    @app.get("/api/orders/{order_id}")
    def vulnerable_orders(order_id: str) -> JSONResponse:
        record = _ORDERS.get(order_id)
        if record is None:
            return JSONResponse({"error": "order not found"}, status_code=404)
        return JSONResponse(record)

    @app.get("/api/invoices")
    def vulnerable_invoices(account_id: str = Query(default="1")) -> JSONResponse:
        if not account_id.isdigit():
            return JSONResponse({"error": "invalid account_id"}, status_code=400)
        record = _INVOICES.get(account_id)
        if record is None:
            return JSONResponse({"error": "invoice not found"}, status_code=404)
        return JSONResponse(record)

    @app.get("/api/account/export")
    def vulnerable_cors_export(request: Request) -> JSONResponse:
        origin = request.headers.get("origin", "*")
        return JSONResponse(
            {"exported": True, "records": 2},
            headers={
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            },
        )

    @app.get("/.env", include_in_schema=False)
    def exposed_env() -> PlainTextResponse:
        return PlainTextResponse(
            "APP_MODE=fixture\n"
            "FIXTURE_PLACEHOLDER_TOKEN=fixture-dummy-token-value\n"
            "SESSION_SIGNING_KEY=fixture-dummy-key-value\n"
        )

    @app.get("/.git/config", include_in_schema=False)
    def exposed_git_config() -> PlainTextResponse:
        return PlainTextResponse(
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
        )

    @app.get("/session/issue")
    def vulnerable_cookie() -> JSONResponse:
        response = JSONResponse({"status": "issued"})
        # Intentionally insecure: missing HttpOnly and Secure.
        response.headers["Set-Cookie"] = "sid=fixture-weak-session; Path=/"
        return response

    return app
