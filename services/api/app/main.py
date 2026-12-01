"""Mirsad FastAPI application (Phase 0–2).

Scope: health/readiness, Supabase JWT validation, GET /me, domain onboarding,
ownership verification, consent recording, test credential encryption, scan
dispatch/cancellation/events, and sanitized findings APIs.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from app.auth import JwtValidator
from app.config import get_settings, resolve_cors_origins
from app.db import lifespan_pool
from app.errors import register_error_handlers
from app.logging import configure_api_logging
from app.routers import domains, findings, github, health, me, patches, scans, webhooks


def create_app() -> FastAPI:
    configure_api_logging()
    settings = get_settings()
    is_prod = settings.app_env.strip().lower() == "production"
    allowed_origins = resolve_cors_origins(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = settings
        app.state.jwt_validator = JwtValidator(settings)
        async with lifespan_pool(app, settings):
            yield

    app = FastAPI(
        title="Mirsad API",
        version="0.0.0",
        lifespan=lifespan,
        docs_url="/docs" if not is_prod else None,
        redoc_url=None,
        openapi_url="/openapi.json" if not is_prod else None,
    )
    app.state.settings = settings

    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Request-Id"],
        expose_headers=["X-Request-Id", "Content-Disposition"],
    )

    @app.middleware("http")
    async def request_id_middleware(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["x-request-id"] = request_id
        response.headers.setdefault("x-content-type-options", "nosniff")
        response.headers.setdefault("referrer-policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("x-frame-options", "DENY")
        response.headers.setdefault(
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), browsing-topics=()",
        )
        if is_prod:
            response.headers.setdefault(
                "strict-transport-security",
                "max-age=63072000; includeSubDomains",
            )
        if is_prod or request.url.path != "/docs":
            response.headers.setdefault(
                "content-security-policy",
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
        return response

    register_error_handlers(app)
    app.include_router(health.router)
    app.include_router(me.router)
    app.include_router(domains.router)
    app.include_router(scans.router)
    app.include_router(findings.router)
    app.include_router(patches.router)
    app.include_router(github.router)
    app.include_router(webhooks.router)
    return app


app = create_app()
