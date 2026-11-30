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

from app.auth import JwtValidator
from app.config import get_settings
from app.db import lifespan_pool
from app.errors import register_error_handlers
from app.logging import configure_api_logging
from app.routers import domains, findings, github, health, me, patches, scans, webhooks


def create_app() -> FastAPI:
    configure_api_logging()
    settings = get_settings()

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
        docs_url="/docs" if settings.app_env != "production" else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.app_env != "production" else None,
    )
    app.state.settings = settings

    @app.middleware("http")
    async def request_id_middleware(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["x-request-id"] = request_id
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
