"""Unit tests for FastAPI defensive security headers and strict non-wildcard CORS."""

from __future__ import annotations

import pytest
from conftest import UNIT_JWT_SECRET
from httpx import ASGITransport, AsyncClient

from app.config import Settings, resolve_cors_origins
from app.main import create_app


def test_resolve_cors_origins_rejects_wildcards_and_insecure_production_origins() -> None:
    for bad_origin in ("*", "https://*.example.com", "https://app.example.com/path", "ftp://app"):
        settings = Settings(
            app_env="development",
            cors_origins=bad_origin,
            _env_file=None,  # type: ignore[call-arg]
        )
        with pytest.raises(ValueError):
            resolve_cors_origins(settings)

    prod_http = Settings(
        app_env="production",
        cors_origins="http://app.mirsad.example",
        _env_file=None,  # type: ignore[call-arg]
    )
    with pytest.raises(ValueError, match="HTTPS"):
        resolve_cors_origins(prod_http)

    prod_empty = Settings(
        app_env="production",
        cors_origins=None,
        _env_file=None,  # type: ignore[call-arg]
    )
    assert resolve_cors_origins(prod_empty) == []

    prod_valid = Settings(
        app_env="production",
        cors_origins="https://app.mirsad.example/",
        _env_file=None,  # type: ignore[call-arg]
    )
    assert resolve_cors_origins(prod_valid) == ["https://app.mirsad.example"]


async def test_api_emits_defensive_headers_and_enforces_strict_cors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", UNIT_JWT_SECRET)
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.setenv("CORS_ORIGINS", "https://app.mirsad.example")

    app = create_app()
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            allowed = await client.get(
                "/health", headers={"Origin": "https://app.mirsad.example"}
            )
            assert allowed.status_code == 200
            assert allowed.headers["access-control-allow-origin"] == "https://app.mirsad.example"
            assert allowed.headers["access-control-allow-origin"] != "*"
            assert "access-control-allow-credentials" not in allowed.headers
            assert allowed.headers["x-content-type-options"] == "nosniff"
            assert allowed.headers["referrer-policy"] == "strict-origin-when-cross-origin"
            assert allowed.headers["x-frame-options"] == "DENY"
            assert (
                allowed.headers["strict-transport-security"]
                == "max-age=63072000; includeSubDomains"
            )
            assert "frame-ancestors 'none'" in allowed.headers["content-security-policy"]

            disallowed = await client.get(
                "/health", headers={"Origin": "https://evil.example"}
            )
            assert disallowed.status_code == 200
            assert "access-control-allow-origin" not in disallowed.headers

            preflight_bad = await client.options(
                "/api/v1/me",
                headers={
                    "Origin": "https://evil.example",
                    "Access-Control-Request-Method": "GET",
                },
            )
            assert preflight_bad.status_code == 400
            assert "access-control-allow-origin" not in preflight_bad.headers

            preflight_ok = await client.options(
                "/api/v1/me",
                headers={
                    "Origin": "https://app.mirsad.example",
                    "Access-Control-Request-Method": "GET",
                },
            )
            assert preflight_ok.status_code == 200
            assert (
                preflight_ok.headers["access-control-allow-origin"]
                == "https://app.mirsad.example"
            )
            assert preflight_ok.headers["x-content-type-options"] == "nosniff"
