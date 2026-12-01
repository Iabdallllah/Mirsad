"""API configuration — environment variables per plan.md §12.2.

Values come from the environment / platform secret store; nothing is
hard-coded. Missing optional integrations stay None until their phase lands.
"""

from __future__ import annotations

from urllib.parse import urlparse

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = "development"
    api_base_url: str = "http://localhost:8000"
    cors_origins: str | None = None

    database_url: str | None = None
    supabase_url: str | None = None
    supabase_anon_key: str | None = None
    # Server-only. Never exposed to clients, logs, or error bodies.
    supabase_service_role_key: str | None = None
    supabase_jwt_secret: str | None = None
    supabase_jwks_url: str | None = None

    # Server-only AES-256-GCM key for customer test credentials (plan.md §9.4).
    encryption_key: str | None = None
    # Active Rules of Engagement version recorded during domain consent.
    consent_version: str = "2026-11-v1"

    # GitHub App & webhooks (plan.md §11.1, §12.2). Server-only secrets.
    github_app_id: str | None = None
    github_app_slug: str | None = None
    github_app_private_key: str | None = None
    github_client_id: str | None = None
    github_client_secret: str | None = None
    github_webhook_secret: str | None = None
    github_api_base_url: str = "https://api.github.com"
    github_webhook_max_bytes: int = 1_048_576

    sentry_dsn: str | None = None


def resolve_cors_origins(settings: Settings) -> list[str]:
    """Parse and validate strict non-wildcard CORS origins from settings.

    In non-production environments when ``CORS_ORIGINS`` is unset, allow only
    the local Next.js dev origins. In production, default to denying all
    cross-origin browser requests unless explicit HTTPS origins are provided.
    Wildcards (``*``) are unconditionally rejected.
    """

    raw = (settings.cors_origins or "").strip()
    is_prod = settings.app_env.strip().lower() == "production"
    if not raw:
        if is_prod:
            return []
        return ["http://localhost:3000", "http://127.0.0.1:3000"]

    origins: list[str] = []
    for item in raw.split(","):
        origin = item.strip().rstrip("/")
        if not origin:
            continue
        if "*" in origin:
            raise ValueError("Wildcard CORS origins are strictly forbidden.")
        parsed = urlparse(origin)
        if parsed.username or parsed.password or not parsed.netloc:
            raise ValueError(f"Invalid CORS origin: {origin!r}")
        if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
            raise ValueError(
                f"CORS origin must not contain a path, query, or fragment: {origin!r}"
            )
        if is_prod and parsed.scheme != "https":
            raise ValueError(f"Production CORS origins must use HTTPS: {origin!r}")
        if not is_prod and parsed.scheme not in {"http", "https"}:
            raise ValueError(f"CORS origin must use http or https: {origin!r}")
        canonical = f"{parsed.scheme}://{parsed.netloc}"
        if canonical not in origins:
            origins.append(canonical)
    return origins


def get_settings() -> Settings:
    return Settings()
