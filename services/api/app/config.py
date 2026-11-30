"""API configuration — environment variables per plan.md §12.2.

Values come from the environment / platform secret store; nothing is
hard-coded. Missing optional integrations stay None until their phase lands.
"""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = "development"
    api_base_url: str = "http://localhost:8000"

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


def get_settings() -> Settings:
    return Settings()
