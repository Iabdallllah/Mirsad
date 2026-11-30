"""Worker configuration — defaults per plan.md §12.3.

Hard caps are product safety requirements (AGENTS.md §6); defaults must
match the plan and may only be tightened, never loosened, by environment.
"""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict

_MAX_DURATION_MIN = 15
_MAX_TOKENS = 100_000
_MAX_LLM_CALLS = 25
_MAX_REQUESTS_SAFE = 300
_MAX_REQUESTS_DEEP = 600
_MAX_CONCURRENCY = 3


class WorkerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = "development"
    database_url: str | None = None
    encryption_key: str | None = None
    litellm_config_path: str | None = None

    scan_max_duration_min: int = _MAX_DURATION_MIN
    scan_max_tokens: int = _MAX_TOKENS
    scan_max_llm_calls: int = _MAX_LLM_CALLS
    scan_max_requests_safe: int = _MAX_REQUESTS_SAFE
    scan_max_requests_deep: int = _MAX_REQUESTS_DEEP
    worker_concurrency: int = 2
    worker_lease_timeout_sec: int = 120

    worker_id: str | None = None
    worker_poll_interval_sec: float = 2.0
    worker_heartbeat_interval_sec: float = 30.0
    worker_shutdown_grace_sec: float = 30.0

    github_app_id: str | None = None
    github_app_private_key: str | None = None
    github_api_base_url: str = "https://api.github.com"
    patch_max_duration_sec: float = 120.0
    patch_max_llm_calls: int = 5

    @property
    def effective_max_duration_sec(self) -> float:
        minutes = min(max(self.scan_max_duration_min, 1), _MAX_DURATION_MIN)
        return float(minutes * 60)

    @property
    def effective_max_tokens(self) -> int:
        return min(max(self.scan_max_tokens, 1), _MAX_TOKENS)

    @property
    def effective_max_llm_calls(self) -> int:
        return min(max(self.scan_max_llm_calls, 1), _MAX_LLM_CALLS)

    @property
    def effective_max_requests_safe(self) -> int:
        return min(max(self.scan_max_requests_safe, 1), _MAX_REQUESTS_SAFE)

    @property
    def effective_max_requests_deep(self) -> int:
        return min(max(self.scan_max_requests_deep, 1), _MAX_REQUESTS_DEEP)

    @property
    def effective_concurrency(self) -> int:
        return min(max(self.worker_concurrency, 1), _MAX_CONCURRENCY)

    @property
    def effective_lease_timeout_sec(self) -> int:
        return max(self.worker_lease_timeout_sec, 10)
