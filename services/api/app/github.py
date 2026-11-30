"""GitHub App client, JWT signing, webhook HMAC verification, and install state helpers.

Security invariants (AGENTS.md §4, §5; plan.md §10.3, §11.1):
- Webhook signatures are verified with ``hmac.compare_digest`` against the raw
  request bytes before any JSON parsing.
- Payload sizes are bounded before buffering.
- GitHub App installation tokens are generated on demand in memory and NEVER
  persisted to Postgres, returned in API responses, or logged.
- GitHub REST API calls support dependency injection via ``app.state.github_client``
  so all unit, integration, and CI tests run 100% deterministically offline.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, Protocol, cast
from urllib.parse import urlparse

import httpx
import jwt
from fastapi import Request

from app.config import Settings
from app.errors import ApiError

_HEX_SIG_RE = re.compile(r"^sha256=([0-9a-fA-F]{64})$")
_GITHUB_API_VERSION = "2022-11-28"
_MAX_REPO_PAGES = 5


@dataclass(frozen=True)
class GitHubRepositoryInfo:
    repo_id: int
    repo_full_name: str
    default_branch: str | None
    is_private: bool


@dataclass(frozen=True)
class GitHubInstallationInfo:
    installation_id: int
    account_id: int | None
    account_login: str
    account_type: Literal["User", "Organization"]
    repository_selection: Literal["all", "selected"]
    permissions: dict[str, str]
    events: list[str]
    suspended: bool = False


class GitHubAppClient(Protocol):
    """Abstraction over GitHub App REST API calls (injectable for offline tests)."""

    async def get_installation(self, installation_id: int) -> GitHubInstallationInfo: ...

    async def list_installation_repositories(
        self, installation_id: int
    ) -> list[GitHubRepositoryInfo]: ...

    async def list_user_installations(self, oauth_code: str) -> list[int]: ...

    async def delete_installation(self, installation_id: int) -> None: ...


def compute_payload_sha256(raw_body: bytes) -> str:
    return hashlib.sha256(raw_body).hexdigest()


async def read_bounded_body(request: Request, *, max_bytes: int) -> bytes:
    """Read request body up to ``max_bytes`` to prevent webhook memory exhaustion."""

    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared = int(content_length.strip())
        except ValueError as exc:
            raise ApiError(400, "BAD_REQUEST", "Invalid Content-Length header.") from exc
        if declared < 0:
            raise ApiError(400, "BAD_REQUEST", "Invalid Content-Length header.")
        if declared > max_bytes:
            raise ApiError(
                413,
                "PAYLOAD_TOO_LARGE",
                f"Webhook payload exceeds maximum allowed size ({max_bytes} bytes).",
            )

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise ApiError(
                413,
                "PAYLOAD_TOO_LARGE",
                f"Webhook payload exceeds maximum allowed size ({max_bytes} bytes).",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def verify_github_webhook_signature(
    raw_body: bytes,
    signature_header: str | None,
    webhook_secret: str | None,
) -> None:
    """Verify ``X-Hub-Signature-256`` in constant time before parsing JSON."""

    if not webhook_secret or not webhook_secret.strip():
        raise ApiError(
            503,
            "DEPENDENCY_UNAVAILABLE",
            "GitHub webhook verification is not configured on this deployment.",
        )

    if not signature_header or not signature_header.strip():
        raise ApiError(
            401,
            "WEBHOOK_SIGNATURE_MISSING",
            "Missing X-Hub-Signature-256 header.",
        )

    match = _HEX_SIG_RE.fullmatch(signature_header.strip())
    if not match:
        raise ApiError(
            401,
            "WEBHOOK_SIGNATURE_INVALID",
            "Malformed X-Hub-Signature-256 header.",
        )

    provided = f"sha256={match.group(1).lower()}"
    digest = hmac.new(webhook_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    expected = f"sha256={digest}"

    if not hmac.compare_digest(expected, provided):
        raise ApiError(
            403,
            "WEBHOOK_SIGNATURE_INVALID",
            "Invalid GitHub webhook signature.",
        )


def normalize_pem(raw_pem: str) -> str:
    normalized = raw_pem.strip().replace("\\n", "\n")
    if "BEGIN" not in normalized or "PRIVATE KEY" not in normalized:
        raise ApiError(
            503,
            "DEPENDENCY_UNAVAILABLE",
            "GitHub App private key configuration is invalid.",
        )
    return normalized


def build_github_app_jwt(
    *,
    app_id: str,
    private_key_pem: str,
    now_ts: int | None = None,
) -> str:
    """Mint a short-lived RS256 GitHub App JWT (max 10 minutes per GitHub spec)."""

    now = now_ts if now_ts is not None else int(time.time())
    payload: dict[str, Any] = {
        "iat": now - 60,
        "exp": now + 540,
        "iss": str(app_id).strip(),
    }
    pem = normalize_pem(private_key_pem)
    token = jwt.encode(payload, pem, algorithm="RS256")
    return token if isinstance(token, str) else token.decode("utf-8")


def sign_github_install_state(
    *,
    workspace_id: str,
    user_id: str,
    signing_key: bytes,
    ttl_seconds: int = 900,
    now_ts: int | None = None,
) -> tuple[str, datetime]:
    """Create a workspace/user-bound HMAC state token for GitHub App installation."""

    now = now_ts if now_ts is not None else int(time.time())
    exp = now + ttl_seconds
    payload = {
        "w": workspace_id,
        "u": user_id,
        "n": secrets.token_urlsafe(16),
        "exp": exp,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(signing_key, f"v1.{b64}".encode("ascii"), hashlib.sha256).hexdigest()
    return f"v1.{b64}.{sig}", datetime.fromtimestamp(exp, tz=UTC)


def verify_github_install_state(
    state: str,
    *,
    workspace_id: str,
    user_id: str,
    signing_key: bytes,
    now_ts: int | None = None,
) -> None:
    """Verify signed GitHub App install state in constant time."""

    parts = state.strip().split(".")
    if len(parts) != 3 or parts[0] != "v1":
        raise ApiError(403, "INVALID_GITHUB_STATE", "Invalid GitHub installation state token.")
    _, b64, provided_sig = parts
    if not re.fullmatch(r"[0-9a-fA-F]{64}", provided_sig):
        raise ApiError(403, "INVALID_GITHUB_STATE", "Invalid GitHub installation state signature.")

    expected_sig = hmac.new(
        signing_key, f"v1.{b64}".encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected_sig, provided_sig.lower()):
        raise ApiError(403, "INVALID_GITHUB_STATE", "GitHub installation state signature mismatch.")

    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    try:
        decoded = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ApiError(403, "INVALID_GITHUB_STATE", "Malformed GitHub installation state.") from exc

    if not isinstance(decoded, dict):
        raise ApiError(403, "INVALID_GITHUB_STATE", "Malformed GitHub installation state.")

    now = now_ts if now_ts is not None else int(time.time())
    exp = decoded.get("exp")
    if not isinstance(exp, int) or exp < now:
        raise ApiError(
            403,
            "GITHUB_STATE_EXPIRED",
            "GitHub installation state expired. Restart the installation flow from Settings.",
        )

    if decoded.get("w") != workspace_id or decoded.get("u") != user_id:
        raise ApiError(
            403,
            "INVALID_GITHUB_STATE",
            "GitHub installation state does not match the active workspace owner.",
        )


def is_github_app_configured(request: Request, settings: Settings) -> bool:
    """Return True if GitHub App credentials or a test stub client are available."""

    if getattr(request.app.state, "github_client", None) is not None:
        return True
    return bool(
        settings.github_app_id
        and settings.github_app_id.strip()
        and settings.github_app_private_key
        and settings.github_app_private_key.strip()
    )


def build_github_install_url(slug: str, state: str) -> str:
    clean_slug = re.sub(r"[^a-zA-Z0-9-]", "", slug.strip())
    return f"https://github.com/apps/{clean_slug}/installations/new?state={state}"


def _validate_github_api_base(base_url: str, app_env: str) -> str:
    parsed = urlparse(base_url.strip())
    if parsed.username or parsed.password:
        raise ApiError(
            503, "DEPENDENCY_UNAVAILABLE", "GitHub API base URL must not carry credentials."
        )
    if app_env == "production" and parsed.scheme != "https":
        raise ApiError(503, "DEPENDENCY_UNAVAILABLE", "GitHub API base URL must use HTTPS.")
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ApiError(
            503, "DEPENDENCY_UNAVAILABLE", "GitHub API base URL configuration is invalid."
        )
    return base_url.strip().rstrip("/")


class HttpxGitHubAppClient:
    """Production GitHub App REST client using on-demand installation tokens."""

    def __init__(self, settings: Settings) -> None:
        if not settings.github_app_id or not settings.github_app_private_key:
            raise ApiError(
                503,
                "DEPENDENCY_UNAVAILABLE",
                "GitHub App credentials are not configured on this deployment.",
            )
        self._app_id = settings.github_app_id.strip()
        self._private_key = settings.github_app_private_key
        self._client_id = settings.github_client_id.strip() if settings.github_client_id else None
        self._client_secret = (
            settings.github_client_secret.strip() if settings.github_client_secret else None
        )
        self._api_base = _validate_github_api_base(settings.github_api_base_url, settings.app_env)

    def _app_headers(self) -> dict[str, str]:
        app_jwt = build_github_app_jwt(app_id=self._app_id, private_key_pem=self._private_key)
        return {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {app_jwt}",
            "X-GitHub-Api-Version": _GITHUB_API_VERSION,
            "User-Agent": "Mirsad-Security-App",
        }

    def _token_headers(self, token: str) -> dict[str, str]:
        return {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": _GITHUB_API_VERSION,
            "User-Agent": "Mirsad-Security-App",
        }

    def _raise_for_github_status(self, response: httpx.Response, context: str) -> None:
        if response.status_code == 404:
            raise ApiError(404, "GITHUB_INSTALLATION_NOT_FOUND", f"GitHub {context} was not found.")
        if response.status_code == 429 or (
            response.status_code == 403 and response.headers.get("x-ratelimit-remaining") == "0"
        ):
            raise ApiError(
                503,
                "GITHUB_RATE_LIMITED",
                "GitHub API rate limit reached. Retry shortly.",
            )
        if response.status_code in {401, 403}:
            raise ApiError(
                502,
                "GITHUB_AUTH_FAILED",
                "GitHub App authentication failed while contacting GitHub.",
            )
        if response.status_code >= 400:
            raise ApiError(
                502,
                "GITHUB_UPSTREAM_ERROR",
                f"GitHub API returned status {response.status_code} while querying {context}.",
            )

    async def _create_installation_token(
        self, client: httpx.AsyncClient, installation_id: int
    ) -> str:
        resp = await client.post(
            f"{self._api_base}/app/installations/{installation_id}/access_tokens",
            headers=self._app_headers(),
        )
        self._raise_for_github_status(resp, "installation token")
        body = resp.json()
        token = body.get("token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise ApiError(502, "GITHUB_UPSTREAM_ERROR", "GitHub did not issue an access token.")
        return token

    async def get_installation(self, installation_id: int) -> GitHubInstallationInfo:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            try:
                resp = await client.get(
                    f"{self._api_base}/app/installations/{installation_id}",
                    headers=self._app_headers(),
                )
            except httpx.HTTPError as exc:
                raise ApiError(
                    503, "DEPENDENCY_UNAVAILABLE", "Could not reach GitHub API."
                ) from exc
            self._raise_for_github_status(resp, "installation")
            data = resp.json()
        if not isinstance(data, dict):
            raise ApiError(502, "GITHUB_UPSTREAM_ERROR", "Unexpected GitHub installation response.")

        account = data.get("account") or {}
        raw_type = str(account.get("type") or "User")
        account_type: Literal["User", "Organization"] = (
            "Organization" if raw_type == "Organization" else "User"
        )
        raw_sel = str(data.get("repository_selection") or "selected")
        repo_sel: Literal["all", "selected"] = "all" if raw_sel == "all" else "selected"
        perms_raw = data.get("permissions")
        permissions = (
            {str(k): str(v) for k, v in perms_raw.items()}
            if isinstance(perms_raw, dict)
            else {}
        )
        events_raw = data.get("events")
        events = [str(e) for e in events_raw] if isinstance(events_raw, list) else []
        return GitHubInstallationInfo(
            installation_id=int(data.get("id") or installation_id),
            account_id=int(account["id"]) if account.get("id") is not None else None,
            account_login=str(account.get("login") or f"installation-{installation_id}"),
            account_type=account_type,
            repository_selection=repo_sel,
            permissions=permissions,
            events=events,
            suspended=data.get("suspended_at") is not None,
        )

    async def list_installation_repositories(
        self, installation_id: int
    ) -> list[GitHubRepositoryInfo]:
        repos: list[GitHubRepositoryInfo] = []
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            try:
                token = await self._create_installation_token(client, installation_id)
                for page in range(1, _MAX_REPO_PAGES + 1):
                    resp = await client.get(
                        f"{self._api_base}/installation/repositories",
                        params={"per_page": 100, "page": page},
                        headers=self._token_headers(token),
                    )
                    self._raise_for_github_status(resp, "installation repositories")
                    payload = resp.json()
                    batch = payload.get("repositories") if isinstance(payload, dict) else None
                    if not isinstance(batch, list) or not batch:
                        break
                    for item in batch:
                        if not isinstance(item, dict):
                            continue
                        repo_id = item.get("id")
                        full_name = item.get("full_name")
                        if not isinstance(repo_id, int) or not isinstance(full_name, str):
                            continue
                        default_branch = item.get("default_branch")
                        repos.append(
                            GitHubRepositoryInfo(
                                repo_id=repo_id,
                                repo_full_name=full_name,
                                default_branch=(
                                    str(default_branch) if default_branch is not None else None
                                ),
                                is_private=bool(item.get("private", False)),
                            )
                        )
                    if len(batch) < 100:
                        break
            except httpx.HTTPError as exc:
                raise ApiError(
                    503, "DEPENDENCY_UNAVAILABLE", "Could not reach GitHub API."
                ) from exc
        return repos

    async def list_user_installations(self, oauth_code: str) -> list[int]:
        if not self._client_id or not self._client_secret:
            raise ApiError(
                503,
                "DEPENDENCY_UNAVAILABLE",
                "GitHub OAuth client credentials are not configured.",
            )
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            try:
                token_resp = await client.post(
                    "https://github.com/login/oauth/access_token",
                    headers={"Accept": "application/json", "User-Agent": "Mirsad-Security-App"},
                    data={
                        "client_id": self._client_id,
                        "client_secret": self._client_secret,
                        "code": oauth_code,
                    },
                )
                if token_resp.status_code >= 400:
                    raise ApiError(403, "GITHUB_AUTH_FAILED", "GitHub OAuth code exchange failed.")
                token_json = token_resp.json()
                user_token = (
                    token_json.get("access_token") if isinstance(token_json, dict) else None
                )
                if not isinstance(user_token, str) or not user_token:
                    raise ApiError(403, "GITHUB_AUTH_FAILED", "GitHub OAuth code was rejected.")

                inst_resp = await client.get(
                    f"{self._api_base}/user/installations",
                    params={"per_page": 100},
                    headers=self._token_headers(user_token),
                )
                self._raise_for_github_status(inst_resp, "user installations")
                body = inst_resp.json()
            except httpx.HTTPError as exc:
                raise ApiError(
                    503, "DEPENDENCY_UNAVAILABLE", "Could not reach GitHub API."
                ) from exc

        installations = body.get("installations") if isinstance(body, dict) else []
        ids: list[int] = []
        if isinstance(installations, list):
            for inst in installations:
                if isinstance(inst, dict) and isinstance(inst.get("id"), int):
                    ids.append(cast(int, inst["id"]))
        return ids

    async def delete_installation(self, installation_id: int) -> None:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            try:
                resp = await client.delete(
                    f"{self._api_base}/app/installations/{installation_id}",
                    headers=self._app_headers(),
                )
            except httpx.HTTPError as exc:
                raise ApiError(
                    503, "DEPENDENCY_UNAVAILABLE", "Could not reach GitHub API."
                ) from exc
            if resp.status_code == 404:
                return
            self._raise_for_github_status(resp, "installation deletion")


def resolve_github_client(request: Request, *, required: bool = True) -> GitHubAppClient | None:
    """Return injected test client or production HttpxGitHubAppClient."""

    injected = getattr(request.app.state, "github_client", None)
    if injected is not None:
        return cast(GitHubAppClient, injected)

    settings: Settings = request.app.state.settings
    if settings.github_app_id and settings.github_app_private_key:
        return HttpxGitHubAppClient(settings)

    if required:
        raise ApiError(
            503,
            "DEPENDENCY_UNAVAILABLE",
            "GitHub App integration is not configured on this deployment.",
        )
    return None
