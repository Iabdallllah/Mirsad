"""On-demand GitHub App REST client for Blue Agent Draft PR creation.

Private keys and short-lived installation access tokens remain in memory only:
never logged, never persisted to disk/DB, and never surfaced in error payloads
(AGENTS.md §4, plan.md §11.1).
"""

from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import quote

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from mirsad_worker.patch_guard import PatchPathRejectedError, validate_patch_path
from mirsad_worker.sanitizer import sanitize_text

_REPO_FULL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_MIRSAD_FIX_BRANCH_RE = re.compile(r"^mirsad/fix-[a-z0-9][a-z0-9._-]{1,100}$")
_MAX_FETCH_FILE_BYTES = 128_000
_MAX_TREE_PATHS = 500


class GitHubAppClientError(Exception):
    """Safe, sanitized error raised on GitHub App REST failures."""

    def __init__(self, code: str, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = sanitize_text(message)[:400]
        self.status_code = status_code


@dataclass(frozen=True, slots=True)
class RepoFileContent:
    path: str
    sha: str
    text: str


@dataclass(frozen=True, slots=True)
class CreatedPullRequest:
    pr_number: int
    pr_url: str
    is_draft: bool
    head_branch: str
    head_sha: str | None


class GitHubPRClient(Protocol):
    """Protocol for offline stubs and live GitHub App REST API clients."""

    async def fetch_repo_tree(
        self, installation_id: int, repo_full_name: str, ref: str
    ) -> list[str]: ...

    async def fetch_file(
        self, installation_id: int, repo_full_name: str, path: str, ref: str
    ) -> RepoFileContent: ...

    async def get_branch_sha(
        self, installation_id: int, repo_full_name: str, branch: str
    ) -> str: ...

    async def create_branch(
        self, installation_id: int, repo_full_name: str, branch_name: str, base_sha: str
    ) -> None: ...

    async def update_file(
        self,
        installation_id: int,
        repo_full_name: str,
        *,
        path: str,
        content: str,
        branch_name: str,
        message: str,
        file_sha: str | None,
    ) -> str: ...

    async def create_draft_pr(
        self,
        installation_id: int,
        repo_full_name: str,
        *,
        title: str,
        body: str,
        head: str,
        base: str,
    ) -> CreatedPullRequest: ...


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _validate_repo_full_name(repo_full_name: str) -> str:
    clean = repo_full_name.strip()
    if not _REPO_FULL_NAME_RE.match(clean) or ".." in clean:
        raise GitHubAppClientError("invalid_repo_name", "Invalid GitHub repository name.")
    return clean


def _validate_fix_branch(branch_name: str) -> str:
    clean = branch_name.strip()
    if clean in {"main", "master"} or not _MIRSAD_FIX_BRANCH_RE.match(clean) or ".." in clean:
        raise GitHubAppClientError(
            "invalid_fix_branch",
            "Blue Agent may only push to mirsad/fix-* feature branches.",
        )
    return clean


def build_app_jwt(*, app_id: str, private_key_pem: str, now_epoch: int | None = None) -> str:
    """Sign a short-lived RS256 GitHub App JWT (<=10 min) via cryptography."""

    if not app_id.strip() or not private_key_pem.strip():
        raise GitHubAppClientError("github_app_not_configured", "GitHub App credentials missing.")

    normalized_pem = private_key_pem.replace("\\n", "\n").encode("utf-8")
    try:
        key = serialization.load_pem_private_key(normalized_pem, password=None)
    except Exception as exc:  # noqa: BLE001
        raise GitHubAppClientError(
            "github_app_key_invalid",
            "GitHub App private key could not be parsed.",
        ) from exc

    if not isinstance(key, rsa.RSAPrivateKey):
        raise GitHubAppClientError(
            "github_app_key_invalid",
            "GitHub App private key must be an RSA key.",
        )

    now = int(time.time()) if now_epoch is None else now_epoch
    header_b64 = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload_b64 = _b64url(
        json.dumps(
            {"iat": now - 60, "exp": now + 540, "iss": app_id.strip()},
            separators=(",", ":"),
        ).encode()
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header_b64}.{payload_b64}.{_b64url(signature)}"


class HttpxGitHubPRClient:
    """Async GitHub App REST client using httpx with optional test transport."""

    def __init__(
        self,
        *,
        app_id: str | None,
        private_key_pem: str | None,
        api_base_url: str = "https://api.github.com",
        timeout_seconds: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._app_id = (app_id or "").strip()
        self._private_key_pem = private_key_pem or ""
        self._api_base_url = api_base_url.rstrip("/")
        self._timeout_seconds = timeout_seconds
        self._transport = transport

    def _new_http_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self._api_base_url,
            timeout=httpx.Timeout(self._timeout_seconds),
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "Mirsad-BlueAgent/1.0",
            },
            transport=self._transport,
            follow_redirects=False,
        )

    async def _mint_installation_token(
        self, client: httpx.AsyncClient, installation_id: int
    ) -> str:
        jwt_token = build_app_jwt(
            app_id=self._app_id,
            private_key_pem=self._private_key_pem,
        )
        resp = await client.post(
            f"/app/installations/{installation_id}/access_tokens",
            headers={"Authorization": f"Bearer {jwt_token}"},
        )
        if resp.status_code not in {200, 201}:
            raise GitHubAppClientError(
                "github_token_mint_failed",
                f"GitHub rejected installation token request (HTTP {resp.status_code}).",
                status_code=resp.status_code,
            )
        data = resp.json()
        token = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise GitHubAppClientError(
                "github_token_mint_failed",
                "GitHub installation token response did not include a token.",
            )
        return token

    async def _authed_request(
        self,
        installation_id: int,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        expected_statuses: set[int] | None = None,
    ) -> dict[str, Any]:
        allowed = expected_statuses or {200}
        async with self._new_http_client() as client:
            token = await self._mint_installation_token(client, installation_id)
            resp = await client.request(
                method,
                path,
                params=params,
                json=json_body,
                headers={"Authorization": f"token {token}"},
            )
        if resp.status_code not in allowed:
            raise GitHubAppClientError(
                "github_api_error",
                f"GitHub API {method} {path} returned HTTP {resp.status_code}.",
                status_code=resp.status_code,
            )
        if not resp.content:
            return {}
        decoded = resp.json()
        return decoded if isinstance(decoded, dict) else {}

    async def fetch_repo_tree(
        self, installation_id: int, repo_full_name: str, ref: str
    ) -> list[str]:
        safe_repo = _validate_repo_full_name(repo_full_name)
        safe_ref = quote(ref.strip(), safe="")
        data = await self._authed_request(
            installation_id,
            "GET",
            f"/repos/{safe_repo}/git/trees/{safe_ref}",
            params={"recursive": "1"},
        )
        raw_tree = data.get("tree")
        if not isinstance(raw_tree, list):
            return []
        safe_paths: list[str] = []
        for entry in raw_tree:
            if not isinstance(entry, dict) or entry.get("type") != "blob":
                continue
            raw_path = entry.get("path")
            size = entry.get("size")
            if not isinstance(raw_path, str):
                continue
            if isinstance(size, int) and size > _MAX_FETCH_FILE_BYTES:
                continue
            try:
                safe_paths.append(validate_patch_path(raw_path))
            except PatchPathRejectedError:
                continue
            except Exception:  # noqa: BLE001
                continue
            if len(safe_paths) >= _MAX_TREE_PATHS:
                break
        return safe_paths

    async def fetch_file(
        self, installation_id: int, repo_full_name: str, path: str, ref: str
    ) -> RepoFileContent:
        safe_repo = _validate_repo_full_name(repo_full_name)
        safe_path = validate_patch_path(path)
        encoded_path = "/".join(quote(seg, safe="") for seg in safe_path.split("/"))
        data = await self._authed_request(
            installation_id,
            "GET",
            f"/repos/{safe_repo}/contents/{encoded_path}",
            params={"ref": ref.strip()},
        )
        if data.get("type") != "file":
            raise GitHubAppClientError("not_a_file", f"GitHub path {safe_path} is not a file.")
        raw_content = data.get("content")
        encoding = data.get("encoding")
        sha = data.get("sha")
        if not isinstance(raw_content, str) or encoding != "base64" or not isinstance(sha, str):
            raise GitHubAppClientError(
                "invalid_file_payload",
                f"Invalid file payload for {safe_path}.",
            )
        raw_bytes = base64.b64decode(raw_content.replace("\n", ""), validate=False)
        if len(raw_bytes) > _MAX_FETCH_FILE_BYTES or b"\x00" in raw_bytes:
            raise GitHubAppClientError(
                "file_too_large_or_binary",
                f"File {safe_path} is binary or exceeds {_MAX_FETCH_FILE_BYTES} bytes.",
            )
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GitHubAppClientError(
                "file_not_utf8",
                f"File {safe_path} is not valid UTF-8.",
            ) from exc
        return RepoFileContent(path=safe_path, sha=sha, text=text)

    async def get_branch_sha(
        self, installation_id: int, repo_full_name: str, branch: str
    ) -> str:
        safe_repo = _validate_repo_full_name(repo_full_name)
        safe_branch = quote(branch.strip(), safe="/")
        data = await self._authed_request(
            installation_id,
            "GET",
            f"/repos/{safe_repo}/git/ref/heads/{safe_branch}",
        )
        obj = data.get("object")
        sha = obj.get("sha") if isinstance(obj, dict) else None
        if not isinstance(sha, str) or not sha:
            raise GitHubAppClientError("branch_sha_missing", f"Missing SHA for branch {branch}.")
        return sha

    async def create_branch(
        self, installation_id: int, repo_full_name: str, branch_name: str, base_sha: str
    ) -> None:
        safe_repo = _validate_repo_full_name(repo_full_name)
        safe_branch = _validate_fix_branch(branch_name)
        await self._authed_request(
            installation_id,
            "POST",
            f"/repos/{safe_repo}/git/refs",
            json_body={"ref": f"refs/heads/{safe_branch}", "sha": base_sha.strip()},
            expected_statuses={201, 422},
        )

    async def update_file(
        self,
        installation_id: int,
        repo_full_name: str,
        *,
        path: str,
        content: str,
        branch_name: str,
        message: str,
        file_sha: str | None,
    ) -> str:
        safe_repo = _validate_repo_full_name(repo_full_name)
        safe_path = validate_patch_path(path)
        safe_branch = _validate_fix_branch(branch_name)
        encoded_path = "/".join(quote(seg, safe="") for seg in safe_path.split("/"))
        payload: dict[str, Any] = {
            "message": sanitize_text(message).strip()[:200] or f"Fix {safe_path}",
            "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
            "branch": safe_branch,
        }
        if file_sha:
            payload["sha"] = file_sha
        data = await self._authed_request(
            installation_id,
            "PUT",
            f"/repos/{safe_repo}/contents/{encoded_path}",
            json_body=payload,
            expected_statuses={200, 201},
        )
        commit = data.get("commit")
        sha = commit.get("sha") if isinstance(commit, dict) else None
        return sha if isinstance(sha, str) else ""

    async def create_draft_pr(
        self,
        installation_id: int,
        repo_full_name: str,
        *,
        title: str,
        body: str,
        head: str,
        base: str,
    ) -> CreatedPullRequest:
        safe_repo = _validate_repo_full_name(repo_full_name)
        safe_head = _validate_fix_branch(head)
        safe_base = base.strip()
        if not safe_base or safe_head == safe_base:
            raise GitHubAppClientError("invalid_base_branch", "Invalid PR base branch.")
        data = await self._authed_request(
            installation_id,
            "POST",
            f"/repos/{safe_repo}/pulls",
            json_body={
                "title": sanitize_text(title).strip()[:240],
                "body": sanitize_text(body),
                "head": safe_head,
                "base": safe_base,
                "draft": True,  # Hard invariant: human review/merge always required.
                "maintainer_can_modify": True,
            },
            expected_statuses={201},
        )
        pr_number = data.get("number")
        pr_url = data.get("html_url")
        if not isinstance(pr_number, int) or not isinstance(pr_url, str):
            raise GitHubAppClientError(
                "github_pr_invalid_response",
                "GitHub create PR response did not contain PR number and URL.",
            )
        head_obj = data.get("head")
        head_sha = head_obj.get("sha") if isinstance(head_obj, dict) else None
        return CreatedPullRequest(
            pr_number=pr_number,
            pr_url=sanitize_text(pr_url),
            is_draft=bool(data.get("draft", True)),
            head_branch=safe_head,
            head_sha=head_sha if isinstance(head_sha, str) else None,
        )
