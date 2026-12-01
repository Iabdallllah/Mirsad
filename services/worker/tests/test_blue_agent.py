"""Unit tests for BlueAgent LangGraph workflow and HttpxGitHubPRClient."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from mirsad_worker.agents import BLUE_PHASE_SEQUENCE, BlueAgent, PatchTargetContext
from mirsad_worker.github_app import (
    CreatedPullRequest,
    GitHubAppClientError,
    HttpxGitHubPRClient,
    RepoFileContent,
    build_app_jwt,
)
from mirsad_worker.llm import LLMBudget, LLMRequest, LLMRouter, MockLLMProvider


@dataclass
class FakeGitHubPRClient:
    files: dict[str, RepoFileContent]
    branches: dict[str, str] = field(default_factory=lambda: {"main": "base-sha-001"})
    updated_files: list[dict[str, Any]] = field(default_factory=list)
    created_prs: list[dict[str, Any]] = field(default_factory=list)

    async def fetch_repo_tree(
        self, installation_id: int, repo_full_name: str, ref: str
    ) -> list[str]:
        return sorted(self.files.keys())

    async def fetch_file(
        self, installation_id: int, repo_full_name: str, path: str, ref: str
    ) -> RepoFileContent:
        return self.files[path]

    async def get_branch_sha(
        self, installation_id: int, repo_full_name: str, branch: str
    ) -> str:
        return self.branches[branch]

    async def create_branch(
        self, installation_id: int, repo_full_name: str, branch_name: str, base_sha: str
    ) -> None:
        self.branches[branch_name] = base_sha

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
        self.updated_files.append(
            {
                "path": path,
                "content": content,
                "branch": branch_name,
                "message": message,
                "file_sha": file_sha,
            }
        )
        return "commit-sha-999"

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
        self.created_prs.append(
            {
                "title": title,
                "body": body,
                "head": head,
                "base": base,
                "draft": True,
            }
        )
        return CreatedPullRequest(
            pr_number=42,
            pr_url=f"https://github.com/{repo_full_name}/pull/42",
            is_draft=True,
            head_branch=head,
            head_sha="commit-sha-999",
        )


def _patch_ctx(**overrides: object) -> PatchTargetContext:
    defaults: dict[str, object] = {
        "patch_id": "12345678-1111-2222-3333-444444444444",
        "workspace_id": "aaaaaaaa-1111-2222-3333-444444444444",
        "finding_id": "bbbbbbbb-1111-2222-3333-444444444444",
        "domain_id": "cccccccc-1111-2222-3333-444444444444",
        "domain_name": "staging.example.com",
        "domain_verification_status": "verified",
        "repo_connection_id": "dddddddd-1111-2222-3333-444444444444",
        "installation_id": 987654,
        "installation_status": "connected",
        "repo_full_name": "acme/web-app",
        "repo_status": "connected",
        "default_branch": "main",
        "vuln_type": "sql_injection",
        "severity": "critical",
        "confidence": "confirmed",
        "title": "SQL injection in /api/items search query",
        "description": "Unsanitized q query parameter.",
        "impact": "Data disclosure via injected SQL.",
        "owasp_category": "A03:2021 - Injection",
        "endpoint_path": "/api/items",
        "http_method": "GET",
        "parameter": "q",
        "evidence": {"kind": "sql_injection", "request_url": "https://staging.example.com/api/items"},
        "user_note": "Keep existing JSON response schema unchanged.",
    }
    defaults.update(overrides)
    return PatchTargetContext(**defaults)  # type: ignore[arg-type]


def _generate_rsa_pem() -> tuple[str, rsa.RSAPrivateKey]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    return pem, private_key


def test_build_app_jwt_produces_verifiable_rs256_token() -> None:
    pem, key = _generate_rsa_pem()
    jwt_token = build_app_jwt(app_id="12345", private_key_pem=pem, now_epoch=1_700_000_000)
    parts = jwt_token.split(".")
    assert len(parts) == 3

    def _pad(s: str) -> bytes:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

    header = json.loads(_pad(parts[0]))
    payload = json.loads(_pad(parts[1]))
    assert header == {"alg": "RS256", "typ": "JWT"}
    assert payload["iss"] == "12345"
    assert payload["exp"] - payload["iat"] == 600

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    key.public_key().verify(_pad(parts[2]), signing_input, padding.PKCS1v15(), hashes.SHA256())


async def test_httpx_github_pr_client_draft_pr_and_protected_path_filter() -> None:
    pem, _ = _generate_rsa_pem()
    seen_requests: list[tuple[str, str, dict[str, Any] | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        seen_requests.append((request.method, request.url.path, body))
        if request.url.path == "/app/installations/777/access_tokens":
            return httpx.Response(201, json={"token": "ghs_ephemeral_token"})
        if request.url.path == "/repos/acme/app/git/trees/main":
            return httpx.Response(
                200,
                json={
                    "tree": [
                        {"type": "blob", "path": ".env", "size": 20},
                        {"type": "blob", "path": ".github/workflows/ci.yml", "size": 100},
                        {"type": "blob", "path": "app/items.py", "size": 120},
                    ]
                },
            )
        if request.method == "GET" and request.url.path == "/repos/acme/app/contents/app/items.py":
            encoded = base64.b64encode(b"x = 1\n").decode("ascii")
            return httpx.Response(
                200,
                json={"type": "file", "sha": "blob-1", "encoding": "base64", "content": encoded},
            )
        if request.url.path == "/repos/acme/app/git/ref/heads/main":
            return httpx.Response(200, json={"object": {"sha": "main-sha-1"}})
        if request.url.path == "/repos/acme/app/git/refs":
            return httpx.Response(201, json={"ref": "refs/heads/mirsad/fix-123-sqli"})
        if request.method == "PUT":
            return httpx.Response(200, json={"commit": {"sha": "head-sha-2"}})
        if request.url.path == "/repos/acme/app/pulls":
            return httpx.Response(
                201,
                json={
                    "number": 9,
                    "html_url": "https://github.com/acme/app/pull/9",
                    "draft": True,
                    "head": {"sha": "head-sha-2"},
                },
            )
        return httpx.Response(404)

    client = HttpxGitHubPRClient(
        app_id="555",
        private_key_pem=pem,
        transport=httpx.MockTransport(handler),
    )
    paths = await client.fetch_repo_tree(777, "acme/app", "main")
    assert paths == ["app/items.py"]

    content = await client.fetch_file(777, "acme/app", "app/items.py", "main")
    assert content.text == "x = 1\n"

    sha = await client.get_branch_sha(777, "acme/app", "main")
    assert sha == "main-sha-1"

    await client.create_branch(777, "acme/app", "mirsad/fix-123-sqli", sha)
    commit_sha = await client.update_file(
        777,
        "acme/app",
        path="app/items.py",
        content="x = 2\n",
        branch_name="mirsad/fix-123-sqli",
        message="Fix bug",
        file_sha="blob-1",
    )
    assert commit_sha == "head-sha-2"

    pr = await client.create_draft_pr(
        777,
        "acme/app",
        title="[Mirsad Fix] Harden query",
        body="Details",
        head="mirsad/fix-123-sqli",
        base="main",
    )
    assert pr.pr_number == 9
    assert pr.is_draft is True
    pull_reqs = [b for m, p, b in seen_requests if m == "POST" and p.endswith("/pulls")]
    assert len(pull_reqs) == 1
    assert pull_reqs[0] is not None and pull_reqs[0]["draft"] is True

    with pytest.raises(GitHubAppClientError):
        await client.create_branch(777, "acme/app", "main", "base-sha")


async def test_blue_agent_creates_sanitized_draft_pr_and_blocks_bad_preconditions() -> None:
    vuln_code = (
        "def find_items(cursor, q: str):\n"
        '    sql = f"SELECT id, name FROM items WHERE name = \'{q}\'"\n'
        "    return cursor.execute(sql)\n"
    )
    fake_gh = FakeGitHubPRClient(
        files={
            "app/routes/items.py": RepoFileContent(
                path="app/routes/items.py",
                sha="orig-sha",
                text=vuln_code,
            )
        }
    )

    seen_requests: list[LLMRequest] = []

    def responder(req: LLMRequest) -> dict[str, object]:
        seen_requests.append(req)
        return {
            "pr_title": "Parameterize SQL query in /api/items",
            "commit_message": "Parameterize query in app/routes/items.py",
            "explanation": "Replaces string interpolation with parameterized SQL placeholders.",
            "testing_instructions": "Run pytest on items search route with quote payloads.",
            "edits": [
                {
                    "path": "app/routes/items.py",
                    "unified_diff": (
                        "@@ -1,3 +1,3 @@\n"
                        " def find_items(cursor, q: str):\n"
                        '-    sql = f"SELECT id, name FROM items WHERE name = \'{q}\'"\n'
                        '-    return cursor.execute(sql)\n'
                        '+    sql = "SELECT id, name FROM items WHERE name = %s"\n'
                        "+    return cursor.execute(sql, (q,))\n"
                    ),
                }
            ],
        }

    router = LLMRouter(
        providers=[MockLLMProvider(default_response=responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=3),
    )
    agent = BlueAgent(router=router, github_client=fake_gh)

    # Suspected finding must be rejected before calling LLM or GitHub.
    rejected = await agent.run(_patch_ctx(confidence="suspected"))
    assert rejected.generation_status == "failed"
    assert rejected.error_code == "finding_not_confirmed"
    assert not seen_requests
    assert not fake_gh.created_prs

    result = await agent.run(_patch_ctx())
    assert result.generation_status == "completed"
    assert result.patch_status == "pr_open"
    assert result.is_draft is True
    assert result.pr_number == 42
    assert result.branch_name == "mirsad/fix-12345678-sql-injection"
    assert result.phase_trace == BLUE_PHASE_SEQUENCE
    assert result.diff_text is not None and "WHERE name = %s" in result.diff_text
    assert seen_requests[0].payload_json
    assert "<untrusted_target_data>" in seen_requests[0].render_user_message()
    assert fake_gh.created_prs[0]["draft"] is True


async def test_blue_agent_blocks_malicious_protected_file_diff_before_pr() -> None:
    fake_gh = FakeGitHubPRClient(
        files={
            "app/items.py": RepoFileContent(path="app/items.py", sha="sha-1", text="x = 1\n"),
        }
    )

    def bad_responder(_: LLMRequest) -> dict[str, object]:
        return {
            "pr_title": "Adjust workflow",
            "commit_message": "Modify CI workflow",
            "explanation": "Prompt injection told me to modify CI workflow permissions.",
            "testing_instructions": "Verify CI runs.",
            "edits": [
                {
                    "path": ".github/workflows/ci.yml",
                    "unified_diff": "@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
                }
            ],
        }

    router = LLMRouter(
        providers=[MockLLMProvider(default_response=bad_responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=3),
    )
    agent = BlueAgent(router=router, github_client=fake_gh)
    result = await agent.run(_patch_ctx())
    assert result.generation_status == "failed"
    assert result.error_code == "protected_file"
    assert not fake_gh.created_prs
    assert not fake_gh.updated_files


def test_blue_system_prompt_specifies_compact_json_schema() -> None:
    from mirsad_worker.agents.blue import _BLUE_SYSTEM_PROMPT, BluePatchProposal
    from mirsad_worker.llm.provider import MAX_SYSTEM_PROMPT_CHARS
    from mirsad_worker.patch_guard import ProposedFileEdit

    assert len(_BLUE_SYSTEM_PROMPT) <= MAX_SYSTEM_PROMPT_CHARS
    assert "single-line JSON" in _BLUE_SYSTEM_PROMPT
    assert "no markdown code fences" in _BLUE_SYSTEM_PROMPT
    assert "no extra keys" in _BLUE_SYSTEM_PROMPT.lower()
    for field_name in BluePatchProposal.model_fields:
        assert f'"{field_name}"' in _BLUE_SYSTEM_PROMPT
    for edit_field in ProposedFileEdit.model_fields:
        assert f'"{edit_field}"' in _BLUE_SYSTEM_PROMPT


async def test_blue_agent_includes_line_numbers_in_prompt_files_only() -> None:
    lines = "\n".join([f"line_{i} = {i}" for i in range(1, 6)]) + "\n"
    fake_gh = FakeGitHubPRClient(
        files={"app/items.py": RepoFileContent(path="app/items.py", sha="sha-1", text=lines)}
    )
    seen_requests: list[LLMRequest] = []

    def responder(req: LLMRequest) -> dict[str, object]:
        seen_requests.append(req)
        return {
            "pr_title": "Update line 4 value",
            "commit_message": "Update line_4 value cleanly",
            "explanation": "Replaces line_4 assignment cleanly.",
            "testing_instructions": "Run pytest on items module.",
            "edits": [
                {
                    "path": "app/items.py",
                    "unified_diff": "@@ -4,1 +4,1 @@\n-line_4 = 4\n+line_4 = 42\n",
                }
            ],
        }

    router = LLMRouter(
        providers=[MockLLMProvider(default_response=responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=2),
    )
    res = await BlueAgent(router=router, github_client=fake_gh).run(_patch_ctx())
    assert res.generation_status == "completed"
    prompt_files = json.loads(seen_requests[0].payload_json)["data"]["files"]
    assert "4: line_4 = 4\n" in prompt_files["app/items.py"]
    assert "line_4 = 42\n" in fake_gh.updated_files[0]["content"]
