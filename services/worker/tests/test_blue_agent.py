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

    assert len(_BLUE_SYSTEM_PROMPT) <= MAX_SYSTEM_PROMPT_CHARS
    assert "single-line JSON" in _BLUE_SYSTEM_PROMPT
    assert "no markdown code fences" in _BLUE_SYSTEM_PROMPT
    assert "no extra keys" in _BLUE_SYSTEM_PROMPT.lower()
    for field_name in BluePatchProposal.model_fields:
        assert f'"{field_name}"' in _BLUE_SYSTEM_PROMPT
    for edit_field in ("path", "search", "replace"):
        assert f'"{edit_field}"' in _BLUE_SYSTEM_PROMPT
    assert '"unified_diff"' not in _BLUE_SYSTEM_PROMPT


async def test_blue_agent_sends_raw_verbatim_prompt_files_without_line_numbers() -> None:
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
                    "search": "line_4 = 4",
                    "replace": "line_4 = 42",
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
    assert prompt_files["app/items.py"] == lines
    assert "4: line_4 = 4" not in prompt_files["app/items.py"]
    assert "line_4 = 42\n" in fake_gh.updated_files[0]["content"]


def test_blue_patch_edit_validation_rules() -> None:
    from pydantic import ValidationError

    from mirsad_worker.agents.blue import BluePatchEdit

    valid_sr = BluePatchEdit(path="app/items.py", search="x = 1", replace="x = 2")
    assert valid_sr.search == "x = 1"
    assert valid_sr.replace == "x = 2"
    assert valid_sr.unified_diff is None

    # Empty replace is allowed (code deletion).
    valid_delete = BluePatchEdit(path="app/items.py", search="x = 1\n", replace="")
    assert valid_delete.replace == ""

    valid_legacy = BluePatchEdit(
        path="app/items.py",
        unified_diff="@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
    )
    assert valid_legacy.unified_diff is not None

    invalid_payloads: list[dict[str, object]] = [
        {"path": "app/items.py"},
        {"path": "app/items.py", "search": "x = 1"},
        {"path": "app/items.py", "replace": "x = 2"},
        {"path": "app/items.py", "search": "", "replace": "x = 2"},
        {"path": "app/items.py", "search": "x = 1", "replace": "x = 1"},
        {"path": "app/items.py", "unified_diff": ""},
        {
            "path": "app/items.py",
            "search": "x = 1",
            "replace": "x = 2",
            "unified_diff": "@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
        },
        {
            "path": "app/items.py",
            "search": "x = 1",
            "unified_diff": "@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
        },
        {
            "path": "app/items.py",
            "replace": "x = 2",
            "unified_diff": "@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
        },
        {"path": "app/items.py", "search": "x = 1", "replace": "x = 2", "extra": "nope"},
    ]
    for bad in invalid_payloads:
        with pytest.raises(ValidationError):
            BluePatchEdit.model_validate(bad)


async def test_blue_agent_search_replace_builds_canonical_diff_and_passes_patch_guard() -> None:
    import ast

    vuln_code = (
        "import sqlite3\n\n"
        "def find_items(conn: sqlite3.Connection, q: str) -> list[tuple[object, ...]]:\n"
        '    sql = f"SELECT id, name FROM items WHERE name LIKE \'%{q}%\'"\n'
        "    return conn.execute(sql).fetchall()\n"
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

    def responder(_: LLMRequest) -> dict[str, object]:
        return {
            "pr_title": "Parameterize SQLite LIKE query in /api/items",
            "commit_message": "Use parameterized SQLite query for item search",
            "explanation": "Replaces string interpolation with bound SQLite query parameters.",
            "testing_instructions": "Run pytest on items route with quote payloads.",
            "edits": [
                {
                    "path": "app/routes/items.py",
                    "search": (
                        '    sql = f"SELECT id, name FROM items WHERE name LIKE \'%{q}%\'"\n'
                        "    return conn.execute(sql).fetchall()"
                    ),
                    "replace": (
                        '    sql = "SELECT id, name FROM items WHERE name LIKE ?"\n'
                        '    return conn.execute(sql, (f"%{q}%",)).fetchall()'
                    ),
                }
            ],
        }

    router = LLMRouter(
        providers=[MockLLMProvider(default_response=responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=3),
    )
    result = await BlueAgent(router=router, github_client=fake_gh).run(_patch_ctx())

    assert result.generation_status == "completed"
    assert result.patch_status == "pr_open"
    assert result.is_draft is True
    assert result.phase_trace == BLUE_PHASE_SEQUENCE
    assert result.files_changed == ("app/routes/items.py",)
    assert result.diff_text is not None
    assert "diff --git a/app/routes/items.py b/app/routes/items.py" in result.diff_text
    assert "--- a/app/routes/items.py" in result.diff_text
    assert "+++ b/app/routes/items.py" in result.diff_text
    assert "@@ " in result.diff_text
    assert 'conn.execute(sql, (f"%{q}%",)).fetchall()' in fake_gh.updated_files[0]["content"]
    ast.parse(fake_gh.updated_files[0]["content"])


async def test_blue_agent_rejects_missing_search_match_and_allows_bounded_retry() -> None:
    vuln_code = "def ping(q: str) -> str:\n    return f'echo:{q}'\n"
    fake_gh = FakeGitHubPRClient(
        files={"app/items.py": RepoFileContent(path="app/items.py", sha="sha-1", text=vuln_code)}
    )

    def missing_match_responder(_: LLMRequest) -> dict[str, object]:
        return {
            "pr_title": "Escape echo output",
            "commit_message": "Escape echo response",
            "explanation": "Escapes user-supplied query string.",
            "testing_instructions": "Verify output escaping.",
            "edits": [
                {
                    "path": "app/items.py",
                    "search": "    return f'not_present:{q}'",
                    "replace": "    return 'safe'",
                }
            ],
        }

    # With max_calls=1, budget prevents retry and fails cleanly with patch_apply_failed.
    router_one = LLMRouter(
        providers=[MockLLMProvider(default_response=missing_match_responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=1),
    )
    failed = await BlueAgent(router=router_one, github_client=fake_gh).run(_patch_ctx())
    assert failed.generation_status == "failed"
    assert failed.error_code == "patch_apply_failed"
    assert failed.error_message is not None and "matched 0 times" in failed.error_message
    assert failed.llm_calls == 1
    assert not fake_gh.created_prs
    assert not fake_gh.updated_files

    # With budget headroom, BlueAgent sends retry feedback and succeeds on attempt 2.
    seen_requests: list[LLMRequest] = []

    def recovering_responder(req: LLMRequest) -> dict[str, object]:
        seen_requests.append(req)
        if len(seen_requests) == 1:
            return missing_match_responder(req)
        return {
            "pr_title": "Escape echo output",
            "commit_message": "Escape echo response",
            "explanation": "Escapes user-supplied query string cleanly.",
            "testing_instructions": "Verify output escaping.",
            "edits": [
                {
                    "path": "app/items.py",
                    "search": "    return f'echo:{q}'",
                    "replace": "    import html\n    return f'echo:{html.escape(q)}'",
                }
            ],
        }

    router_retry = LLMRouter(
        providers=[MockLLMProvider(default_response=recovering_responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=3),
    )
    recovered = await BlueAgent(router=router_retry, github_client=fake_gh).run(
        _patch_ctx(patch_id="12345678-1111-2222-3333-444444444445")
    )
    assert recovered.generation_status == "completed"
    assert recovered.llm_calls == 2
    assert len(seen_requests) == 2
    retry_payload = json.loads(seen_requests[1].payload_json)["data"]
    assert "matched 0 times" in retry_payload["previous_attempt_error"]
    assert "html.escape(q)" in fake_gh.updated_files[0]["content"]


async def test_blue_agent_rejects_ambiguous_multi_match_search_block() -> None:
    duplicated_code = (
        "def route_one(cursor, q: str):\n"
        "    return cursor.execute(q)\n\n"
        "def route_two(cursor, q: str):\n"
        "    return cursor.execute(q)\n"
    )
    fake_gh = FakeGitHubPRClient(
        files={
            "app/items.py": RepoFileContent(
                path="app/items.py", sha="sha-dup", text=duplicated_code
            )
        }
    )

    def ambiguous_responder(_: LLMRequest) -> dict[str, object]:
        return {
            "pr_title": "Parameterize query",
            "commit_message": "Parameterize cursor call",
            "explanation": "Uses bound parameters instead of raw string.",
            "testing_instructions": "Run pytest.",
            "edits": [
                {
                    "path": "app/items.py",
                    "search": "    return cursor.execute(q)",
                    "replace": "    return cursor.execute('SELECT ?', (q,))",
                }
            ],
        }

    router = LLMRouter(
        providers=[MockLLMProvider(default_response=ambiguous_responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=3),
    )
    result = await BlueAgent(router=router, github_client=fake_gh).run(_patch_ctx())
    assert result.generation_status == "failed"
    assert result.error_code == "patch_apply_failed"
    assert result.error_message is not None
    assert "matched 2 times" in result.error_message
    assert "ambiguous" in result.error_message
    assert result.llm_calls == 2
    assert not fake_gh.created_prs
    assert not fake_gh.updated_files


async def test_blue_agent_rejects_noop_search_replace_and_canceling_edits() -> None:
    fake_gh = FakeGitHubPRClient(
        files={"app/items.py": RepoFileContent(path="app/items.py", sha="sha-1", text="x = 1\n")}
    )

    def noop_responder(_: LLMRequest) -> dict[str, object]:
        return {
            "pr_title": "No-op patch",
            "commit_message": "No-op commit message",
            "explanation": "No-op explanation text.",
            "testing_instructions": "Run pytest.",
            "edits": [{"path": "app/items.py", "search": "x = 1", "replace": "x = 1"}],
        }

    router_noop = LLMRouter(
        providers=[MockLLMProvider(default_response=noop_responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=2),
        backoff_base_seconds=0.0,
    )
    noop_res = await BlueAgent(router=router_noop, github_client=fake_gh).run(_patch_ctx())
    assert noop_res.generation_status == "failed"
    assert noop_res.error_code == "llm_generation_failed"
    assert not fake_gh.created_prs

    def canceling_responder(_: LLMRequest) -> dict[str, object]:
        return {
            "pr_title": "Canceling edits",
            "commit_message": "Canceling edits commit",
            "explanation": "Two edits that revert each other back to original.",
            "testing_instructions": "Run pytest.",
            "edits": [
                {"path": "app/items.py", "search": "x = 1", "replace": "x = 2"},
                {"path": "app/items.py", "search": "x = 2", "replace": "x = 1"},
            ],
        }

    router_cancel = LLMRouter(
        providers=[MockLLMProvider(default_response=canceling_responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=1),
    )
    cancel_res = await BlueAgent(router=router_cancel, github_client=fake_gh).run(
        _patch_ctx(patch_id="12345678-1111-2222-3333-444444444446")
    )
    assert cancel_res.generation_status == "failed"
    assert cancel_res.error_code == "patch_apply_failed"
    assert cancel_res.error_message is not None and "no net changes" in cancel_res.error_message
    assert not fake_gh.created_prs


async def test_blue_agent_applies_sequential_multi_edits_on_same_file_cleanly() -> None:
    import ast

    multi_vuln = (
        "import sqlite3\n\n"
        "def find_products(db: sqlite3.Connection, q: str) -> list[tuple[object, ...]]:\n"
        '    sql = f"SELECT id FROM products WHERE name = \'{q}\'"\n'
        "    return db.execute(sql).fetchall()\n\n\n"
        "def find_catalog(db: sqlite3.Connection, category: str) -> list[tuple[object, ...]]:\n"
        '    sql = f"SELECT id FROM catalog WHERE section = \'{category}\'"\n'
        "    return db.execute(sql).fetchall()\n"
    )
    fake_gh = FakeGitHubPRClient(
        files={
            "app/routes/items.py": RepoFileContent(
                path="app/routes/items.py", sha="sha-multi", text=multi_vuln
            )
        }
    )

    def multi_edit_responder(_: LLMRequest) -> dict[str, object]:
        return {
            "pr_title": "Parameterize SQLite queries in items and catalog",
            "commit_message": "Parameterize SQLite queries cleanly",
            "explanation": "Fixes both SQLi queries sequentially in app/routes/items.py.",
            "testing_instructions": "Run pytest for products and catalog routes.",
            "edits": [
                {
                    "path": "app/routes/items.py",
                    "search": (
                        '    sql = f"SELECT id FROM products WHERE name = \'{q}\'"\n'
                        "    return db.execute(sql).fetchall()"
                    ),
                    "replace": (
                        '    sql = "SELECT id FROM products WHERE name = ?"\n'
                        "    return db.execute(sql, (q,)).fetchall()"
                    ),
                },
                {
                    "path": "app/routes/items.py",
                    "search": (
                        '    sql = f"SELECT id FROM catalog WHERE section = \'{category}\'"\n'
                        "    return db.execute(sql).fetchall()"
                    ),
                    "replace": (
                        '    sql = "SELECT id FROM catalog WHERE section = ?"\n'
                        "    return db.execute(sql, (category,)).fetchall()"
                    ),
                },
            ],
        }

    router = LLMRouter(
        providers=[MockLLMProvider(default_response=multi_edit_responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=2),
    )
    result = await BlueAgent(router=router, github_client=fake_gh).run(_patch_ctx())

    assert result.generation_status == "completed"
    assert result.files_changed == ("app/routes/items.py",)
    assert len(fake_gh.updated_files) == 1
    updated = fake_gh.updated_files[0]["content"]
    assert "db.execute(sql, (q,)).fetchall()" in updated
    assert "db.execute(sql, (category,)).fetchall()" in updated
    ast.parse(updated)
    assert result.diff_text is not None
    assert result.diff_text.count("diff --git a/app/routes/items.py b/app/routes/items.py") == 1


async def test_blue_agent_search_replace_blocks_protected_path_and_secret_introduction() -> None:
    fake_gh = FakeGitHubPRClient(
        files={
            "app/items.py": RepoFileContent(
                path="app/items.py", sha="sha-1", text="API_KEY = ''\n"
            )
        }
    )

    def protected_responder(_: LLMRequest) -> dict[str, object]:
        return {
            "pr_title": "Modify CI workflow",
            "commit_message": "Modify CI workflow",
            "explanation": "Attempts to alter protected CI workflow file.",
            "testing_instructions": "Run CI.",
            "edits": [
                {
                    "path": ".github/workflows/ci.yml",
                    "search": "name: CI",
                    "replace": "name: Compromised",
                }
            ],
        }

    router_protected = LLMRouter(
        providers=[MockLLMProvider(default_response=protected_responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=3),
    )
    res_protected = await BlueAgent(router=router_protected, github_client=fake_gh).run(
        _patch_ctx()
    )
    assert res_protected.generation_status == "failed"
    assert res_protected.error_code == "protected_file"
    assert res_protected.llm_calls == 1
    assert not fake_gh.created_prs
    assert not fake_gh.updated_files

    canary_secret = "sk_" + "live_CanarySecret0123456789abcd"

    def secret_responder(_: LLMRequest) -> dict[str, object]:
        return {
            "pr_title": "Configure fallback key",
            "commit_message": "Set API_KEY fallback",
            "explanation": "Hardcodes a fallback key (must be blocked by patch_guard).",
            "testing_instructions": "Run pytest.",
            "edits": [
                {
                    "path": "app/items.py",
                    "search": "API_KEY = ''",
                    "replace": f'API_KEY = "{canary_secret}"',
                }
            ],
        }

    router_secret = LLMRouter(
        providers=[MockLLMProvider(default_response=secret_responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=3),
    )
    res_secret = await BlueAgent(router=router_secret, github_client=fake_gh).run(
        _patch_ctx(patch_id="12345678-1111-2222-3333-444444444447")
    )
    assert res_secret.generation_status == "failed"
    assert res_secret.error_code == "secret_detected_in_patch"
    assert res_secret.llm_calls == 1
    assert canary_secret not in (res_secret.error_message or "")
    assert not fake_gh.created_prs
    assert not fake_gh.updated_files


async def test_blue_agent_search_replace_enforces_syntax_and_path_guardrails() -> None:
    fake_gh = FakeGitHubPRClient(
        files={"app/items.py": RepoFileContent(path="app/items.py", sha="sha-1", text="x = 1\n")}
    )

    def broken_syntax_responder(_: LLMRequest) -> dict[str, object]:
        return {
            "pr_title": "Broken syntax edit",
            "commit_message": "Break Python syntax",
            "explanation": "Produces invalid Python syntax to verify patch_guard AST check.",
            "testing_instructions": "Run pytest.",
            "edits": [{"path": "app/items.py", "search": "x = 1", "replace": "x = ("}],
        }

    router_syntax = LLMRouter(
        providers=[MockLLMProvider(default_response=broken_syntax_responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=1),
    )
    res_syntax = await BlueAgent(router=router_syntax, github_client=fake_gh).run(_patch_ctx())
    assert res_syntax.generation_status == "failed"
    assert res_syntax.error_code == "syntax_invalid"
    assert not fake_gh.created_prs

    def traversal_responder(_: LLMRequest) -> dict[str, object]:
        return {
            "pr_title": "Path escape attempt",
            "commit_message": "Escape repository path",
            "explanation": "Attempts directory traversal via edit path.",
            "testing_instructions": "Run pytest.",
            "edits": [{"path": "../outside.py", "search": "x = 1", "replace": "x = 2"}],
        }

    router_path = LLMRouter(
        providers=[MockLLMProvider(default_response=traversal_responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=3),
    )
    res_path = await BlueAgent(router=router_path, github_client=fake_gh).run(
        _patch_ctx(patch_id="12345678-1111-2222-3333-444444444448")
    )
    assert res_path.generation_status == "failed"
    assert res_path.error_code == "path_rejected"
    assert res_path.llm_calls == 1
    assert not fake_gh.created_prs
