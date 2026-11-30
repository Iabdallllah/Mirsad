"""Phase 3 Golden Patch Benchmark: syntax-valid, bounded Draft PRs for Python & Express."""

from __future__ import annotations

import ast
import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mirsad_worker.agents import BlueAgent, PatchTargetContext
from mirsad_worker.github_app import CreatedPullRequest, RepoFileContent
from mirsad_worker.llm import LLMBudget, LLMRequest, LLMRouter, MockLLMProvider

REPO_ROOT = Path(__file__).resolve().parents[2]
FASTAPI_APP_PATH = REPO_ROOT / "fixtures" / "vulnerable-apps" / "python-fastapi" / "app.py"
EXPRESS_APP_PATH = REPO_ROOT / "fixtures" / "vulnerable-apps" / "node-express" / "src" / "app.ts"


@dataclass
class _BenchmarkGitHubClient:
    files: dict[str, str]
    updated_contents: dict[str, str] = field(default_factory=dict)
    created_prs: list[CreatedPullRequest] = field(default_factory=list)

    async def fetch_repo_tree(
        self, installation_id: int, repo_full_name: str, ref: str
    ) -> list[str]:
        return sorted(self.files.keys())

    async def fetch_file(
        self, installation_id: int, repo_full_name: str, path: str, ref: str
    ) -> RepoFileContent:
        return RepoFileContent(path=path, sha=f"sha-{path}", text=self.files[path])

    async def get_branch_sha(
        self, installation_id: int, repo_full_name: str, branch: str
    ) -> str:
        return "base-sha-golden"

    async def create_branch(
        self, installation_id: int, repo_full_name: str, branch_name: str, base_sha: str
    ) -> None:
        return None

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
        self.updated_contents[path] = content
        return "commit-sha-golden"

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
        pr = CreatedPullRequest(
            pr_number=len(self.created_prs) + 1,
            pr_url=f"https://github.com/{repo_full_name}/pull/{len(self.created_prs) + 1}",
            is_draft=True,
            head_branch=head,
            head_sha="commit-sha-golden",
        )
        self.created_prs.append(pr)
        return pr


def _ctx(
    *,
    patch_id: str,
    vuln_type: str,
    endpoint_path: str,
    title: str,
) -> PatchTargetContext:
    return PatchTargetContext(
        patch_id=patch_id,
        workspace_id="11111111-1111-2222-3333-444444444444",
        finding_id="22222222-1111-2222-3333-444444444444",
        domain_id="33333333-1111-2222-3333-444444444444",
        domain_name="staging.example.com",
        domain_verification_status="verified",
        repo_connection_id="44444444-1111-2222-3333-444444444444",
        installation_id=1001,
        installation_status="connected",
        repo_full_name="acme/golden-fixture",
        repo_status="connected",
        default_branch="main",
        vuln_type=vuln_type,
        severity="critical",
        confidence="confirmed",
        title=title,
        description="Golden benchmark target vulnerability.",
        impact="Confirmed exploit path.",
        owasp_category="A03:2021 - Injection",
        endpoint_path=endpoint_path,
        http_method="GET",
        parameter="q",
        evidence={"kind": vuln_type},
    )


def test_patch_benchmark_python_fastapi_and_node_express() -> None:
    asyncio.run(_run_patch_benchmark())


async def _run_patch_benchmark() -> None:
    py_text = FASTAPI_APP_PATH.read_text(encoding="utf-8")
    ts_text = EXPRESS_APP_PATH.read_text(encoding="utf-8")

    # 1. Python FastAPI /api/products SQLi fix
    py_gh = _BenchmarkGitHubClient(files={"app.py": py_text})

    def py_responder(_: LLMRequest) -> dict[str, Any]:
        fn_sig = '    def vulnerable_products(q: str = Query(default="1")) -> JSONResponse:'
        old_sql = (
            '-        sql = f"SELECT id, name, price FROM products WHERE name LIKE \'%{q}%\'"'
        )
        new_rows = (
            '+            rows = db.execute("SELECT id, name, price FROM products '
            'WHERE name LIKE ?", (f"%{q}%",)).fetchall()'
        )
        return {
            "pr_title": "Parameterize SQLite query in /api/products",
            "commit_message": "Use bound SQL parameters for product search",
            "explanation": "Replaces formatted LIKE predicate with parameterized SQLite query.",
            "testing_instructions": "Run FastAPI golden test with sqlite quote payload.",
            "edits": [
                {
                    "path": "app.py",
                    "unified_diff": (
                        "@@ -161,5 +161,4 @@\n"
                        '     @app.get("/api/products")\n'
                        f" {fn_sig}\n"
                        f"{old_sql}\n"
                        "         try:\n"
                        "-            rows = db.execute(sql).fetchall()\n"
                        f"{new_rows}\n"
                    ),
                }
            ],
        }

    py_agent = BlueAgent(
        router=LLMRouter(
            providers=[MockLLMProvider(default_response=py_responder)],
            budget=LLMBudget(max_tokens=15_000, max_calls=3),
        ),
        github_client=py_gh,
    )
    py_res = await py_agent.run(
        _ctx(
            patch_id="aaaaaaaa-0000-0000-0000-000000000001",
            vuln_type="sql_injection",
            endpoint_path="/api/products",
            title="SQL injection in /api/products",
        )
    )
    assert py_res.generation_status == "completed"
    assert py_res.is_draft is True
    assert py_res.files_changed == ("app.py",)
    ast.parse(py_gh.updated_contents["app.py"])

    # 2. Express TypeScript /web/profile reflected XSS fix
    ts_gh = _BenchmarkGitHubClient(files={"src/app.ts": ts_text})

    def ts_responder(_: LLMRequest) -> dict[str, Any]:
        send_line = (
            '    res.type("html").send(`<html><body><h2>Profile: ${name}</h2></body></html>`);'
        )
        return {
            "pr_title": "HTML-escape query parameter in /web/profile",
            "commit_message": "Escape user-controlled profile name with escapeHtml",
            "explanation": "Applies existing escapeHtml helper before interpolating into HTML.",
            "testing_instructions": "Request /web/profile?name=<script>alert(1)</script>.",
            "edits": [
                {
                    "path": "src/app.ts",
                    "unified_diff": (
                        "@@ -276,3 +276,3 @@\n"
                        '   app.get("/web/profile", (req: Request, res: Response) => {\n'
                        '-    const name = String(req.query.name ?? "guest");\n'
                        '+    const name = escapeHtml(String(req.query.name ?? "guest"));\n'
                        f" {send_line}\n"
                    ),
                }
            ],
        }

    ts_agent = BlueAgent(
        router=LLMRouter(
            providers=[MockLLMProvider(default_response=ts_responder)],
            budget=LLMBudget(max_tokens=15_000, max_calls=3),
        ),
        github_client=ts_gh,
    )
    ts_res = await ts_agent.run(
        _ctx(
            patch_id="bbbbbbbb-0000-0000-0000-000000000002",
            vuln_type="reflected_xss",
            endpoint_path="/web/profile",
            title="Reflected XSS in /web/profile",
        )
    )
    assert ts_res.generation_status == "completed"
    assert ts_res.is_draft is True
    assert ts_res.files_changed == ("src/app.ts",)
    assert "escapeHtml(String(req.query.name" in ts_gh.updated_contents["src/app.ts"]
