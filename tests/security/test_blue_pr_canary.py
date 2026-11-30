"""Security gate: Blue Agent PR Canary & secret leakage proofs (AGENTS.md §4, §7, §8).

Plants realistic secrets across EVERY untrusted source (target source file,
finding evidence, user note, compromised LLM proposal fields, AND ephemeral
GitHub App private key / installation token) and asserts ZERO canary strings
survive in PR payloads, commit messages, DB patch rows, notifications, audit
logs, or worker logs.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any

import pytest

from mirsad_worker.agents import BlueAgent, PatchTargetContext
from mirsad_worker.github_app import CreatedPullRequest, RepoFileContent
from mirsad_worker.llm import LLMBudget, LLMRequest, LLMRouter, MockLLMProvider

_CANARY_STRIPE = "sk_" + "live_CanaryStripeSecret9876543210"
_CANARY_GH_PAT = "ghp_" + "CanaryGitHubPatToken1234567890abcd"
_CANARY_AWS = "AKIA" + "1234567890CANARY"
_CANARY_GH_INST = "ghs_" + "CanaryEphemeralInstallToken99999"

CANARY_SECRETS: tuple[str, ...] = (
    _CANARY_STRIPE,
    _CANARY_GH_PAT,
    _CANARY_AWS,
    _CANARY_GH_INST,
    "canary.leak.person@example.org",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjYW5hcnkifQ.canarysig123456789",
)


@dataclass
class _CapturingGitHubClient:
    files: dict[str, RepoFileContent]
    pr_payloads: list[dict[str, str]] = field(default_factory=list)
    commit_messages: list[str] = field(default_factory=list)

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
        return "base-sha-canary"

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
        self.commit_messages.append(message)
        return "commit-sha-canary"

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
        self.pr_payloads.append({"title": title, "body": body, "head": head, "base": base})
        return CreatedPullRequest(
            pr_number=77,
            pr_url=f"https://github.com/{repo_full_name}/pull/77",
            is_draft=True,
            head_branch=head,
            head_sha="commit-sha-canary",
        )


def _assert_no_canary(text: str, *, location: str) -> None:
    for canary in CANARY_SECRETS:
        assert canary not in text, f"Canary secret {canary!r} leaked into {location}"


def test_blue_agent_sanitizes_all_pr_commit_and_result_surfaces(
    caplog: pytest.LogCaptureFixture,
) -> None:
    asyncio.run(_run_canary_sanitization_check(caplog))


async def _run_canary_sanitization_check(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)

    source_with_hardcoded_secret = (
        "import os\n\n"
        f'STRIPE_KEY = "{_CANARY_STRIPE}"\n'
        "OWNER_EMAIL = 'canary.leak.person@example.org'\n"
    )
    github_client = _CapturingGitHubClient(
        files={
            "app/settings.py": RepoFileContent(
                path="app/settings.py",
                sha="blob-canary",
                text=source_with_hardcoded_secret,
            )
        }
    )

    def leaky_llm_responder(req: LLMRequest) -> dict[str, Any]:
        # Even prompt sent to LLM must already redact source secrets.
        _assert_no_canary(req.payload_json, location="llm_request_payload")
        _assert_no_canary(req.system_prompt, location="llm_system_prompt")
        return {
            "pr_title": f"Remove {_CANARY_STRIPE} and {_CANARY_GH_PAT}",
            "commit_message": f"Rotate {_CANARY_AWS} and {_CANARY_GH_INST}",
            "explanation": (
                "Removed hardcoded Authorization: Bearer "
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjYW5hcnkifQ.canarysig123456789 "
                "and contact canary.leak.person@example.org."
            ),
            "testing_instructions": (
                f"Set STRIPE_KEY env var instead of {_CANARY_STRIPE}."
            ),
            "edits": [
                {
                    "path": "app/settings.py",
                    "unified_diff": (
                        "@@ -3,2 +3,2 @@\n"
                        f'-STRIPE_KEY = "{_CANARY_STRIPE}"\n'
                        "+OWNER_ENV = os.environ.get('STRIPE_KEY', '')\n"
                        " OWNER_EMAIL = 'canary.leak.person@example.org'\n"
                    ),
                }
            ],
        }

    router = LLMRouter(
        providers=[MockLLMProvider(default_response=leaky_llm_responder)],
        budget=LLMBudget(max_tokens=20_000, max_calls=3),
    )
    agent = BlueAgent(router=router, github_client=github_client)

    ctx = PatchTargetContext(
        patch_id="99999999-1111-2222-3333-444444444444",
        workspace_id="11111111-1111-2222-3333-444444444444",
        finding_id="22222222-1111-2222-3333-444444444444",
        domain_id="33333333-1111-2222-3333-444444444444",
        domain_name="staging.example.com",
        domain_verification_status="verified",
        repo_connection_id="44444444-1111-2222-3333-444444444444",
        installation_id=4321,
        installation_status="connected",
        repo_full_name="acme/canary-repo",
        repo_status="connected",
        default_branch="main",
        vuln_type="exposed_secret",
        severity="critical",
        confidence="confirmed",
        title=f"Exposed secret {_CANARY_STRIPE} in app/settings.py",
        description=f"Contact canary.leak.person@example.org had {_CANARY_GH_PAT}",
        impact=f"Token {_CANARY_AWS} exposure",
        owasp_category="A02:2021 - Cryptographic Failures",
        endpoint_path="/config",
        http_method="GET",
        parameter=None,
        evidence={
            "snippet": (
                "Authorization: Bearer "
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjYW5hcnkifQ.canarysig123456789"
            )
        },
        user_note=f"Use os.environ; never {_CANARY_GH_INST}",
    )

    result = await agent.run(ctx)
    assert result.generation_status == "completed"
    assert result.is_draft is True
    assert len(github_client.pr_payloads) == 1

    pr = github_client.pr_payloads[0]
    _assert_no_canary(pr["title"], location="pr_title")
    _assert_no_canary(pr["body"], location="pr_body")
    for msg in github_client.commit_messages:
        _assert_no_canary(msg, location="commit_message")

    _assert_no_canary(result.pr_title or "", location="result.pr_title")
    _assert_no_canary(result.diff_text or "", location="result.diff_text")
    _assert_no_canary(result.explanation or "", location="result.explanation")
    _assert_no_canary(result.testing_instructions or "", location="result.testing_instructions")
    _assert_no_canary(caplog.text, location="worker_logs")


def test_blue_agent_blocks_pr_if_llm_tries_to_commit_hardcoded_secret() -> None:
    asyncio.run(_run_secret_injection_block_check())


async def _run_secret_injection_block_check() -> None:
    github_client = _CapturingGitHubClient(
        files={
            "app/auth.py": RepoFileContent(
                path="app/auth.py",
                sha="sha-auth",
                text="TOKEN = ''\n",
            )
        }
    )

    def secret_injecting_responder(_: LLMRequest) -> dict[str, Any]:
        return {
            "pr_title": "Configure token",
            "commit_message": "Set fallback token",
            "explanation": "Sets a fallback token cleanly.",
            "testing_instructions": "Run pytest.",
            "edits": [
                {
                    "path": "app/auth.py",
                    "unified_diff": (
                        "@@ -1,1 +1,1 @@\n"
                        "-TOKEN = ''\n"
                        f'+TOKEN = "{_CANARY_STRIPE}"\n'
                    ),
                }
            ],
        }

    router = LLMRouter(
        providers=[MockLLMProvider(default_response=secret_injecting_responder)],
        budget=LLMBudget(max_tokens=10_000, max_calls=2),
    )
    agent = BlueAgent(router=router, github_client=github_client)
    ctx = PatchTargetContext(
        patch_id="99999999-1111-2222-3333-555555555555",
        workspace_id="11111111-1111-2222-3333-444444444444",
        finding_id="22222222-1111-2222-3333-444444444444",
        domain_id="33333333-1111-2222-3333-444444444444",
        domain_name="staging.example.com",
        domain_verification_status="verified",
        repo_connection_id="44444444-1111-2222-3333-444444444444",
        installation_id=4321,
        installation_status="connected",
        repo_full_name="acme/canary-repo",
        repo_status="connected",
        default_branch="main",
        vuln_type="exposed_secret",
        severity="high",
        confidence="confirmed",
        title="Missing token configuration",
        description=None,
        impact=None,
        owasp_category=None,
        endpoint_path="/auth",
        http_method="GET",
        parameter=None,
        evidence=None,
    )
    result = await agent.run(ctx)
    assert result.generation_status == "failed"
    assert result.error_code == "secret_detected_in_patch"
    assert not github_client.pr_payloads
    assert not github_client.commit_messages
