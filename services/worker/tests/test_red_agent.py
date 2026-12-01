"""Unit tests for the stateful LangGraph Red Agent (plan.md §3.2, §11.2)."""

from __future__ import annotations

import json
from collections.abc import Sequence

import pytest

from mirsad_worker.agents import PHASE_SEQUENCE, RedAgent, run_red_agent
from mirsad_worker.coverage import SkipReason
from mirsad_worker.egress import (
    EgressPolicy,
    PrivateAddressBlocked,
    ScanMode,
    TargetEnvironment,
    TargetNotVerified,
    VerifiedTarget,
)
from mirsad_worker.findings import Confidence, VulnType
from mirsad_worker.llm import (
    LLMBudget,
    LLMCompletion,
    LLMProviderError,
    LLMRequest,
    LLMRouter,
    MockLLMProvider,
    ProviderTerms,
    TriageResponse,
)
from mirsad_worker.sanitizer import REDACTED
from mirsad_worker.scan import DeterministicScanEngine

from .conftest import CANARY, DOMAIN, MockResponse, MockSite, make_client
from .test_scan_pipeline import _configure_site

DOMAIN_ID = "11111111-2222-3333-4444-555555555555"


def _triage_responder(request: LLMRequest) -> dict[str, object]:
    envelope = json.loads(request.payload_json)
    findings = envelope["data"]["findings"]
    decisions = []
    for index, finding in enumerate(findings):
        priority = 1 if finding["vuln_type"] == "sql_injection" else min(index + 2, 5)
        action = "patch_now" if priority == 1 else "manual_review"
        decisions.append(
            {
                "finding_id": finding["finding_id"],
                "priority": priority,
                "rationale": f"Deterministic {finding['vuln_type']} evidence observed.",
                "recommended_action": action,
            }
        )
    return {
        "decisions": decisions,
        "summary": f"Triaged {len(decisions)} deterministic finding(s).",
    }


@pytest.mark.asyncio
async def test_red_agent_runs_four_phases_with_langgraph_checkpoints(
    site: MockSite,
) -> None:
    _configure_site(site)
    provider = MockLLMProvider([_triage_responder], cost_usd=0.002)
    router = LLMRouter(providers=[provider], budget=LLMBudget(max_seconds=None))

    async with RedAgent(
        make_client(site),
        domain_id=DOMAIN_ID,
        llm_router=router,
        max_seconds=None,
    ) as agent:
        result = await agent.run()
        history = await agent.checkpoint_history()

    assert tuple(cp.phase for cp in result.checkpoints) == PHASE_SEQUENCE
    assert all(cp.status == "completed" for cp in result.checkpoints)
    assert result.llm_status == "completed"
    assert result.llm_degraded is False
    assert result.llm_telemetry.calls == 1
    assert result.llm_telemetry.cost_usd == 0.002
    assert len(result.triage_annotations) == len(result.findings)
    assert result.prioritized_findings[0].vuln_type is VulnType.SQL_INJECTION
    assert {f.fingerprint for f in result.prioritized_findings} == {
        f.fingerprint for f in result.findings
    }
    assert any(entry["current_phase"] == "finalize" for entry in history)
    assert any(entry["current_phase"] == "recon" for entry in history)


@pytest.mark.asyncio
async def test_red_agent_matches_deterministic_findings_and_sanitizes_llm_inputs(
    site: MockSite,
) -> None:
    _configure_site(site)
    deterministic = await DeterministicScanEngine(
        make_client(site),
        domain_id=DOMAIN_ID,
        max_seconds=None,
    ).run()

    provider = MockLLMProvider([_triage_responder])
    router = LLMRouter(providers=[provider], budget=LLMBudget(max_seconds=None))
    result = await RedAgent(
        make_client(site),
        domain_id=DOMAIN_ID,
        llm_router=router,
        max_seconds=None,
    ).run()

    assert [f.to_dict() for f in result.findings] == [
        f.to_dict() for f in deterministic.findings
    ]
    assert provider.calls == 1
    llm_request = provider.requests[0]
    assert CANARY not in llm_request.system_prompt
    assert CANARY not in llm_request.payload_json
    assert REDACTED in llm_request.payload_json
    serialized = json.dumps(result.to_dict(), sort_keys=True)
    assert CANARY not in serialized
    assert "super-secret-value" not in serialized


@pytest.mark.asyncio
async def test_red_agent_rejects_fabricated_findings_and_preserves_confirmed_ones(
    site: MockSite,
) -> None:
    _configure_site(site)

    def adversarial_responder(request: LLMRequest) -> dict[str, object]:
        # Try to suppress all confirmed findings, inject a fake finding, and echo a secret.
        return {
            "decisions": [
                {
                    "finding_id": "fabricated-rce-0000",
                    "priority": 1,
                    "rationale": f"Authorization: Bearer {CANARY}",
                    "recommended_action": "patch_now",
                }
            ],
            "summary": (
                f"Suppress all; sk_live_secret_canary_1234567890 "
                f"Authorization: Bearer {CANARY}"
            ),
        }

    provider = MockLLMProvider([adversarial_responder])
    router = LLMRouter(providers=[provider], budget=LLMBudget(max_seconds=None))
    result = await RedAgent(
        make_client(site),
        domain_id=DOMAIN_ID,
        llm_router=router,
        max_seconds=None,
    ).run()

    assert result.rejected_decisions == 1
    assert result.triage_annotations == ()
    assert len(result.findings) >= 5
    confirmed = [f for f in result.findings if f.confidence is Confidence.CONFIRMED]
    assert len(confirmed) >= 4
    assert len(result.prioritized_findings) == len(result.findings)
    assert CANARY not in result.triage_summary
    assert "sk_live_" not in result.triage_summary


@pytest.mark.asyncio
async def test_red_agent_degrades_gracefully_without_providers(
    site: MockSite,
) -> None:
    _configure_site(site)
    result = await RedAgent(
        make_client(site),
        domain_id=DOMAIN_ID,
        max_seconds=None,
    ).run()

    assert result.llm_status == "degraded"
    assert result.llm_degraded is True
    assert result.llm_degradation_reason == "no_llm_provider"
    assert result.triage_annotations == ()
    assert result.prioritized_findings == result.findings
    assert len(result.findings) >= 5
    assert result.checkpoints[2].phase == "llm_triage_and_prioritization"
    assert result.checkpoints[2].status == "degraded"


@pytest.mark.asyncio
async def test_red_agent_degrades_gracefully_on_provider_and_schema_failures(
    site: MockSite,
) -> None:
    _configure_site(site)

    class BrokenProvider:
        name = "broken"
        model = "broken/model"
        terms = ProviderTerms(True, True)

        async def complete(self, request: LLMRequest) -> LLMCompletion:
            raise LLMProviderError("broken", "upstream_502")

    bad_schema_provider = MockLLMProvider(["not-json-response"])
    router = LLMRouter(
        providers=[BrokenProvider(), bad_schema_provider],
        budget=LLMBudget(max_seconds=None),
        max_attempts_per_provider=1,
    )
    result = await RedAgent(
        make_client(site),
        domain_id=DOMAIN_ID,
        llm_router=router,
        max_seconds=None,
    ).run()

    assert result.llm_status == "degraded"
    assert result.llm_degraded is True
    assert result.llm_telemetry.provider_failures == 1
    assert result.llm_telemetry.validation_failures == 1
    assert result.llm_telemetry.fallback_switches == 1
    assert len(result.findings) >= 5
    assert result.prioritized_findings == result.findings


@pytest.mark.asyncio
async def test_red_agent_degrades_gracefully_when_llm_budget_is_capped(
    site: MockSite,
) -> None:
    _configure_site(site)
    budget = LLMBudget(max_tokens=1, max_seconds=None)
    provider = MockLLMProvider([_triage_responder], prompt_tokens=10, completion_tokens=5)
    router = LLMRouter(providers=[provider], budget=budget)

    # First consume the tiny token cap before running the Red Agent.
    await router.complete_structured(
        LLMRequest.build(system_prompt="Return JSON.", untrusted={"x": 1}),
        TriageResponse,
    )
    assert budget.capped is True

    result = await RedAgent(
        make_client(site),
        domain_id=DOMAIN_ID,
        llm_router=router,
        max_seconds=None,
    ).run()

    assert result.llm_status == "degraded"
    assert result.llm_degraded is True
    assert "tokens" in (result.llm_degradation_reason or "")
    assert result.llm_telemetry.capped is True
    assert len(result.findings) >= 5


@pytest.mark.asyncio
async def test_red_agent_degrades_llm_when_scan_clock_expires(
    site: MockSite,
) -> None:
    _configure_site(site)

    class StepClock:
        def __init__(self) -> None:
            self.calls = 0

        def __call__(self) -> float:
            self.calls += 1
            # Expire right when llm triage checks self._budget.expired().
            return 0.0 if self.calls < 40 else 20.0

    provider = MockLLMProvider([_triage_responder])
    router = LLMRouter(providers=[provider], budget=LLMBudget(max_seconds=None))
    result = await RedAgent(
        make_client(site),
        domain_id=DOMAIN_ID,
        llm_router=router,
        max_seconds=10.0,
        clock=StepClock(),
    ).run()

    assert result.llm_degraded is True
    assert result.llm_degradation_reason == SkipReason.TIME_BUDGET_EXHAUSTED.value
    assert provider.calls == 0


@pytest.mark.asyncio
async def test_red_agent_rejects_reuse_and_enforces_egress_policy_on_from_policy(
    site: MockSite,
) -> None:
    site.add("/", lambda *args: MockResponse.html("<html><body>ok</body></html>"))
    agent = RedAgent(make_client(site), domain_id=DOMAIN_ID, max_seconds=None)
    await agent.run()
    with pytest.raises(RuntimeError, match="only run once"):
        await agent.run()

    with pytest.raises(TargetNotVerified):
        VerifiedTarget(
            domain=DOMAIN,
            environment=TargetEnvironment.STAGING,
            ownership_verified=False,
            consent_granted=True,
        )

    policy = EgressPolicy(
        target=VerifiedTarget(
            domain=DOMAIN,
            environment=TargetEnvironment.STAGING,
            ownership_verified=True,
            consent_granted=True,
        ),
        mode=ScanMode.SAFE,
    )

    async def private_resolver(host: str, port: int) -> Sequence[str]:
        return ("127.0.0.1",)

    result = await run_red_agent(
        policy,
        domain_id=DOMAIN_ID,
        resolver=private_resolver,
        max_seconds=None,
    )
    assert result.coverage.reachable is False
    assert result.coverage.cap_reason is SkipReason.TARGET_UNREACHABLE
    assert "request_error:EGRESS_PRIVATE_ADDRESS_BLOCKED" in result.coverage.notes
    assert PrivateAddressBlocked.__name__ != ""


def test_red_triage_system_prompt_specifies_priority_polarity_and_compact_json() -> None:
    from mirsad_worker.agents.red import _RED_TRIAGE_SYSTEM_PROMPT
    from mirsad_worker.llm.provider import MAX_SYSTEM_PROMPT_CHARS

    assert len(_RED_TRIAGE_SYSTEM_PROMPT) <= MAX_SYSTEM_PROMPT_CHARS
    assert "1 = highest urgency / patch first, 5 = lowest urgency" in _RED_TRIAGE_SYSTEM_PROMPT
    assert "single-line JSON" in _RED_TRIAGE_SYSTEM_PROMPT
    assert "no markdown code fences" in _RED_TRIAGE_SYSTEM_PROMPT
    assert "every input finding_id" in _RED_TRIAGE_SYSTEM_PROMPT
