"""Router tests: caps, fallback order, strict schemas, and offline mock."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable

import pytest

from mirsad_worker.llm import (
    LLMBudget,
    LLMCompletion,
    LLMProvider,
    LLMProviderError,
    LLMRequest,
    LLMResponseFormatError,
    LLMRouter,
    LLMUnavailable,
    MockLLMProvider,
    ProviderTerms,
    TriageResponse,
)
from mirsad_worker.llm.router import parse_structured_response

SYSTEM_PROMPT = "Return only JSON that matches the supplied schema."
UNTRUSTED = {"candidates": [{"id": "fp-1", "title": "SQL injection"}]}


def _request() -> LLMRequest:
    return LLMRequest.build(system_prompt=SYSTEM_PROMPT, untrusted=UNTRUSTED)


def _valid_response() -> dict[str, object]:
    return {
        "decisions": [
            {
                "finding_id": "fp-1",
                "priority": 1,
                "rationale": "Confirmed injection on a public endpoint.",
                "recommended_action": "patch_now",
            }
        ],
        "summary": "One confirmed issue.",
    }


def _router(
    *providers: LLMProvider,
    budget: LLMBudget | None = None,
    max_attempts_per_provider: int = 2,
    backoff_base_seconds: float = 0.25,
    max_backoff_seconds: float = 2.0,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> LLMRouter:
    return LLMRouter(
        providers=providers,
        budget=budget or LLMBudget(),
        max_attempts_per_provider=max_attempts_per_provider,
        backoff_base_seconds=backoff_base_seconds,
        max_backoff_seconds=max_backoff_seconds,
        sleep=sleep,
    )


@pytest.mark.asyncio
async def test_valid_response_is_returned_with_telemetry() -> None:
    provider = MockLLMProvider(
        [_valid_response()],
        prompt_tokens=100,
        completion_tokens=20,
        cost_usd=0.01,
    )
    router = _router(provider)

    result = await router.complete_structured(_request(), TriageResponse)

    assert result.value.decisions[0].finding_id == "fp-1"
    assert result.provider == "mock"
    assert result.attempts == 1
    assert result.fallback_used is False
    assert result.telemetry.calls == 1
    assert result.telemetry.total_tokens == 120
    assert result.telemetry.cost_usd == 0.01
    assert result.telemetry.provider_failures == 0
    assert result.telemetry.validation_failures == 0


@pytest.mark.asyncio
async def test_invalid_json_falls_back_to_the_next_provider() -> None:
    bad = MockLLMProvider(["not json at all"])
    good = MockLLMProvider([_valid_response()])
    router = _router(bad, good, max_attempts_per_provider=1)

    result = await router.complete_structured(_request(), TriageResponse)

    assert result.provider == "mock"
    assert result.attempts == 2
    assert result.fallback_used is True
    assert result.telemetry.validation_failures == 1
    assert result.telemetry.fallback_switches == 1
    assert bad.calls == 1
    assert good.calls == 1


@pytest.mark.asyncio
async def test_schema_violation_falls_back_and_never_returns_free_form() -> None:
    bad = MockLLMProvider(['{"decisions": [{"finding_id": "fp-1"}]}'])
    good = MockLLMProvider([_valid_response()])
    router = _router(bad, good, max_attempts_per_provider=1)

    result = await router.complete_structured(_request(), TriageResponse)

    assert result.value.decisions[0].priority == 1
    assert result.telemetry.validation_failures == 1


@pytest.mark.asyncio
async def test_retry_uses_deterministic_exponential_backoff() -> None:
    delays: list[float] = []

    async def sleep(delay: float) -> None:
        delays.append(delay)

    provider = MockLLMProvider(["not json", _valid_response()])
    router = _router(
        provider,
        max_attempts_per_provider=2,
        backoff_base_seconds=0.5,
        max_backoff_seconds=0.75,
        sleep=sleep,
    )

    result = await router.complete_structured(_request(), TriageResponse)

    assert result.attempts == 2
    assert result.fallback_used is False
    assert delays == [0.5]
    assert result.telemetry.validation_failures == 1


@pytest.mark.asyncio
async def test_provider_errors_are_counted_and_fall_back() -> None:
    class FailingProvider:
        name = "failing"
        model = "failing/model"
        terms = ProviderTerms(True, True)

        def __init__(self) -> None:
            self.calls = 0

        async def complete(self, request: LLMRequest) -> LLMCompletion:
            self.calls += 1
            raise LLMProviderError("failing", "timeout")

    failing = FailingProvider()
    good = MockLLMProvider([_valid_response()])
    router = _router(failing, good, max_attempts_per_provider=1)

    result = await router.complete_structured(_request(), TriageResponse)

    assert failing.calls == 1
    assert result.telemetry.calls == 2
    assert result.telemetry.provider_failures == 1
    assert result.telemetry.unknown_cost_calls == 1


@pytest.mark.asyncio
async def test_all_providers_failing_raises_unavailable_with_telemetry() -> None:
    router = _router(
        MockLLMProvider(["bad", "also bad"]),
        max_attempts_per_provider=2,
    )

    with pytest.raises(LLMUnavailable) as caught:
        await router.complete_structured(_request(), TriageResponse)

    assert caught.value.telemetry.calls == 2
    assert caught.value.telemetry.validation_failures == 2
    assert "llm unavailable" in str(caught.value)


@pytest.mark.asyncio
async def test_empty_provider_chain_fails_closed() -> None:
    router = _router()

    with pytest.raises(LLMUnavailable, match="no approved providers"):
        await router.complete_structured(_request(), TriageResponse)


@pytest.mark.asyncio
async def test_token_cap_stops_the_chain_before_a_second_attempt() -> None:
    bad = MockLLMProvider(["bad"], prompt_tokens=8, completion_tokens=5)
    good = MockLLMProvider([_valid_response()])
    budget = LLMBudget(max_tokens=10)
    router = _router(bad, good, budget=budget, max_attempts_per_provider=1)

    with pytest.raises(LLMUnavailable) as caught:
        await router.complete_structured(_request(), TriageResponse)

    assert caught.value.telemetry.capped is True
    assert caught.value.telemetry.cap_reason is not None
    assert caught.value.telemetry.cap_reason.value == "tokens"
    assert good.calls == 0


@pytest.mark.asyncio
async def test_call_cap_is_enforced_across_providers() -> None:
    budget = LLMBudget(max_calls=1)
    bad = MockLLMProvider(["bad"])
    good = MockLLMProvider([_valid_response()])
    router = _router(bad, good, budget=budget, max_attempts_per_provider=1)

    with pytest.raises(LLMUnavailable) as caught:
        await router.complete_structured(_request(), TriageResponse)

    assert caught.value.telemetry.calls == 1
    assert caught.value.telemetry.cap_reason is not None
    assert caught.value.telemetry.cap_reason.value == "calls"
    assert good.calls == 0


@pytest.mark.asyncio
async def test_time_cap_is_enforced_before_dispatch() -> None:
    class FakeClock:
        def __init__(self) -> None:
            self.value = 0.0

        def __call__(self) -> float:
            return self.value

    clock = FakeClock()
    budget = LLMBudget(max_seconds=5.0, clock=clock)
    clock.value = 5.0
    provider = MockLLMProvider([_valid_response()])
    router = _router(provider, budget=budget)

    with pytest.raises(LLMUnavailable) as caught:
        await router.complete_structured(_request(), TriageResponse)

    assert caught.value.telemetry.cap_reason is not None
    assert caught.value.telemetry.cap_reason.value == "time"
    assert provider.calls == 0


def test_parse_structured_response_accepts_a_json_code_fence() -> None:
    fenced = "```json\n" + json.dumps(_valid_response()) + "\n```"

    parsed = parse_structured_response(fenced, TriageResponse)

    assert parsed.decisions[0].finding_id == "fp-1"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "no object here",
        "{",
        "[]",
        '{"decisions": [], "extra": true}',
        '{"decisions": [{"finding_id": "a", "priority": 1, '
        '"rationale": "x", "recommended_action": "patch_now"}, '
        '{"finding_id": "a", "priority": 2, '
        '"rationale": "y", "recommended_action": "reverify"}]}',
    ],
)
def test_parse_structured_response_rejects_invalid_payloads(text: str) -> None:
    with pytest.raises(LLMResponseFormatError):
        parse_structured_response(text, TriageResponse)


def test_priority_and_action_are_constrained() -> None:
    with pytest.raises(LLMResponseFormatError):
        parse_structured_response(
            json.dumps(
                {
                    "decisions": [
                        {
                            "finding_id": "a",
                            "priority": 9,
                            "rationale": "x",
                            "recommended_action": "delete_everything",
                        }
                    ]
                }
            ),
            TriageResponse,
        )


@pytest.mark.asyncio
async def test_litellm_provider_clamps_tokens_passes_zdr_and_rejects_length_truncation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import types

    from mirsad_worker.llm import LiteLLMProvider

    captured_calls: list[dict[str, object]] = []
    call_responses: list[dict[str, object]] = [
        {
            "choices": [
                {
                    "finish_reason": "length",
                    "message": {"content": '{"decisions":[],"summary":"truncated'},
                }
            ],
            "usage": {"prompt_tokens": 50, "completion_tokens": 25},
        },
        {
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {"content": json.dumps(_valid_response())},
                }
            ],
            "usage": {"prompt_tokens": 55, "completion_tokens": 30},
        },
    ]

    async def fake_acompletion(**kwargs: object) -> dict[str, object]:
        captured_calls.append(dict(kwargs))
        return call_responses[len(captured_calls) - 1]

    fake_litellm = types.SimpleNamespace(
        suppress_debug_info=False,
        acompletion=fake_acompletion,
        completion_cost=lambda **_: 0.001,
    )
    monkeypatch.setitem(sys.modules, "litellm", fake_litellm)

    provider = LiteLLMProvider(
        name="openrouter",
        model="openrouter/deepseek/deepseek-chat",
        terms=ProviderTerms(True, True),
        api_key="or-secret",
        max_output_tokens=900,
        reasoning_effort="low",
    )
    budget = LLMBudget(max_calls=5, max_tokens=10_000)
    router = _router(
        provider,
        budget=budget,
        max_attempts_per_provider=2,
        backoff_base_seconds=0.0,
    )

    req = LLMRequest.build(
        system_prompt=SYSTEM_PROMPT,
        untrusted=UNTRUSTED,
        max_output_tokens=2_000,
    )
    result = await router.complete_structured(req, TriageResponse)

    assert len(captured_calls) == 2
    assert captured_calls[0]["max_tokens"] == 900
    assert captured_calls[0]["reasoning_effort"] == "low"
    assert captured_calls[0]["drop_params"] is True
    assert captured_calls[0]["extra_body"] == {"provider": {"zdr": True}}
    assert result.attempts == 2
    assert result.telemetry.provider_failures == 1
    assert result.telemetry.calls == 2
    assert result.telemetry.prompt_tokens == 105
    assert result.telemetry.completion_tokens == 55


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("exc_cls_name", "status_code"),
    [
        ("BadRequestError", 400),
        ("AuthenticationError", 401),
        ("PermissionDeniedError", 403),
        ("NotFoundError", 404),
    ],
)
async def test_litellm_provider_suppresses_banner_and_fails_fast_on_4xx(
    monkeypatch: pytest.MonkeyPatch,
    exc_cls_name: str,
    status_code: int,
) -> None:
    import sys
    import types

    from mirsad_worker.llm import LiteLLMProvider

    primary_calls = 0
    sleeps: list[float] = []

    class FakeHttpError(RuntimeError):
        def __init__(self, msg: str) -> None:
            super().__init__(msg)
            self.status_code = status_code

    FakeHttpError.__name__ = exc_cls_name

    captured_num_retries: list[object] = []

    async def fake_acompletion(**kwargs: object) -> dict[str, object]:
        nonlocal primary_calls
        primary_calls += 1
        captured_num_retries.append(kwargs.get("num_retries"))
        raise FakeHttpError("sensitive secret fragment must never surface")

    fake_litellm = types.SimpleNamespace(
        suppress_debug_info=False,
        acompletion=fake_acompletion,
    )
    monkeypatch.setitem(sys.modules, "litellm", fake_litellm)

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    primary = LiteLLMProvider(
        name="groq",
        model="groq/openai/gpt-oss-120b",
        terms=ProviderTerms(True, True),
        api_key="groq-secret",
    )
    fallback = MockLLMProvider([_valid_response()], name="fallback")
    router = _router(
        primary,
        fallback,
        max_attempts_per_provider=2,
        sleep=fake_sleep,
    )

    result = await router.complete_structured(_request(), TriageResponse)

    assert fake_litellm.suppress_debug_info is True
    assert captured_num_retries == [0]
    assert primary_calls == 1
    assert sleeps == []
    assert result.provider == "fallback"
    assert result.fallback_used is True
    assert result.telemetry.provider_failures == 1
    assert result.telemetry.fallback_switches == 1


@pytest.mark.asyncio
async def test_litellm_provider_and_router_honor_retry_after_on_429(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import types

    from mirsad_worker.llm import LiteLLMProvider

    class RateLimitError(RuntimeError):
        def __init__(self, msg: str, headers: dict[str, str] | None = None) -> None:
            super().__init__(msg)
            self.status_code = 429
            self.headers = headers

    calls = 0
    sleeps: list[float] = []

    async def fake_acompletion(**kwargs: object) -> dict[str, object]:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RateLimitError("rate limited", headers={"Retry-After": "4.5"})
        if calls == 2:
            raise RateLimitError("Please try again in 99.0s")
        return {
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {"content": json.dumps(_valid_response())},
                }
            ],
            "usage": {"prompt_tokens": 20, "completion_tokens": 10},
        }

    fake_litellm = types.SimpleNamespace(
        suppress_debug_info=False,
        acompletion=fake_acompletion,
        completion_cost=lambda **_: 0.0,
    )
    monkeypatch.setitem(sys.modules, "litellm", fake_litellm)

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    provider = LiteLLMProvider(
        name="groq",
        model="groq/openai/gpt-oss-120b",
        terms=ProviderTerms(True, True),
        api_key="groq-secret",
    )
    router = LLMRouter(
        providers=[provider],
        budget=LLMBudget(max_calls=5, max_tokens=10_000, max_seconds=60.0),
        max_attempts_per_provider=3,
        backoff_base_seconds=0.25,
        max_backoff_seconds=1.0,
        max_retry_after_seconds=12.0,
        sleep=fake_sleep,
    )

    result = await router.complete_structured(_request(), TriageResponse)

    assert result.attempts == 3
    assert sleeps == [4.5, 12.0]

    # When retry-after exceeds remaining wall-clock budget, stop retrying without sleeping.
    sleeps.clear()
    calls = 0

    class TightClock:
        def __init__(self) -> None:
            self.now = 0.0

        def __call__(self) -> float:
            return self.now

    tight_budget = LLMBudget(max_calls=5, max_tokens=10_000, max_seconds=3.0, clock=TightClock())
    tight_router = LLMRouter(
        providers=[provider],
        budget=tight_budget,
        max_attempts_per_provider=3,
        sleep=fake_sleep,
    )
    with pytest.raises(LLMUnavailable):
        await tight_router.complete_structured(_request(), TriageResponse)
    assert sleeps == []
    assert calls == 1
