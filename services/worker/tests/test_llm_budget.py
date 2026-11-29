"""Tests for hard per-scan LLM caps and telemetry."""

from __future__ import annotations

from typing import Any

import pytest

from mirsad_worker.llm import (
    LLMBudget,
    LLMBudgetExhausted,
    LLMCapReason,
    LLMUsage,
)


class FakeClock:
    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        return self.value


def test_defaults_match_the_product_caps() -> None:
    budget = LLMBudget()

    assert budget.max_calls == 25
    assert budget.max_tokens == 100_000
    assert budget.max_seconds == 900.0
    assert budget.snapshot().capped is False


def test_call_cap_refuses_the_next_attempt() -> None:
    budget = LLMBudget(max_calls=2)

    budget.record(LLMUsage(1, 1))
    budget.record(LLMUsage(1, 1))

    assert budget.capped is True
    assert budget.cap_reason() is LLMCapReason.CALLS
    with pytest.raises(LLMBudgetExhausted) as caught:
        budget.ensure_available()
    assert caught.value.reason is LLMCapReason.CALLS


def test_token_cap_counts_prompt_and_completion_tokens() -> None:
    budget = LLMBudget(max_tokens=10)

    budget.record(LLMUsage(6, 3))
    assert budget.capped is False
    budget.record(LLMUsage(0, 1))

    assert budget.total_tokens == 10
    assert budget.cap_reason() is LLMCapReason.TOKENS
    with pytest.raises(LLMBudgetExhausted):
        budget.ensure_available()


def test_time_cap_uses_the_injected_clock() -> None:
    clock = FakeClock()
    budget = LLMBudget(max_seconds=10.0, clock=clock)

    clock.value = 9.9
    budget.ensure_available()
    assert budget.capped is False

    clock.value = 10.0
    assert budget.cap_reason() is LLMCapReason.TIME
    with pytest.raises(LLMBudgetExhausted) as caught:
        budget.ensure_available()
    assert caught.value.reason is LLMCapReason.TIME


def test_cost_and_unknown_cost_are_accounted_honestly() -> None:
    budget = LLMBudget()
    budget.record(LLMUsage(10, 5, cost_usd=0.25))
    budget.record(LLMUsage(10, 5, cost_usd=None))
    budget.record(LLMUsage(10, 5, cost_usd=0.5))

    snapshot = budget.snapshot()
    assert snapshot.cost_usd == 0.75
    assert snapshot.unknown_cost_calls == 1
    assert snapshot.total_tokens == 45
    assert snapshot.remaining_tokens == 100_000 - 45
    assert snapshot.remaining_calls == 22


def test_snapshot_serializes_without_private_state() -> None:
    budget = LLMBudget(max_calls=5, max_tokens=100, max_seconds=None)
    budget.record(LLMUsage(1, 2, cost_usd=0.1))

    payload = budget.snapshot().to_dict()
    assert payload["calls_used"] == 1
    assert payload["total_tokens"] == 3
    assert payload["cost_usd"] == 0.1
    assert payload["cap_reason"] is None
    assert "clock" not in payload


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"max_calls": 0}, "max_calls"),
        ({"max_calls": 26}, "max_calls"),
        ({"max_tokens": 0}, "max_tokens"),
        ({"max_tokens": 100_001}, "max_tokens"),
        ({"max_seconds": 0}, "max_seconds"),
        ({"max_seconds": 901.0}, "max_seconds"),
    ],
)
def test_invalid_caps_are_rejected(kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        LLMBudget(**kwargs)


def test_negative_usage_is_rejected() -> None:
    with pytest.raises(ValueError):
        LLMUsage(-1, 0)
    with pytest.raises(ValueError):
        LLMUsage(0, -1)
    with pytest.raises(ValueError):
        LLMUsage(0, 0, cost_usd=-0.01)
