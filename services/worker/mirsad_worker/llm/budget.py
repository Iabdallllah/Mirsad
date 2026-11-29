"""Hard per-scan LLM caps and usage accounting (plan.md §11.2, §12.3).

The caps mirror the product limits: 100,000 tokens and 25 calls per scan,
inside the scan's 15-minute wall-clock window. The budget is deliberately
conservative: once a cap is reached, the next attempt is refused before any
provider call, and the Red Agent degrades to deterministic-only output.

Cost is recorded only when a provider reports it. Unknown costs are counted
instead of being reported as zero, so telemetry never overstates certainty.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

Clock = Callable[[], float]

DEFAULT_MAX_TOKENS = 100_000
DEFAULT_MAX_CALLS = 25
DEFAULT_MAX_SECONDS = 15 * 60


class LLMCapReason(str, Enum):
    """Why the next LLM call is refused."""

    CALLS = "calls"
    TOKENS = "tokens"
    TIME = "time"


class LLMBudgetExhausted(RuntimeError):
    """Raised before dispatch when an LLM cap has been reached."""

    def __init__(self, reason: LLMCapReason) -> None:
        super().__init__(f"llm budget exhausted: {reason.value}")
        self.reason = reason


@dataclass(frozen=True)
class LLMUsage:
    """Token and cost usage reported by one provider call."""

    prompt_tokens: int
    completion_tokens: int
    cost_usd: float | None = None

    def __post_init__(self) -> None:
        if self.prompt_tokens < 0 or self.completion_tokens < 0:
            raise ValueError("token counts cannot be negative")
        if self.cost_usd is not None and self.cost_usd < 0:
            raise ValueError("cost cannot be negative")

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@dataclass(frozen=True)
class LLMBudgetSnapshot:
    """Immutable view of LLM usage for receipts and tests."""

    max_calls: int
    max_tokens: int
    max_seconds: float | None
    calls_used: int
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float
    unknown_cost_calls: int
    elapsed_seconds: float
    capped: bool
    cap_reason: LLMCapReason | None

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    @property
    def remaining_calls(self) -> int:
        return max(self.max_calls - self.calls_used, 0)

    @property
    def remaining_tokens(self) -> int:
        return max(self.max_tokens - self.total_tokens, 0)

    def to_dict(self) -> dict[str, object]:
        return {
            "max_calls": self.max_calls,
            "max_tokens": self.max_tokens,
            "max_seconds": self.max_seconds,
            "calls_used": self.calls_used,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "cost_usd": round(self.cost_usd, 6),
            "unknown_cost_calls": self.unknown_cost_calls,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "capped": self.capped,
            "cap_reason": self.cap_reason.value if self.cap_reason else None,
        }


@dataclass
class LLMBudget:
    """Per-scan LLM call, token, and time budget.

    Limits may only be tightened relative to the product defaults; the
    constructor rejects zero/negative values so a misconfiguration cannot
    silently disable a cap.
    """

    max_calls: int = DEFAULT_MAX_CALLS
    max_tokens: int = DEFAULT_MAX_TOKENS
    max_seconds: float | None = DEFAULT_MAX_SECONDS
    clock: Clock = time.monotonic
    _started_at: float = field(init=False, repr=False)
    _calls: int = field(default=0, init=False, repr=False)
    _prompt_tokens: int = field(default=0, init=False, repr=False)
    _completion_tokens: int = field(default=0, init=False, repr=False)
    _cost_usd: float = field(default=0.0, init=False, repr=False)
    _unknown_cost_calls: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        if not 1 <= self.max_calls <= DEFAULT_MAX_CALLS:
            raise ValueError(
                f"max_calls must be between 1 and {DEFAULT_MAX_CALLS}"
            )
        if not 1 <= self.max_tokens <= DEFAULT_MAX_TOKENS:
            raise ValueError(
                f"max_tokens must be between 1 and {DEFAULT_MAX_TOKENS}"
            )
        if self.max_seconds is not None and not 0 < self.max_seconds <= DEFAULT_MAX_SECONDS:
            raise ValueError(
                f"max_seconds must be positive and at most {DEFAULT_MAX_SECONDS} or None"
            )
        self._started_at = self.clock()

    @property
    def calls_used(self) -> int:
        return self._calls

    @property
    def total_tokens(self) -> int:
        return self._prompt_tokens + self._completion_tokens

    @property
    def cost_usd(self) -> float:
        return self._cost_usd

    def elapsed_seconds(self) -> float:
        return max(self.clock() - self._started_at, 0.0)

    def expired(self) -> bool:
        if self.max_seconds is None:
            return False
        return self.elapsed_seconds() >= self.max_seconds

    def cap_reason(self) -> LLMCapReason | None:
        """Return the first cap that blocks another call, if any."""

        if self._calls >= self.max_calls:
            return LLMCapReason.CALLS
        if self.total_tokens >= self.max_tokens:
            return LLMCapReason.TOKENS
        if self.expired():
            return LLMCapReason.TIME
        return None

    @property
    def capped(self) -> bool:
        return self.cap_reason() is not None

    def ensure_available(self) -> None:
        """Raise before dispatch when another call would exceed a cap."""

        reason = self.cap_reason()
        if reason is not None:
            raise LLMBudgetExhausted(reason)

    def record(self, usage: LLMUsage) -> None:
        """Record one dispatched call, even when the provider returned an error."""

        self._calls += 1
        self._prompt_tokens += usage.prompt_tokens
        self._completion_tokens += usage.completion_tokens
        if usage.cost_usd is None:
            self._unknown_cost_calls += 1
        else:
            self._cost_usd += usage.cost_usd

    def snapshot(self) -> LLMBudgetSnapshot:
        reason = self.cap_reason()
        return LLMBudgetSnapshot(
            max_calls=self.max_calls,
            max_tokens=self.max_tokens,
            max_seconds=self.max_seconds,
            calls_used=self._calls,
            prompt_tokens=self._prompt_tokens,
            completion_tokens=self._completion_tokens,
            cost_usd=self._cost_usd,
            unknown_cost_calls=self._unknown_cost_calls,
            elapsed_seconds=self.elapsed_seconds(),
            capped=reason is not None,
            cap_reason=reason,
        )
