"""Deterministic fallback router with strict schema validation.

Every attempt is preceded by the hard per-scan cap check and followed by usage
accounting, including failed attempts. Providers are tried in the configured
order with exponential backoff between attempts; there is no randomness and no
provider selection based on target content (AGENTS.md §8, plan.md §11.3).

The router only returns a Pydantic-validated object. A model that emits prose,
unknown fields, or malformed JSON is treated as a failed attempt and the next
provider in the chain is tried. If the chain is exhausted, the caller gets
``LLMUnavailable`` and must continue deterministically.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ValidationError

from .budget import (
    LLMBudget,
    LLMBudgetExhausted,
    LLMCapReason,
    LLMUsage,
)
from .provider import LLMProvider, LLMProviderError, LLMRequest

T = TypeVar("T", bound=BaseModel)
Sleeper = Callable[[float], Awaitable[None]]


class LLMResponseFormatError(RuntimeError):
    """The provider response was not a schema-valid JSON object."""


class LLMUnavailable(RuntimeError):
    """No provider produced a valid response within the configured budget."""

    def __init__(self, reason: str, telemetry: LLMTelemetry) -> None:
        super().__init__(f"llm unavailable: {reason}")
        self.reason = reason
        self.telemetry = telemetry


@dataclass(frozen=True)
class LLMTelemetry:
    """Per-scan LLM usage and failure counts for receipts and tests."""

    calls: int
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float
    unknown_cost_calls: int
    provider_failures: int
    validation_failures: int
    fallback_switches: int
    capped: bool
    cap_reason: LLMCapReason | None

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def to_dict(self) -> dict[str, object]:
        return {
            "calls": self.calls,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "cost_usd": round(self.cost_usd, 6),
            "unknown_cost_calls": self.unknown_cost_calls,
            "provider_failures": self.provider_failures,
            "validation_failures": self.validation_failures,
            "fallback_switches": self.fallback_switches,
            "capped": self.capped,
            "cap_reason": self.cap_reason.value if self.cap_reason else None,
        }


@dataclass(frozen=True)
class LLMResult(Generic[T]):
    """A validated response plus the telemetry of the attempt that produced it."""

    value: T
    provider: str
    model: str
    usage: LLMUsage
    attempts: int
    fallback_used: bool
    telemetry: LLMTelemetry


@dataclass
class LLMRouter:
    """Ordered, capped, schema-validated LLM fallback chain."""

    providers: Sequence[LLMProvider]
    budget: LLMBudget
    max_attempts_per_provider: int = 2
    backoff_base_seconds: float = 0.25
    max_backoff_seconds: float = 2.0
    max_retry_after_seconds: float = 30.0
    sleep: Sleeper = asyncio.sleep
    _provider_failures: int = field(default=0, init=False, repr=False)
    _validation_failures: int = field(default=0, init=False, repr=False)
    _fallback_switches: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.max_attempts_per_provider < 1:
            raise ValueError("max_attempts_per_provider must be positive")
        if self.backoff_base_seconds < 0:
            raise ValueError("backoff_base_seconds cannot be negative")
        if self.max_backoff_seconds < 0:
            raise ValueError("max_backoff_seconds cannot be negative")
        if self.max_retry_after_seconds < 0:
            raise ValueError("max_retry_after_seconds cannot be negative")

    @property
    def configured_providers(self) -> tuple[str, ...]:
        return tuple(provider.name for provider in self.providers)

    def telemetry(self) -> LLMTelemetry:
        snapshot = self.budget.snapshot()
        return LLMTelemetry(
            calls=snapshot.calls_used,
            prompt_tokens=snapshot.prompt_tokens,
            completion_tokens=snapshot.completion_tokens,
            cost_usd=snapshot.cost_usd,
            unknown_cost_calls=snapshot.unknown_cost_calls,
            provider_failures=self._provider_failures,
            validation_failures=self._validation_failures,
            fallback_switches=self._fallback_switches,
            capped=snapshot.capped,
            cap_reason=snapshot.cap_reason,
        )

    async def complete_structured(
        self,
        request: LLMRequest,
        schema: type[T],
    ) -> LLMResult[T]:
        """Try providers in order and return the first schema-valid response."""

        if not self.providers:
            raise LLMUnavailable(
                "no approved providers configured",
                self.telemetry(),
            )

        attempts = 0
        fallback_used = False
        last_reason = "all providers failed"

        for provider_index, provider in enumerate(self.providers):
            if provider_index > 0:
                fallback_used = True
                self._fallback_switches += 1

            for attempt in range(self.max_attempts_per_provider):
                try:
                    self.budget.ensure_available()
                except LLMBudgetExhausted as exc:
                    raise LLMUnavailable(
                        f"cap reached: {exc.reason.value}",
                        self.telemetry(),
                    ) from exc

                attempts += 1
                try:
                    completion = await provider.complete(request)
                except LLMProviderError as exc:
                    self._provider_failures += 1
                    self.budget.record(
                        exc.usage if exc.usage is not None else LLMUsage(0, 0, cost_usd=None)
                    )
                    last_reason = f"provider {provider.name} failed ({exc.reason})"
                    if self.budget.capped or not exc.retryable:
                        break
                    if attempt + 1 < self.max_attempts_per_provider:
                        delay = self._retry_delay(
                            attempt, retry_after_seconds=exc.retry_after_seconds
                        )
                        if delay is None:
                            break
                        await self.sleep(delay)
                    continue
                except Exception as exc:
                    # Adapters are expected to wrap failures, but a bug must
                    # still fail closed into the next provider rather than
                    # aborting the whole scan.
                    self._provider_failures += 1
                    self.budget.record(LLMUsage(0, 0, cost_usd=None))
                    last_reason = f"provider {provider.name} failed: {type(exc).__name__}"
                    if self.budget.capped:
                        break
                    if attempt + 1 < self.max_attempts_per_provider:
                        await self.sleep(self._backoff(attempt))
                    continue

                self.budget.record(completion.usage)
                try:
                    value = parse_structured_response(completion.text, schema)
                except LLMResponseFormatError as exc:
                    self._validation_failures += 1
                    last_reason = str(exc)
                    if self.budget.capped:
                        break
                    if attempt + 1 < self.max_attempts_per_provider:
                        await self.sleep(self._backoff(attempt))
                    continue

                return LLMResult(
                    value=value,
                    provider=completion.provider,
                    model=completion.model,
                    usage=completion.usage,
                    attempts=attempts,
                    fallback_used=fallback_used,
                    telemetry=self.telemetry(),
                )

            if self.budget.capped:
                break

        raise LLMUnavailable(last_reason, self.telemetry())

    def _backoff(self, attempt: int) -> float:
        return min(
            self.backoff_base_seconds * (2.0**attempt),
            self.max_backoff_seconds,
        )

    def _retry_delay(
        self,
        attempt: int,
        *,
        retry_after_seconds: float | None = None,
    ) -> float | None:
        delay = self._backoff(attempt)
        if retry_after_seconds is not None and retry_after_seconds > 0:
            delay = min(max(delay, retry_after_seconds), self.max_retry_after_seconds)
        if self.budget.max_seconds is not None:
            remaining = max(self.budget.max_seconds - self.budget.elapsed_seconds(), 0.0)
            if delay >= remaining:
                return None
        return delay


def parse_structured_response(text: str, schema: type[T]) -> T:
    """Extract one JSON object and validate it strictly against ``schema``."""

    candidate = _strip_code_fence(text.strip())
    start = candidate.find("{")
    end = candidate.rfind("}")
    if start < 0 or end <= start:
        raise LLMResponseFormatError("response did not contain a JSON object")
    candidate = candidate[start : end + 1]

    try:
        raw: Any = json.loads(candidate)
    except json.JSONDecodeError as exc:
        raise LLMResponseFormatError("response was not valid JSON") from exc
    if not isinstance(raw, dict):
        raise LLMResponseFormatError("response JSON was not an object")

    try:
        return schema.model_validate(raw)
    except ValidationError as exc:
        raise LLMResponseFormatError("response failed schema validation") from exc


def _strip_code_fence(text: str) -> str:
    if not text.startswith("```"):
        return text
    lines = text.splitlines()
    if lines and lines[0].startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    return "\n".join(lines)
