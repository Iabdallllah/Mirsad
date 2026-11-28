"""Per-scan request, endpoint, and time budgets (plan.md §11.2, AGENTS.md §6).

The egress guard owns the hard request cap. This class adds a soft recon
reserve so discovery cannot consume the entire budget before the playbooks
run, plus an endpoint cap and a wall-clock deadline. All limits are
tightenings only; the guard still refuses anything above the mode hard cap.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from .coverage import SkipReason
from .egress import EgressGuard, EgressPolicy, ScanMode

Clock = Callable[[], float]


class ScanBudgetExhausted(RuntimeError):
    """Raised before dispatch when the scan's soft budget is exhausted."""

    def __init__(self, reason: SkipReason) -> None:
        super().__init__(f"scan budget exhausted: {reason.value}")
        self.reason = reason


def default_recon_reserve(policy: EgressPolicy) -> int:
    """Leave the majority of the budget for deterministic playbooks."""

    if policy.mode is ScanMode.SAFE:
        return min(80, policy.effective_max_requests)
    return min(200, policy.effective_max_requests)


def default_endpoint_budget(policy: EgressPolicy) -> int:
    return 50 if policy.mode is ScanMode.SAFE else 100


@dataclass
class ScanBudget:
    guard: EgressGuard
    recon_reserve: int
    max_endpoints: int
    max_seconds: float | None = None
    clock: Clock = time.monotonic
    _started_at: float = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if self.recon_reserve < 0:
            raise ValueError("recon_reserve cannot be negative")
        if self.recon_reserve > self.guard.policy.effective_max_requests:
            raise ValueError("recon_reserve cannot exceed the request budget")
        if self.max_endpoints < 1:
            raise ValueError("max_endpoints must be positive")
        if self.max_seconds is not None and self.max_seconds <= 0:
            raise ValueError("max_seconds must be positive or None")
        self._started_at = self.clock()

    @property
    def request_budget(self) -> int:
        return self.guard.policy.effective_max_requests

    @property
    def requests_used(self) -> int:
        return self.guard.requests_made

    @property
    def remaining_requests(self) -> int:
        return self.guard.remaining_requests

    @property
    def recon_remaining(self) -> int:
        return max(self.recon_reserve - self.guard.requests_made, 0)

    def recon_allowed(self) -> bool:
        return (
            self.recon_remaining > 0
            and self.remaining_requests > 0
            and not self.expired()
        )

    def playbook_allowed(self) -> bool:
        return self.remaining_requests > 0 and not self.expired()

    def expired(self) -> bool:
        if self.max_seconds is None:
            return False
        return (self.clock() - self._started_at) >= self.max_seconds
