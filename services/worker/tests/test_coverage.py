"""Coverage Receipt tests (plan.md §8.1, §11.2)."""

from __future__ import annotations

import json

import pytest

from mirsad_worker.coverage import (
    CoverageOutcome,
    CoverageTracker,
    DiscoveryStatus,
    SkipReason,
)


def _tracker(**overrides: int | str) -> CoverageTracker:
    values: dict[str, int | str] = {
        "target": "app.example.com",
        "mode": "safe",
        "environment": "production",
        "request_budget": 300,
        "endpoint_budget": 50,
        "recon_request_budget": 80,
    }
    values.update(overrides)
    return CoverageTracker(**values)  # type: ignore[arg-type]


def test_receipt_counts_and_deterministic_json() -> None:
    tracker = _tracker()
    tracker.record_discovery(
        kind="seed",
        path="/",
        status=DiscoveryStatus.FOUND,
        detail="http_200",
    )
    tracker.register_endpoint(method="GET", path="/", source="seed")
    tracker.register_endpoint(method="GET", path="/api/users/{id}", source="openapi")
    tracker.mark_scanned(
        method="GET",
        path="/",
        status_code=200,
        tests_run=3,
        findings=1,
    )
    tracker.mark_skipped(
        method="GET",
        path="/api/users/{id}",
        source="openapi",
        reason=SkipReason.AUTH_REQUIRED,
        status_code=401,
    )
    tracker.record_recon_request()
    tracker.record_playbook_request()
    tracker.record_refusal(SkipReason.DESTRUCTIVE_PAYLOAD_REFUSED)
    tracker.record_refusal("destructive_sql")

    first = tracker.finalize(requests_used=2).to_dict()
    second = tracker.finalize(requests_used=2).to_dict()

    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert first["endpoints_discovered"] == 2
    assert first["endpoints_scanned"] == 1
    assert first["endpoints_skipped"] == 1
    assert first["skipped_by_reason"] == {"auth_required": 1}
    assert first["refusals_by_reason"] == {
        "destructive_payload_refused": 1,
        "destructive_sql": 1,
    }
    assert first["requests_used"] == 2
    assert first["recon_requests_used"] == 1
    assert first["playbook_requests_used"] == 1
    assert first["reachable"] is True
    assert first["capped"] is False


def test_pending_entry_becomes_capped() -> None:
    tracker = _tracker()
    tracker.register_endpoint(method="GET", path="/pending", source="html")
    receipt = tracker.finalize()
    assert receipt.endpoints_capped == 1
    assert receipt.capped is True
    assert receipt.entries[0].outcome is CoverageOutcome.CAPPED


def test_explicit_cap_is_sticky() -> None:
    tracker = _tracker()
    tracker.mark_capped(
        method="GET",
        path="/a",
        source="html",
        reason=SkipReason.MAX_ENDPOINTS_REACHED,
    )
    tracker.cap(SkipReason.TIME_BUDGET_EXHAUSTED)
    receipt = tracker.finalize()
    assert receipt.cap_reason is SkipReason.MAX_ENDPOINTS_REACHED


def test_unreachable_target_is_reported() -> None:
    tracker = _tracker()
    tracker.set_reachable(False)
    tracker.cap(SkipReason.TARGET_UNREACHABLE)
    receipt = tracker.finalize()
    assert receipt.reachable is False
    assert receipt.capped is True
    assert receipt.cap_reason is SkipReason.TARGET_UNREACHABLE


@pytest.mark.parametrize(
    "overrides",
    [
        {"request_budget": 0},
        {"endpoint_budget": 0},
        {"recon_request_budget": -1},
    ],
)
def test_invalid_budgets_are_rejected(overrides: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        _tracker(**overrides)
