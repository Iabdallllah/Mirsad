"""Unit tests for deterministic scan-to-scan diff classification (Phase 2)."""

from __future__ import annotations

from datetime import UTC, datetime

from app.diff import BaselineScanInfo, ScanFindingObservation, compute_scan_diff


def _obs(
    fp: str,
    *,
    severity: str = "high",
    confidence: str = "confirmed",
    status_at_scan: str = "open",
    current_status: str = "open",
    title: str = "Finding title",
    endpoint_path: str = "/api/items",
    first_seen_scan_id: str = "scan-1",
    last_seen_scan_id: str = "scan-1",
    verified_at: datetime | None = None,
) -> ScanFindingObservation:
    return ScanFindingObservation(
        fingerprint=fp,
        finding_id=f"id-{fp}",
        vuln_type="sql_injection",
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        status_at_scan=status_at_scan,  # type: ignore[arg-type]
        current_status=current_status,  # type: ignore[arg-type]
        title=title,
        endpoint_path=endpoint_path,
        http_method="GET",
        parameter="q",
        owasp_category="A03:2021",
        first_seen_scan_id=first_seen_scan_id,
        last_seen_scan_id=last_seen_scan_id,
        verified_at=verified_at,
    )


def _baseline() -> BaselineScanInfo:
    now = datetime(2026, 11, 29, 10, 0, tzinfo=UTC)
    return BaselineScanInfo(
        id="scan-1",
        status="completed",
        trigger="manual",
        policy_mode="deep",
        created_at=now,
        finished_at=now,
    )


def test_diff_classifies_new_persistent_verified_fixed_regression_and_not_observed() -> None:
    base_findings = [
        _obs("fp-persist", severity="high", title="Persistent SQLi"),
        _obs(
            "fp-fixed",
            severity="critical",
            status_at_scan="open",
            current_status="verified_fixed",
            verified_at=datetime(2026, 11, 29, 11, 0, tzinfo=UTC),
            title="Fixed XSS",
        ),
        _obs(
            "fp-unverified-missing",
            severity="medium",
            status_at_scan="open",
            current_status="open",
            title="Unverified Missing Finding",
        ),
    ]
    target_findings = [
        _obs(
            "fp-persist",
            severity="high",
            last_seen_scan_id="scan-2",
            title="Persistent SQLi",
        ),
        _obs(
            "fp-new-suspected",
            severity="low",
            confidence="suspected",
            first_seen_scan_id="scan-2",
            last_seen_scan_id="scan-2",
            title="Suspected Info",
        ),
        _obs(
            "fp-new-confirmed",
            severity="critical",
            confidence="confirmed",
            first_seen_scan_id="scan-2",
            last_seen_scan_id="scan-2",
            title="New Critical SQLi token=SECRET_LEAK_123",
        ),
        _obs(
            "fp-regressed",
            severity="high",
            status_at_scan="regression",
            current_status="regression",
            first_seen_scan_id="scan-0",
            last_seen_scan_id="scan-2",
            verified_at=datetime(2026, 11, 28, 12, 0, tzinfo=UTC),
            title="Regressed IDOR",
        ),
    ]

    diff = compute_scan_diff(
        scan_id="scan-2",
        domain_id="dom-1",
        scan_status="completed",
        baseline=_baseline(),
        base_findings=base_findings,
        target_findings=target_findings,
    )

    assert diff.comparison_ready is True
    assert diff.has_baseline is True
    assert diff.summary.new_count == 2
    assert diff.summary.confirmed_new_count == 1
    assert diff.summary.suspected_new_count == 1
    assert diff.summary.persistent_count == 1
    assert diff.summary.verified_fixed_count == 1
    assert diff.summary.regression_count == 1
    assert diff.summary.not_observed_count == 1

    # Deterministic severity-then-fingerprint ordering
    assert [item.fingerprint for item in diff.new] == ["fp-new-confirmed", "fp-new-suspected"]
    assert "SECRET_LEAK_123" not in diff.new[0].title
    assert [item.fingerprint for item in diff.persistent] == ["fp-persist"]
    assert [item.fingerprint for item in diff.verified_fixed] == ["fp-fixed"]
    assert [item.fingerprint for item in diff.regression] == ["fp-regressed"]
    assert [item.fingerprint for item in diff.not_observed] == ["fp-unverified-missing"]
    assert diff.honesty_note is not None
    assert "unverified" in diff.honesty_note.lower()


def test_diff_without_baseline_and_during_active_scan() -> None:
    running = compute_scan_diff(
        scan_id="scan-2",
        domain_id="dom-1",
        scan_status="running",
        baseline=_baseline(),
        base_findings=[_obs("fp-a")],
        target_findings=[],
    )
    assert running.comparison_ready is False
    assert running.has_baseline is True
    assert running.new == []

    first = compute_scan_diff(
        scan_id="scan-1",
        domain_id="dom-1",
        scan_status="partial",
        baseline=None,
        base_findings=[],
        target_findings=[_obs("fp-1", severity="medium")],
    )
    assert first.comparison_ready is True
    assert first.has_baseline is False
    assert first.summary.new_count == 1
    assert first.summary.verified_fixed_count == 0
    assert first.honesty_note is not None
    assert "no earlier completed scan" in first.honesty_note.lower()
