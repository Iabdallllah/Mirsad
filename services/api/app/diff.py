"""Deterministic scan-to-scan finding comparison by stable fingerprint.

Classifies findings across a baseline scan and target scan into:
- ``new``: introduced in the target scan (not seen in baseline, not a regression)
- ``persistent``: observed in both baseline and target scans
- ``verified_fixed``: observed in baseline, absent from target, and confirmed ``verified_fixed``
- ``regression``: previously verified fixed and re-detected in the target scan
- ``not_observed``: observed in baseline, absent from target, but NOT verified fixed
  (honest accounting so partial/blocked/unverified absences never fabricate fixes)
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from app.sanitizer import sanitize_text
from app.schemas import (
    ConfidenceLiteral,
    DiffCategoryLiteral,
    FindingStatusLiteral,
    PolicyModeLiteral,
    ScanDiffBaselineOut,
    ScanDiffItemOut,
    ScanDiffOut,
    ScanDiffSummaryOut,
    ScanStatusLiteral,
    ScanTriggerLiteral,
    SeverityLiteral,
)

_SEVERITY_RANK: dict[SeverityLiteral, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

_ACTIVE_SCAN_STATUSES = frozenset({"queued", "running"})
_INCOMPLETE_SCAN_STATUSES = frozenset(
    {"partial", "blocked", "unreachable", "failed", "cancelled"}
)


@dataclass(frozen=True)
class BaselineScanInfo:
    id: str
    status: ScanStatusLiteral
    trigger: ScanTriggerLiteral
    policy_mode: PolicyModeLiteral
    created_at: datetime
    finished_at: datetime | None


@dataclass(frozen=True)
class ScanFindingObservation:
    fingerprint: str
    finding_id: str | None
    vuln_type: str
    severity: SeverityLiteral
    confidence: ConfidenceLiteral
    status_at_scan: FindingStatusLiteral
    current_status: FindingStatusLiteral
    title: str
    endpoint_path: str | None
    http_method: str | None
    parameter: str | None
    owasp_category: str | None
    first_seen_scan_id: str | None
    last_seen_scan_id: str | None
    verified_at: datetime | None


def _to_diff_item(
    obs: ScanFindingObservation,
    category: DiffCategoryLiteral,
) -> ScanDiffItemOut:
    return ScanDiffItemOut(
        fingerprint=obs.fingerprint,
        finding_id=obs.finding_id,
        category=category,
        vuln_type=sanitize_text(obs.vuln_type),
        severity=obs.severity,
        confidence=obs.confidence,
        status=obs.current_status,
        title=sanitize_text(obs.title),
        endpoint_path=sanitize_text(obs.endpoint_path) if obs.endpoint_path is not None else None,
        http_method=obs.http_method.upper() if obs.http_method else None,
        parameter=sanitize_text(obs.parameter) if obs.parameter is not None else None,
        owasp_category=(
            sanitize_text(obs.owasp_category) if obs.owasp_category is not None else None
        ),
        first_seen_scan_id=obs.first_seen_scan_id,
        last_seen_scan_id=obs.last_seen_scan_id,
        verified_at=obs.verified_at,
    )


def _sort_items(items: list[ScanDiffItemOut]) -> list[ScanDiffItemOut]:
    return sorted(items, key=lambda item: (_SEVERITY_RANK[item.severity], item.fingerprint))


def _baseline_out(baseline: BaselineScanInfo | None) -> ScanDiffBaselineOut | None:
    if baseline is None:
        return None
    return ScanDiffBaselineOut(
        id=baseline.id,
        status=baseline.status,
        trigger=baseline.trigger,
        policy_mode=baseline.policy_mode,
        created_at=baseline.created_at,
        finished_at=baseline.finished_at,
    )


def compute_scan_diff(
    *,
    scan_id: str,
    domain_id: str,
    scan_status: ScanStatusLiteral,
    baseline: BaselineScanInfo | None,
    base_findings: Sequence[ScanFindingObservation],
    target_findings: Sequence[ScanFindingObservation],
) -> ScanDiffOut:
    """Compare baseline and target scan findings deterministically by fingerprint."""

    baseline_out = _baseline_out(baseline)

    if scan_status in _ACTIVE_SCAN_STATUSES:
        return ScanDiffOut(
            scan_id=scan_id,
            domain_id=domain_id,
            scan_status=scan_status,
            comparison_ready=False,
            has_baseline=baseline is not None,
            baseline_scan=baseline_out,
            summary=ScanDiffSummaryOut(
                new_count=0,
                persistent_count=0,
                verified_fixed_count=0,
                regression_count=0,
                not_observed_count=0,
                confirmed_new_count=0,
                suspected_new_count=0,
            ),
            new=[],
            persistent=[],
            verified_fixed=[],
            regression=[],
            not_observed=[],
            honesty_note=(
                "Scan is still in progress; diff comparison will populate once execution finishes."
            ),
        )

    new_items: list[ScanDiffItemOut] = []
    persistent_items: list[ScanDiffItemOut] = []
    verified_fixed_items: list[ScanDiffItemOut] = []
    regression_items: list[ScanDiffItemOut] = []
    not_observed_items: list[ScanDiffItemOut] = []

    if baseline is None:
        for obs in target_findings:
            if obs.status_at_scan == "regression" or obs.current_status == "regression":
                regression_items.append(_to_diff_item(obs, "regression"))
            else:
                new_items.append(_to_diff_item(obs, "new"))
    else:
        base_by_fp = {obs.fingerprint: obs for obs in base_findings}
        target_by_fp = {obs.fingerprint: obs for obs in target_findings}
        for fp in sorted(set(base_by_fp) | set(target_by_fp)):
            base_item = base_by_fp.get(fp)
            target_item = target_by_fp.get(fp)
            if target_item is not None:
                is_regression = target_item.status_at_scan == "regression" or (
                    base_item is None
                    and (
                        target_item.current_status == "regression"
                        or (
                            target_item.verified_at is not None
                            and target_item.first_seen_scan_id != scan_id
                        )
                    )
                )
                if is_regression:
                    regression_items.append(_to_diff_item(target_item, "regression"))
                elif base_item is not None:
                    persistent_items.append(_to_diff_item(target_item, "persistent"))
                else:
                    new_items.append(_to_diff_item(target_item, "new"))
            elif base_item is not None:
                if base_item.current_status == "verified_fixed":
                    verified_fixed_items.append(_to_diff_item(base_item, "verified_fixed"))
                else:
                    not_observed_items.append(_to_diff_item(base_item, "not_observed"))

    new_sorted = _sort_items(new_items)
    persistent_sorted = _sort_items(persistent_items)
    verified_fixed_sorted = _sort_items(verified_fixed_items)
    regression_sorted = _sort_items(regression_items)
    not_observed_sorted = _sort_items(not_observed_items)

    honesty_note: str | None = None
    if baseline is None:
        honesty_note = "No earlier completed scan is available for baseline comparison yet."
    elif scan_status in _INCOMPLETE_SCAN_STATUSES:
        honesty_note = (
            f"Target scan ended with incomplete coverage ({scan_status}); "
            "findings not observed in this episode are not marked Verified Fixed."
        )
    elif not_observed_sorted:
        honesty_note = (
            "Baseline findings not observed in this scan remain unverified until "
            "a focused re-attack confirms remediation."
        )

    return ScanDiffOut(
        scan_id=scan_id,
        domain_id=domain_id,
        scan_status=scan_status,
        comparison_ready=True,
        has_baseline=baseline is not None,
        baseline_scan=baseline_out,
        summary=ScanDiffSummaryOut(
            new_count=len(new_sorted),
            persistent_count=len(persistent_sorted),
            verified_fixed_count=len(verified_fixed_sorted),
            regression_count=len(regression_sorted),
            not_observed_count=len(not_observed_sorted),
            confirmed_new_count=sum(1 for item in new_sorted if item.confidence == "confirmed"),
            suspected_new_count=sum(1 for item in new_sorted if item.confidence == "suspected"),
        ),
        new=new_sorted,
        persistent=persistent_sorted,
        verified_fixed=verified_fixed_sorted,
        regression=regression_sorted,
        not_observed=not_observed_sorted,
        honesty_note=honesty_note,
    )
