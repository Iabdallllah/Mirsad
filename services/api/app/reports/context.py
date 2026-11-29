"""Sanitized report data assembly shared by SARIF 2.1.0 and PDF exporters.

Every field from DB rows (domain metadata, CoverageReceipt, findings, evidence,
scan events, and scan diff) passes through the deterministic PII/secret
sanitizer before entering either report format (AGENTS.md §7).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, cast

from app.sanitizer import sanitize_data, sanitize_text
from app.schemas import (
    ConfidenceLiteral,
    EnvironmentLiteral,
    FindingStatusLiteral,
    PolicyModeLiteral,
    ScanDiffOut,
    ScanModeLiteral,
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


@dataclass(frozen=True)
class ReportDiscoveryRecord:
    kind: str
    path: str
    status: str
    detail: str


@dataclass(frozen=True)
class ReportCoverageEntry:
    method: str
    path: str
    source: str
    outcome: str
    reason: str | None
    status_code: int | None
    tests_run: int
    findings: int


@dataclass(frozen=True)
class ReportCoverage:
    raw_present: bool
    target: str
    mode: str
    environment: str
    request_budget: int
    requests_used: int
    recon_request_budget: int
    recon_requests_used: int
    playbook_requests_used: int
    endpoint_budget: int
    endpoints_discovered: int
    endpoints_scanned: int
    endpoints_skipped: int
    endpoints_capped: int
    endpoints_failed: int
    capped: bool
    cap_reason: str | None
    reachable: bool
    discovery: tuple[ReportDiscoveryRecord, ...]
    entries: tuple[ReportCoverageEntry, ...]
    skipped_by_reason: dict[str, int]
    refusals_by_reason: dict[str, int]
    notes: tuple[str, ...]

    def to_sanitized_dict(self) -> dict[str, Any]:
        return {
            "raw_present": self.raw_present,
            "target": self.target,
            "mode": self.mode,
            "environment": self.environment,
            "request_budget": self.request_budget,
            "requests_used": self.requests_used,
            "recon_request_budget": self.recon_request_budget,
            "recon_requests_used": self.recon_requests_used,
            "playbook_requests_used": self.playbook_requests_used,
            "endpoint_budget": self.endpoint_budget,
            "endpoints_discovered": self.endpoints_discovered,
            "endpoints_scanned": self.endpoints_scanned,
            "endpoints_skipped": self.endpoints_skipped,
            "endpoints_capped": self.endpoints_capped,
            "endpoints_failed": self.endpoints_failed,
            "capped": self.capped,
            "cap_reason": self.cap_reason,
            "reachable": self.reachable,
            "discovery": [
                {
                    "kind": item.kind,
                    "path": item.path,
                    "status": item.status,
                    "detail": item.detail,
                }
                for item in self.discovery
            ],
            "entries": [
                {
                    "method": item.method,
                    "path": item.path,
                    "source": item.source,
                    "outcome": item.outcome,
                    "reason": item.reason,
                    "status_code": item.status_code,
                    "tests_run": item.tests_run,
                    "findings": item.findings,
                }
                for item in self.entries
            ],
            "skipped_by_reason": dict(self.skipped_by_reason),
            "refusals_by_reason": dict(self.refusals_by_reason),
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class ReportFinding:
    id: str | None
    fingerprint: str
    vuln_type: str
    severity: SeverityLiteral
    confidence: ConfidenceLiteral
    status: FindingStatusLiteral
    title: str
    description: str | None
    impact: str | None
    owasp_category: str | None
    endpoint_path: str | None
    http_method: str | None
    parameter: str | None
    evidence: dict[str, Any] | None
    first_seen_scan_id: str | None
    last_seen_scan_id: str | None
    verified_at: datetime | None


@dataclass(frozen=True)
class ReportScanEvent:
    phase: str | None
    level: str
    message: str
    created_at: datetime


@dataclass(frozen=True)
class ReportContext:
    report_id: str
    scan_id: str
    domain_id: str
    domain_name: str
    environment: EnvironmentLiteral
    mode: ScanModeLiteral
    policy_mode: PolicyModeLiteral
    trigger: ScanTriggerLiteral
    scan_status: ScanStatusLiteral
    verification_status: str
    verification_method: str | None
    verified_at: datetime | None
    consent_version: str | None
    consent_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    generated_at: datetime
    score_before: int | None
    score_after: int | None
    llm_tokens: int
    llm_calls: int
    cost_estimate_usd: float
    deterministic_ratio: float | None
    error_code: str | None
    error_message: str | None
    coverage: ReportCoverage
    confirmed_findings: tuple[ReportFinding, ...]
    suspected_findings: tuple[ReportFinding, ...]
    events: tuple[ReportScanEvent, ...]
    diff: ScanDiffOut | None


def _opt_text(value: Any) -> str | None:
    if value is None:
        return None
    return sanitize_text(str(value))


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int | float):
        return int(value)
    return default


def _as_count_map(raw: Any) -> dict[str, int]:
    if not isinstance(raw, Mapping):
        return {}
    result: dict[str, int] = {}
    for k in sorted(raw.keys(), key=lambda x: str(x)):
        val = raw[k]
        if isinstance(val, int | float) and not isinstance(val, bool):
            result[sanitize_text(str(k))] = int(val)
    return result


def _parse_coverage(
    raw_coverage: Mapping[str, Any] | None,
    *,
    domain_name: str,
    policy_mode: str,
    environment: str,
) -> ReportCoverage:
    if raw_coverage is None:
        return ReportCoverage(
            raw_present=False,
            target=sanitize_text(domain_name),
            mode=sanitize_text(policy_mode),
            environment=sanitize_text(environment),
            request_budget=0,
            requests_used=0,
            recon_request_budget=0,
            recon_requests_used=0,
            playbook_requests_used=0,
            endpoint_budget=0,
            endpoints_discovered=0,
            endpoints_scanned=0,
            endpoints_skipped=0,
            endpoints_capped=0,
            endpoints_failed=0,
            capped=False,
            cap_reason=None,
            reachable=True,
            discovery=(),
            entries=(),
            skipped_by_reason={},
            refusals_by_reason={},
            notes=(),
        )

    sanitized_cov = sanitize_data(dict(raw_coverage))
    cov: Mapping[str, Any] = sanitized_cov if isinstance(sanitized_cov, Mapping) else {}

    raw_discovery = cov.get("discovery")
    discovery: list[ReportDiscoveryRecord] = []
    if isinstance(raw_discovery, list):
        for item in raw_discovery:
            if not isinstance(item, Mapping):
                continue
            discovery.append(
                ReportDiscoveryRecord(
                    kind=sanitize_text(str(item.get("kind", "unknown"))),
                    path=sanitize_text(str(item.get("path", "/"))),
                    status=sanitize_text(str(item.get("status", "skipped"))),
                    detail=sanitize_text(str(item.get("detail", ""))),
                )
            )

    raw_entries = cov.get("entries")
    entries: list[ReportCoverageEntry] = []
    if isinstance(raw_entries, list):
        for item in raw_entries:
            if not isinstance(item, Mapping):
                continue
            raw_status = item.get("status_code")
            entries.append(
                ReportCoverageEntry(
                    method=sanitize_text(str(item.get("method", "GET"))).upper(),
                    path=sanitize_text(str(item.get("path", "/"))),
                    source=sanitize_text(str(item.get("source", "unknown"))),
                    outcome=sanitize_text(str(item.get("outcome", "skipped"))),
                    reason=_opt_text(item.get("reason")),
                    status_code=(
                        int(raw_status)
                        if isinstance(raw_status, int | float) and not isinstance(raw_status, bool)
                        else None
                    ),
                    tests_run=_as_int(item.get("tests_run"), 0),
                    findings=_as_int(item.get("findings"), 0),
                )
            )

    raw_notes = cov.get("notes")
    notes: list[str] = []
    if isinstance(raw_notes, list):
        notes = [sanitize_text(str(item)) for item in raw_notes]

    endpoints_discovered = _as_int(cov.get("endpoints_discovered"), len(entries))
    endpoints_scanned = _as_int(
        cov.get("endpoints_scanned"),
        sum(1 for entry in entries if entry.outcome == "scanned"),
    )
    endpoints_skipped = _as_int(
        cov.get("endpoints_skipped"),
        sum(1 for entry in entries if entry.outcome == "skipped"),
    )
    endpoints_capped = _as_int(
        cov.get("endpoints_capped"),
        sum(1 for entry in entries if entry.outcome == "capped"),
    )
    endpoints_failed = _as_int(
        cov.get("endpoints_failed"),
        sum(1 for entry in entries if entry.outcome == "failed"),
    )

    return ReportCoverage(
        raw_present=True,
        target=sanitize_text(str(cov.get("target") or domain_name)),
        mode=sanitize_text(str(cov.get("mode") or policy_mode)),
        environment=sanitize_text(str(cov.get("environment") or environment)),
        request_budget=_as_int(cov.get("request_budget"), 0),
        requests_used=_as_int(cov.get("requests_used"), 0),
        recon_request_budget=_as_int(cov.get("recon_request_budget"), 0),
        recon_requests_used=_as_int(cov.get("recon_requests_used"), 0),
        playbook_requests_used=_as_int(cov.get("playbook_requests_used"), 0),
        endpoint_budget=_as_int(cov.get("endpoint_budget"), 0),
        endpoints_discovered=endpoints_discovered,
        endpoints_scanned=endpoints_scanned,
        endpoints_skipped=endpoints_skipped,
        endpoints_capped=endpoints_capped,
        endpoints_failed=endpoints_failed,
        capped=bool(cov.get("capped", False)),
        cap_reason=_opt_text(cov.get("cap_reason")),
        reachable=bool(cov.get("reachable", True)),
        discovery=tuple(discovery),
        entries=tuple(entries),
        skipped_by_reason=_as_count_map(cov.get("skipped_by_reason")),
        refusals_by_reason=_as_count_map(cov.get("refusals_by_reason")),
        notes=tuple(notes),
    )


def _sanitize_finding(raw: Mapping[str, Any]) -> ReportFinding:
    raw_evidence = raw.get("evidence")
    sanitized_evidence: dict[str, Any] | None = None
    if isinstance(raw_evidence, Mapping):
        cleaned = sanitize_data(dict(raw_evidence))
        sanitized_evidence = cleaned if isinstance(cleaned, dict) else {}

    method = raw.get("http_method")
    return ReportFinding(
        id=str(raw["id"]) if raw.get("id") else None,
        fingerprint=sanitize_text(str(raw["fingerprint"])),
        vuln_type=sanitize_text(str(raw["vuln_type"])),
        severity=cast(SeverityLiteral, str(raw["severity"])),
        confidence=cast(ConfidenceLiteral, str(raw["confidence"])),
        status=cast(FindingStatusLiteral, str(raw["status"])),
        title=sanitize_text(str(raw["title"])),
        description=_opt_text(raw.get("description")),
        impact=_opt_text(raw.get("impact")),
        owasp_category=_opt_text(raw.get("owasp_category")),
        endpoint_path=_opt_text(raw.get("endpoint_path")),
        http_method=sanitize_text(str(method)).upper() if method else None,
        parameter=_opt_text(raw.get("parameter")),
        evidence=sanitized_evidence,
        first_seen_scan_id=(
            str(raw["first_seen_scan_id"]) if raw.get("first_seen_scan_id") else None
        ),
        last_seen_scan_id=(
            str(raw["last_seen_scan_id"]) if raw.get("last_seen_scan_id") else None
        ),
        verified_at=cast(datetime | None, raw.get("verified_at")),
    )


def _sort_findings(items: Sequence[ReportFinding]) -> tuple[ReportFinding, ...]:
    return tuple(
        sorted(items, key=lambda item: (_SEVERITY_RANK[item.severity], item.fingerprint))
    )


def build_sanitized_report_context(
    *,
    scan: Mapping[str, Any],
    domain: Mapping[str, Any],
    findings: Sequence[Mapping[str, Any]],
    events: Sequence[Mapping[str, Any]] = (),
    diff: ScanDiffOut | None = None,
    generated_at: datetime | None = None,
) -> ReportContext:
    """Build a strictly sanitized, honest report context for SARIF or PDF export."""

    scan_id = str(scan["id"])
    domain_id = str(domain["id"])
    domain_name = sanitize_text(str(domain["name"]))
    environment = cast(EnvironmentLiteral, str(scan["environment"]))
    mode = cast(ScanModeLiteral, str(scan["mode"]))
    policy_mode = cast(PolicyModeLiteral, str(scan["policy_mode"]))
    trigger = cast(ScanTriggerLiteral, str(scan["trigger"]))
    scan_status = cast(ScanStatusLiteral, str(scan["status"]))

    raw_cov = scan.get("coverage")
    cov_map = raw_cov if isinstance(raw_cov, Mapping) else None
    coverage = _parse_coverage(
        cov_map,
        domain_name=domain_name,
        policy_mode=policy_mode,
        environment=environment,
    )

    sanitized_findings = [_sanitize_finding(item) for item in findings]
    confirmed = _sort_findings(
        [item for item in sanitized_findings if item.confidence == "confirmed"]
    )
    suspected = _sort_findings(
        [item for item in sanitized_findings if item.confidence == "suspected"]
    )

    sanitized_events: list[ReportScanEvent] = []
    for ev in events:
        sanitized_events.append(
            ReportScanEvent(
                phase=_opt_text(ev.get("phase")),
                level=sanitize_text(str(ev.get("level", "info"))),
                message=sanitize_text(str(ev.get("message", ""))),
                created_at=cast(datetime, ev["created_at"]),
            )
        )

    ts_generated = (
        generated_at
        or cast(datetime | None, scan.get("finished_at"))
        or datetime.now(UTC)
    )

    return ReportContext(
        report_id=f"rep_{scan_id.replace('-', '')[:12]}",
        scan_id=scan_id,
        domain_id=domain_id,
        domain_name=domain_name,
        environment=environment,
        mode=mode,
        policy_mode=policy_mode,
        trigger=trigger,
        scan_status=scan_status,
        verification_status=sanitize_text(str(domain.get("verification_status", "pending"))),
        verification_method=_opt_text(domain.get("verification_method")),
        verified_at=cast(datetime | None, domain.get("verified_at")),
        consent_version=_opt_text(domain.get("consent_version")),
        consent_at=cast(datetime | None, domain.get("consent_at")),
        started_at=cast(datetime | None, scan.get("started_at")),
        finished_at=cast(datetime | None, scan.get("finished_at")),
        created_at=cast(datetime, scan["created_at"]),
        generated_at=ts_generated,
        score_before=cast(int | None, scan.get("score_before")),
        score_after=cast(int | None, scan.get("score_after")),
        llm_tokens=_as_int(scan.get("llm_tokens"), 0),
        llm_calls=_as_int(scan.get("llm_calls"), 0),
        cost_estimate_usd=float(scan.get("cost_estimate_usd") or 0.0),
        deterministic_ratio=(
            float(scan["deterministic_ratio"])
            if scan.get("deterministic_ratio") is not None
            else None
        ),
        error_code=_opt_text(scan.get("error_code")),
        error_message=_opt_text(scan.get("error_message")),
        coverage=coverage,
        confirmed_findings=confirmed,
        suspected_findings=suspected,
        events=tuple(sanitized_events),
        diff=diff,
    )
