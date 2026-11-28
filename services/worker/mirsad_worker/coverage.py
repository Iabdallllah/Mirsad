"""Structured Coverage Receipt tracking (plan.md §8.1, §11.2; design.md §11.1).

The receipt answers one question honestly: what did this scan actually cover,
and what did it skip or cap? It contains no response bodies, headers, query
values, or credentials — only endpoint paths, methods, outcomes, and counts.
The document is deterministic: identical runs produce identical JSON.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class CoverageOutcome(str, Enum):
    """Final state of one discovered endpoint."""

    SCANNED = "scanned"
    SKIPPED = "skipped"
    CAPPED = "capped"
    FAILED = "failed"


class SkipReason(str, Enum):
    """Stable reason codes for skipped or capped work."""

    SAFE_MODE_METHOD_BLOCKED = "safe_mode_method_blocked"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    DESTRUCTIVE_PATH_SKIPPED = "destructive_path_skipped"
    DESTRUCTIVE_PAYLOAD_REFUSED = "destructive_payload_refused"
    STATIC_ASSET = "static_asset"
    OUT_OF_SCOPE = "out_of_scope"
    DUPLICATE = "duplicate"
    AUTH_REQUIRED = "auth_required"
    NOT_FOUND = "not_found"
    REQUEST_ERROR = "request_error"
    UNSUPPORTED_CONTENT_TYPE = "unsupported_content_type"
    REQUEST_BUDGET_EXHAUSTED = "request_budget_exhausted"
    TIME_BUDGET_EXHAUSTED = "time_budget_exhausted"
    MAX_ENDPOINTS_REACHED = "max_endpoints_reached"
    MAX_HTML_PAGES_REACHED = "max_html_pages_reached"
    MAX_JS_FILES_REACHED = "max_js_files_reached"
    MAX_SITEMAPS_REACHED = "max_sitemaps_reached"
    OPENAPI_UNAVAILABLE = "openapi_unavailable"
    MANUAL_INPUT_INVALID = "manual_input_invalid"
    TARGET_UNREACHABLE = "target_unreachable"
    REDIRECT_BLOCKED = "redirect_blocked"
    URL_INVALID = "url_invalid"
    UNSTABLE_BASELINE = "unstable_baseline"
    NOT_APPLICABLE = "not_applicable"


class DiscoveryStatus(str, Enum):
    """Outcome of one discovery source (seed, sitemap, OpenAPI, ...)."""

    FOUND = "found"
    NOT_FOUND = "not_found"
    FAILED = "failed"
    SKIPPED = "skipped"
    FALLBACK = "fallback"


@dataclass(frozen=True)
class DiscoveryRecord:
    """One discovery attempt. Never contains response content or query values."""

    kind: str
    path: str
    status: DiscoveryStatus
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "path": self.path,
            "status": self.status.value,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class CoverageEntry:
    """One endpoint and its final coverage outcome."""

    method: str
    path: str
    source: str
    outcome: CoverageOutcome
    reason: SkipReason | None = None
    status_code: int | None = None
    tests_run: int = 0
    findings: int = 0

    def to_dict(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            "method": self.method,
            "path": self.path,
            "source": self.source,
            "outcome": self.outcome.value,
            "tests_run": self.tests_run,
            "findings": self.findings,
        }
        if self.reason is not None:
            document["reason"] = self.reason.value
        if self.status_code is not None:
            document["status_code"] = self.status_code
        return document


@dataclass(frozen=True)
class CoverageReceipt:
    """Immutable coverage document suitable for ``scans.coverage`` jsonb."""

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
    cap_reason: SkipReason | None
    reachable: bool
    discovery: tuple[DiscoveryRecord, ...]
    entries: tuple[CoverageEntry, ...]
    skipped_by_reason: dict[str, int]
    refusals_by_reason: dict[str, int]
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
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
            "cap_reason": self.cap_reason.value if self.cap_reason is not None else None,
            "reachable": self.reachable,
            "discovery": [record.to_dict() for record in self.discovery],
            "entries": [entry.to_dict() for entry in self.entries],
            "skipped_by_reason": dict(self.skipped_by_reason),
            "refusals_by_reason": dict(self.refusals_by_reason),
            "notes": list(self.notes),
        }


@dataclass
class _MutableEntry:
    method: str
    path: str
    source: str
    outcome: CoverageOutcome = CoverageOutcome.SKIPPED
    reason: SkipReason | None = None
    status_code: int | None = None
    tests_run: int = 0
    findings: int = 0


class CoverageTracker:
    """Collects coverage events during one scan episode.

    The tracker is deliberately append-only for discovery records and
    idempotent for endpoint entries: an endpoint is keyed by method and
    normalized path, so the same object discovered from several sources is
    reported once.
    """

    def __init__(
        self,
        *,
        target: str,
        mode: str,
        environment: str,
        request_budget: int,
        endpoint_budget: int,
        recon_request_budget: int,
    ) -> None:
        if request_budget < 1:
            raise ValueError("request_budget must be positive")
        if endpoint_budget < 1:
            raise ValueError("endpoint_budget must be positive")
        if recon_request_budget < 0:
            raise ValueError("recon_request_budget cannot be negative")

        self._target = target
        self._mode = mode
        self._environment = environment
        self._request_budget = request_budget
        self._endpoint_budget = endpoint_budget
        self._recon_request_budget = recon_request_budget
        self._entries: dict[tuple[str, str], _MutableEntry] = {}
        self._discovery: list[DiscoveryRecord] = []
        self._notes: list[str] = []
        self._skipped_by_reason: dict[SkipReason, int] = {}
        self._refusals_by_reason: dict[str, int] = {}
        self._recon_requests_used = 0
        self._playbook_requests_used = 0
        self._capped = False
        self._cap_reason: SkipReason | None = None
        self._reachable = True

    def record_discovery(
        self,
        *,
        kind: str,
        path: str,
        status: DiscoveryStatus,
        detail: str = "",
    ) -> None:
        self._discovery.append(
            DiscoveryRecord(kind=kind, path=path, status=status, detail=detail)
        )

    def record_recon_request(self) -> None:
        self._recon_requests_used += 1

    def record_playbook_request(self) -> None:
        self._playbook_requests_used += 1

    def record_refusal(self, reason: SkipReason | str) -> None:
        """Record a payload refused before dispatch (never a sent request)."""

        code = reason.value if isinstance(reason, SkipReason) else str(reason)
        self._refusals_by_reason[code] = self._refusals_by_reason.get(code, 0) + 1
        self._notes.append(f"payload_refused:{code}")

    def record_skip(self, reason: SkipReason) -> None:
        """Aggregate a skip that does not deserve its own endpoint entry."""

        self._skipped_by_reason[reason] = self._skipped_by_reason.get(reason, 0) + 1

    def set_reachable(self, reachable: bool) -> None:
        self._reachable = reachable

    def add_note(self, note: str) -> None:
        self._notes.append(note)

    def register_endpoint(self, *, method: str, path: str, source: str) -> None:
        key = (method.upper(), path)
        if key not in self._entries:
            self._entries[key] = _MutableEntry(
                method=method.upper(), path=path, source=source
            )

    def mark_scanned(
        self,
        *,
        method: str,
        path: str,
        status_code: int | None,
        tests_run: int,
        findings: int,
    ) -> None:
        entry = self._entries.get((method.upper(), path))
        if entry is None:
            self.register_endpoint(method=method, path=path, source="playbook")
            entry = self._entries[(method.upper(), path)]
        entry.outcome = CoverageOutcome.SCANNED
        entry.reason = None
        entry.status_code = status_code
        entry.tests_run += tests_run
        entry.findings += findings

    def mark_skipped(
        self,
        *,
        method: str,
        path: str,
        source: str,
        reason: SkipReason,
        status_code: int | None = None,
    ) -> None:
        key = (method.upper(), path)
        entry = self._entries.get(key)
        if entry is None:
            entry = _MutableEntry(method=method.upper(), path=path, source=source)
            self._entries[key] = entry
        entry.outcome = CoverageOutcome.SKIPPED
        entry.reason = reason
        entry.status_code = status_code
        self._skipped_by_reason[reason] = self._skipped_by_reason.get(reason, 0) + 1

    def mark_capped(
        self,
        *,
        method: str,
        path: str,
        source: str,
        reason: SkipReason,
    ) -> None:
        key = (method.upper(), path)
        entry = self._entries.get(key)
        if entry is None:
            entry = _MutableEntry(method=method.upper(), path=path, source=source)
            self._entries[key] = entry
        entry.outcome = CoverageOutcome.CAPPED
        entry.reason = reason
        self.cap(reason)

    def mark_failed(
        self,
        *,
        method: str,
        path: str,
        source: str,
        reason: SkipReason,
        status_code: int | None = None,
    ) -> None:
        key = (method.upper(), path)
        entry = self._entries.get(key)
        if entry is None:
            entry = _MutableEntry(method=method.upper(), path=path, source=source)
            self._entries[key] = entry
        entry.outcome = CoverageOutcome.FAILED
        entry.reason = reason
        entry.status_code = status_code

    def cap(self, reason: SkipReason) -> None:
        if not self._capped:
            self._capped = True
            self._cap_reason = reason

    @property
    def capped(self) -> bool:
        return self._capped

    @property
    def reachable(self) -> bool:
        return self._reachable

    def finalize(self, *, requests_used: int | None = None) -> CoverageReceipt:
        """Return the immutable receipt, converting any pending entry to capped."""

        pending_reason = self._cap_reason or SkipReason.NOT_APPLICABLE
        for entry in self._entries.values():
            if entry.outcome is CoverageOutcome.SKIPPED and entry.reason is None:
                entry.outcome = CoverageOutcome.CAPPED
                entry.reason = pending_reason
                self.cap(pending_reason)

        entries = tuple(
            CoverageEntry(
                method=stored.method,
                path=stored.path,
                source=stored.source,
                outcome=stored.outcome,
                reason=stored.reason,
                status_code=stored.status_code,
                tests_run=stored.tests_run,
                findings=stored.findings,
            )
            for _, stored in sorted(self._entries.items(), key=lambda item: item[0])
        )

        counts = {outcome: 0 for outcome in CoverageOutcome}
        for receipt_entry in entries:
            counts[receipt_entry.outcome] += 1

        total_requests = (
            requests_used
            if requests_used is not None
            else self._recon_requests_used + self._playbook_requests_used
        )

        return CoverageReceipt(
            target=self._target,
            mode=self._mode,
            environment=self._environment,
            request_budget=self._request_budget,
            requests_used=total_requests,
            recon_request_budget=self._recon_request_budget,
            recon_requests_used=self._recon_requests_used,
            playbook_requests_used=self._playbook_requests_used,
            endpoint_budget=self._endpoint_budget,
            endpoints_discovered=len(entries),
            endpoints_scanned=counts[CoverageOutcome.SCANNED],
            endpoints_skipped=counts[CoverageOutcome.SKIPPED],
            endpoints_capped=counts[CoverageOutcome.CAPPED],
            endpoints_failed=counts[CoverageOutcome.FAILED],
            capped=self._capped,
            cap_reason=self._cap_reason,
            reachable=self._reachable,
            discovery=tuple(self._discovery),
            entries=entries,
            skipped_by_reason={
                reason.value: self._skipped_by_reason[reason]
                for reason in sorted(self._skipped_by_reason, key=lambda item: item.value)
            },
            refusals_by_reason={
                code: self._refusals_by_reason[code]
                for code in sorted(self._refusals_by_reason)
            },
            notes=tuple(self._notes),
        )
