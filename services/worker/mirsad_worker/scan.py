"""Phase 1 deterministic scan orchestration (plan.md §3.2, §11.2).

This module wires the guarded client, recon crawler, coverage tracker, and
deterministic playbooks together. It is the only supported production entry
point for a scan episode:

    engine = DeterministicScanEngine.from_policy(policy, domain_id=domain_id)
    result = await engine.run()

The client is always built by ``GuardedClient.from_policy``; tests inject an
isolated loopback transport instead of weakening the production guard.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .budget import (
    ScanBudget,
    default_endpoint_budget,
    default_recon_reserve,
)
from .calibration import calibrate_site_wide_findings
from .coverage import CoverageOutcome, CoverageReceipt, CoverageTracker, SkipReason
from .egress import EgressPolicy, GuardedClient
from .findings import Finding, dedupe_findings
from .playbooks import EndpointScanResult, PlaybookEngine
from .recon import Endpoint, ReconCrawler

Clock = Callable[[], float]


@dataclass(frozen=True)
class ScanResult:
    """Findings plus the honest coverage receipt for one scan episode."""

    target: str
    mode: str
    findings: tuple[Finding, ...]
    coverage: CoverageReceipt
    endpoints: tuple[Endpoint, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "mode": self.mode,
            "findings": [finding.to_dict() for finding in self.findings],
            "coverage": self.coverage.to_dict(),
            "endpoints": [endpoint.to_dict() for endpoint in self.endpoints],
        }


class DeterministicScanEngine:
    """Run recon and deterministic playbooks against one verified target."""

    def __init__(
        self,
        client: GuardedClient,
        *,
        domain_id: str,
        seed_url: str | None = None,
        manual_endpoints: Sequence[str] = (),
        openapi_document: Mapping[str, Any] | str | None = None,
        auth_headers: Mapping[str, str] | None = None,
        max_seconds: float | None = 900.0,
        clock: Clock = time.monotonic,
        recon_reserve: int | None = None,
        max_endpoints: int | None = None,
        max_html_pages: int = 10,
        max_js_files: int = 10,
        max_sitemaps: int = 3,
        max_depth: int = 2,
        max_parameters_per_endpoint: int = 6,
    ) -> None:
        if not domain_id or not domain_id.strip():
            raise ValueError("domain_id is required for stable fingerprints")
        if max_seconds is not None and max_seconds <= 0:
            raise ValueError("max_seconds must be positive or None")

        policy = client.guard.policy
        self._client = client
        self._policy = policy
        self._domain_id = domain_id
        self._clock = clock
        self._max_seconds = max_seconds

        resolved_recon_reserve = (
            recon_reserve
            if recon_reserve is not None
            else default_recon_reserve(policy)
        )
        resolved_max_endpoints = (
            max_endpoints
            if max_endpoints is not None
            else default_endpoint_budget(policy)
        )

        self._coverage = CoverageTracker(
            target=policy.target.domain,
            mode=policy.mode.value,
            environment=policy.target.environment.value,
            request_budget=policy.effective_max_requests,
            endpoint_budget=resolved_max_endpoints,
            recon_request_budget=resolved_recon_reserve,
        )
        self._budget = ScanBudget(
            guard=client.guard,
            recon_reserve=resolved_recon_reserve,
            max_endpoints=resolved_max_endpoints,
            max_seconds=max_seconds,
            clock=clock,
        )
        self._crawler = ReconCrawler(
            client,
            self._coverage,
            self._budget,
            seed_url=seed_url,
            manual_endpoints=manual_endpoints,
            openapi_document=openapi_document,
            max_html_pages=max_html_pages,
            max_js_files=max_js_files,
            max_sitemaps=max_sitemaps,
            max_depth=max_depth,
            auth_headers=auth_headers,
        )
        self._playbooks = PlaybookEngine(
            client,
            self._coverage,
            self._budget,
            domain_id=domain_id,
            auth_headers=dict(auth_headers or {}),
            max_parameters_per_endpoint=max_parameters_per_endpoint,
        )
        self._ran = False
        self._result: ScanResult | None = None

    @classmethod
    def from_policy(
        cls,
        policy: EgressPolicy,
        *,
        domain_id: str,
        resolver: Any = None,
        **kwargs: Any,
    ) -> DeterministicScanEngine:
        """Build a production client exclusively through the egress policy."""

        client = GuardedClient.from_policy(policy, resolver=resolver)
        return cls(client, domain_id=domain_id, **kwargs)

    @property
    def coverage(self) -> CoverageTracker:
        return self._coverage

    @property
    def budget(self) -> ScanBudget:
        return self._budget

    async def run(self) -> ScanResult:
        if self._ran:
            raise RuntimeError("a scan engine instance can only run once")
        self._ran = True

        endpoints = await self._crawler.crawl()
        findings = list(await self._playbooks.run_debug_probes())

        capped = False
        for endpoint in endpoints:
            if capped or not self._budget.playbook_allowed():
                reason = self._budget_reason()
                self._coverage.cap(reason)
                self._coverage.mark_capped(
                    method=endpoint.method,
                    path=endpoint.normalized_path,
                    source=endpoint.source,
                    reason=reason,
                )
                capped = True
                continue

            endpoint_result = await self._playbooks.scan_endpoint(endpoint)
            findings.extend(endpoint_result.findings)
            self._apply_result(endpoint, endpoint_result)
            if endpoint_result.outcome is CoverageOutcome.CAPPED:
                capped = True

        receipt = self._coverage.finalize(
            requests_used=self._client.guard.requests_made
        )
        scan_result = ScanResult(
            target=self._policy.target.domain,
            mode=self._policy.mode.value,
            findings=dedupe_findings(
                list(
                    calibrate_site_wide_findings(
                        findings,
                        domain_id=self._domain_id,
                    )
                )
            ),
            coverage=receipt,
            endpoints=endpoints,
        )
        self._result = scan_result
        return scan_result

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> DeterministicScanEngine:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    def _apply_result(self, endpoint: Endpoint, result: EndpointScanResult) -> None:
        if result.outcome is CoverageOutcome.SCANNED:
            self._coverage.mark_scanned(
                method=endpoint.method,
                path=endpoint.normalized_path,
                status_code=result.status_code,
                tests_run=result.tests_run,
                findings=len(result.findings),
            )
        elif result.outcome is CoverageOutcome.CAPPED:
            self._coverage.mark_capped(
                method=endpoint.method,
                path=endpoint.normalized_path,
                source=endpoint.source,
                reason=result.reason or SkipReason.REQUEST_BUDGET_EXHAUSTED,
            )
        elif result.outcome is CoverageOutcome.FAILED:
            self._coverage.mark_failed(
                method=endpoint.method,
                path=endpoint.normalized_path,
                source=endpoint.source,
                reason=result.reason or SkipReason.REQUEST_ERROR,
                status_code=result.status_code,
            )
        else:
            self._coverage.mark_skipped(
                method=endpoint.method,
                path=endpoint.normalized_path,
                source=endpoint.source,
                reason=result.reason or SkipReason.NOT_APPLICABLE,
                status_code=result.status_code,
            )

    def _budget_reason(self) -> SkipReason:
        if self._budget.expired():
            return SkipReason.TIME_BUDGET_EXHAUSTED
        return SkipReason.REQUEST_BUDGET_EXHAUSTED


async def scan_target(
    policy: EgressPolicy,
    *,
    domain_id: str,
    resolver: Any = None,
    **kwargs: Any,
) -> ScanResult:
    """Convenience wrapper that closes the guarded client after one scan."""

    engine = DeterministicScanEngine.from_policy(
        policy, domain_id=domain_id, resolver=resolver, **kwargs
    )
    try:
        return await engine.run()
    finally:
        await engine.aclose()
