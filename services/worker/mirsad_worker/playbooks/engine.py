"""Deterministic OWASP playbooks with sanitized, capped evidence.

The engine is intentionally boring: it sends a small number of fixed
payloads, compares responses, and records only structural evidence (status
codes, lengths, hashes, similarity, matched signatures). Response bodies are
never written to findings.

Confirmed findings require a repeatable differential: the same signal must be
observed more than once (boolean SQLi is proven three times). A single
observation is reported as Suspected. BOLA/IDOR is always Suspected because a
second tenant identity is required to prove cross-tenant access, and this
phase does not have one.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlencode

from ..budget import ScanBudget, ScanBudgetExhausted
from ..coverage import CoverageOutcome, CoverageTracker, DiscoveryStatus, SkipReason
from ..egress import (
    EgressError,
    GuardedClient,
    GuardedResponse,
    RedirectBlocked,
    RequestBudgetExhausted,
)
from ..findings import (
    Confidence,
    Finding,
    Severity,
    VulnType,
    build_finding,
)
from ..observations import ObservationCollector
from ..recon import Endpoint
from ..sanitizer import sanitize_url
from .checks import (
    BASELINE_VALUE,
    BOLA_ID_A,
    BOLA_ID_B,
    DEBUG_PROBES,
    PLAYBOOK_PAYLOADS,
    SQLI_DOUBLE_QUOTE_PAYLOAD,
    SQLI_ERROR_PAYLOAD,
    SQLI_FALSE_PAYLOAD,
    SQLI_TRUE_PAYLOAD,
    XSS_CONFIRM_PAYLOAD,
    XSS_PAYLOAD,
    analyze_security_headers,
    body_similarity,
    count_reflection,
    detect_debug_signature,
    detect_directory_listing,
    find_sql_error,
    is_html_content_type,
    looks_like_object_response,
    sha256_text,
)
from .safety import (
    PayloadRefused,
    SafeRequester,
    assert_approved_playbook_payloads,
)

_ACTIVE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_INJECTION_METHODS = frozenset({"GET"})
_BASELINE_ACCEPT = (
    "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8"
)
_DEBUG_ACCEPT = "text/plain,application/json,text/html;q=0.9,*/*;q=0.1"
_ID_PARAMETER = (
    "id",
    "uuid",
    "guid",
    "user",
    "user_id",
    "account",
    "account_id",
    "order",
    "order_id",
    "invoice",
    "invoice_id",
    "record",
    "record_id",
    "object",
    "object_id",
    "item",
    "item_id",
    "resource",
    "resource_id",
    "tenant",
    "tenant_id",
)
_ID_PARAMETER_SUFFIXES = ("_id", "_uuid", "_key", "_ref", "_number", "_no")


@dataclass
class _RequestCounter:
    count: int = 0


@dataclass(frozen=True)
class EndpointScanResult:
    outcome: CoverageOutcome
    tests_run: int
    findings: tuple[Finding, ...]
    reason: SkipReason | None = None
    status_code: int | None = None


@dataclass(frozen=True)
class _BolaTarget:
    kind: str
    name: str
    position: int | None = None


class PlaybookEngine:
    """Run the Phase 1 deterministic checks for one verified target."""

    def __init__(
        self,
        client: GuardedClient,
        coverage: CoverageTracker,
        budget: ScanBudget,
        *,
        domain_id: str,
        auth_headers: dict[str, str] | None = None,
        max_parameters_per_endpoint: int = 6,
        request_origin: str = "https://mirsad.invalid",
        observations: ObservationCollector | None = None,
    ) -> None:
        if not domain_id or not domain_id.strip():
            raise ValueError("domain_id is required for finding fingerprints")
        assert_approved_playbook_payloads(PLAYBOOK_PAYLOADS)

        self._client = client
        self._coverage = coverage
        self._budget = budget
        self._domain_id = domain_id
        self._auth_headers = dict(auth_headers or {})
        self._max_parameters = max(1, max_parameters_per_endpoint)
        self._request_origin = request_origin
        self._observations = observations
        self._base_url = self._derive_base_url(client)
        self._requester = SafeRequester(
            client,
            on_request=coverage.record_playbook_request,
            on_refusal=coverage.record_refusal,
            can_request=budget.playbook_allowed,
            budget_reason=self._budget_reason,
        )

    async def run_debug_probes(self) -> tuple[Finding, ...]:
        """Check root-level secret/debug endpoints once per scan."""

        findings: list[Finding] = []
        for probe in DEBUG_PROBES:
            if not self._budget.playbook_allowed():
                self._coverage.cap(self._budget_reason())
                break

            url = f"{self._base_url}{probe.path}"
            try:
                first = await self._get(url, accept=_DEBUG_ACCEPT)
            except ScanBudgetExhausted as exc:
                self._coverage.cap(exc.reason)
                break
            if first is None:
                self._coverage.record_discovery(
                    kind="debug",
                    path=probe.path,
                    status=DiscoveryStatus.FAILED,
                    detail="request_error",
                )
                continue
            if first.status_code == 404:
                self._coverage.record_discovery(
                    kind="debug",
                    path=probe.path,
                    status=DiscoveryStatus.NOT_FOUND,
                    detail="http_404",
                )
                continue
            signature, matches = detect_debug_signature(
                probe.path,
                status_code=first.status_code,
                content_type=first.header("content-type"),
                text=first.text,
            )
            if signature is None:
                self._coverage.record_discovery(
                    kind="debug",
                    path=probe.path,
                    status=DiscoveryStatus.SKIPPED,
                    detail="signature_mismatch",
                )
                continue

            try:
                second = await self._get(url, accept=_DEBUG_ACCEPT)
            except ScanBudgetExhausted as exc:
                self._coverage.cap(exc.reason)
                break
            if second is None:
                self._coverage.record_discovery(
                    kind="debug",
                    path=probe.path,
                    status=DiscoveryStatus.FAILED,
                    detail="confirmation_request_error",
                )
                continue
            confirmed, confirmed_matches = detect_debug_signature(
                probe.path,
                status_code=second.status_code,
                content_type=second.header("content-type"),
                text=second.text,
            )
            if confirmed is None or confirmed.name != signature.name:
                self._coverage.record_discovery(
                    kind="debug",
                    path=probe.path,
                    status=DiscoveryStatus.SKIPPED,
                    detail="unconfirmed",
                )
                continue

            findings.append(
                self._build_debug_finding(
                    probe_path=probe.path,
                    signature=signature,
                    matches=max(matches, confirmed_matches),
                    first=first,
                    second=second,
                )
            )
            self._coverage.record_discovery(
                kind="debug",
                path=probe.path,
                status=DiscoveryStatus.FOUND,
                detail=signature.name,
            )
        return tuple(findings)

    async def scan_endpoint(self, endpoint: Endpoint) -> EndpointScanResult:
        """Run the applicable playbooks for one endpoint."""

        method = endpoint.method.upper()
        if method not in _ACTIVE_METHODS:
            return EndpointScanResult(
                outcome=CoverageOutcome.SKIPPED,
                tests_run=0,
                findings=(),
                reason=SkipReason.NOT_APPLICABLE,
            )

        counter = _RequestCounter()
        url = self._endpoint_url(endpoint)
        try:
            baseline = await self._get(
                url,
                method=method,
                accept=_BASELINE_ACCEPT,
                counter=counter,
            )
        except ScanBudgetExhausted as exc:
            return EndpointScanResult(
                outcome=CoverageOutcome.CAPPED,
                tests_run=counter.count,
                findings=(),
                reason=exc.reason,
            )
        except PayloadRefused:
            return EndpointScanResult(
                outcome=CoverageOutcome.SKIPPED,
                tests_run=counter.count,
                findings=(),
                reason=SkipReason.DESTRUCTIVE_PAYLOAD_REFUSED,
            )
        if baseline is None:
            return EndpointScanResult(
                outcome=CoverageOutcome.FAILED,
                tests_run=counter.count,
                findings=(),
                reason=SkipReason.REQUEST_ERROR,
            )

        if baseline.status_code == 404:
            return EndpointScanResult(
                outcome=CoverageOutcome.SKIPPED,
                tests_run=counter.count,
                findings=(),
                reason=SkipReason.NOT_FOUND,
                status_code=baseline.status_code,
            )

        try:
            findings = await self._header_findings(endpoint, baseline, counter)
        except ScanBudgetExhausted as exc:
            return EndpointScanResult(
                outcome=CoverageOutcome.CAPPED,
                tests_run=counter.count,
                findings=(),
                reason=exc.reason,
                status_code=baseline.status_code,
            )
        if baseline.status_code in {401, 403}:
            return EndpointScanResult(
                outcome=CoverageOutcome.SKIPPED,
                tests_run=counter.count,
                findings=tuple(findings),
                reason=SkipReason.AUTH_REQUIRED,
                status_code=baseline.status_code,
            )

        if baseline.status_code >= 500:
            return EndpointScanResult(
                outcome=CoverageOutcome.FAILED,
                tests_run=counter.count,
                findings=tuple(findings),
                reason=SkipReason.REQUEST_ERROR,
                status_code=baseline.status_code,
            )

        if method not in _INJECTION_METHODS or baseline.status_code >= 400:
            return EndpointScanResult(
                outcome=CoverageOutcome.SKIPPED,
                tests_run=counter.count,
                findings=tuple(findings),
                reason=SkipReason.NOT_APPLICABLE,
                status_code=baseline.status_code,
            )

        try:
            findings = [
                *findings,
                *await self._run_parameter_checks(endpoint, baseline, counter),
            ]
        except ScanBudgetExhausted as exc:
            return EndpointScanResult(
                outcome=CoverageOutcome.CAPPED,
                tests_run=counter.count,
                findings=tuple(findings),
                reason=exc.reason,
                status_code=baseline.status_code,
            )

        return EndpointScanResult(
            outcome=CoverageOutcome.SCANNED,
            tests_run=counter.count,
            findings=tuple(findings),
            status_code=baseline.status_code,
        )

    async def _run_parameter_checks(
        self,
        endpoint: Endpoint,
        baseline: GuardedResponse,
        counter: _RequestCounter,
    ) -> tuple[Finding, ...]:
        findings: list[Finding] = []
        parameters = self._injection_parameters(endpoint)

        for parameter in parameters:
            if not self._budget.playbook_allowed():
                raise ScanBudgetExhausted(self._budget_reason())
            sqli = await self._check_sqli(endpoint, parameter, baseline, counter)
            if sqli is not None:
                findings.append(sqli)

        for parameter in parameters:
            if not self._budget.playbook_allowed():
                raise ScanBudgetExhausted(self._budget_reason())
            xss = await self._check_xss(endpoint, parameter, counter)
            if xss is not None:
                findings.append(xss)

        for target in self._bola_targets(endpoint):
            if not self._budget.playbook_allowed():
                raise ScanBudgetExhausted(self._budget_reason())
            bola = await self._check_bola(endpoint, target, counter)
            if bola is not None:
                findings.append(bola)

        return tuple(findings)

    async def _check_sqli(
        self,
        endpoint: Endpoint,
        parameter: str,
        baseline: GuardedResponse,
        counter: _RequestCounter,
    ) -> Finding | None:
        baseline_error = find_sql_error(baseline.text)
        quote_url = self._endpoint_url(
            endpoint, query_values={parameter: SQLI_ERROR_PAYLOAD}
        )
        first = await self._get(quote_url, counter=counter)
        if first is None:
            return None
        second = await self._get(quote_url, counter=counter)
        if second is None:
            return None

        first_error = find_sql_error(first.text)
        second_error = find_sql_error(second.text)
        if baseline_error is None and first_error is not None and second_error is not None:
            confidence = (
                Confidence.CONFIRMED
                if first_error == second_error
                else Confidence.SUSPECTED
            )
            return self._build_sqli_finding(
                endpoint=endpoint,
                parameter=parameter,
                technique="error_based",
                confidence=confidence,
                baseline=baseline,
                probes=(first, second),
                error_signature=first_error,
                similarity=None,
            )

        double_url = self._endpoint_url(
            endpoint, query_values={parameter: SQLI_DOUBLE_QUOTE_PAYLOAD}
        )
        double_probe = await self._get(double_url, counter=counter)
        if double_probe is None:
            return None
        double_error = find_sql_error(double_probe.text)
        if baseline_error is None and double_error is not None:
            return self._build_sqli_finding(
                endpoint=endpoint,
                parameter=parameter,
                technique="error_based",
                confidence=Confidence.SUSPECTED,
                baseline=baseline,
                probes=(double_probe,),
                error_signature=double_error,
                similarity=None,
            )

        return await self._check_boolean_sqli(endpoint, parameter, baseline, counter)

    async def _check_boolean_sqli(
        self,
        endpoint: Endpoint,
        parameter: str,
        baseline: GuardedResponse,
        counter: _RequestCounter,
    ) -> Finding | None:
        true_url = self._endpoint_url(
            endpoint, query_values={parameter: SQLI_TRUE_PAYLOAD}
        )
        false_url = self._endpoint_url(
            endpoint, query_values={parameter: SQLI_FALSE_PAYLOAD}
        )

        pair_one = await self._boolean_pair(true_url, false_url, baseline, counter)
        if pair_one is None:
            return None
        pair_two = await self._boolean_pair(true_url, false_url, baseline, counter)
        if pair_two is None:
            return None
        pair_three = await self._boolean_pair(true_url, false_url, baseline, counter)
        if pair_three is None:
            return None

        pairs = (pair_one, pair_two, pair_three)
        signals = [pair[0] for pair in pairs]
        if not any(signals):
            return None

        confidence = Confidence.CONFIRMED if all(signals) else Confidence.SUSPECTED
        return self._build_sqli_finding(
            endpoint=endpoint,
            parameter=parameter,
            technique="boolean_differential",
            confidence=confidence,
            baseline=baseline,
            probes=(),
            error_signature=None,
            similarity={
                "true_vs_baseline": min(pair[1] for pair in pairs),
                "false_vs_baseline": max(pair[2] for pair in pairs),
            },
            request_url=true_url,
        )

    async def _boolean_pair(
        self,
        true_url: str,
        false_url: str,
        baseline: GuardedResponse,
        counter: _RequestCounter,
    ) -> tuple[bool, float, float] | None:
        true_response = await self._get(true_url, counter=counter)
        if true_response is None:
            return None
        false_response = await self._get(false_url, counter=counter)
        if false_response is None:
            return None
        if true_response.status_code != baseline.status_code:
            return None
        if false_response.status_code != baseline.status_code:
            return None

        payloads = (SQLI_TRUE_PAYLOAD, SQLI_FALSE_PAYLOAD)
        true_similarity = body_similarity(
            baseline.text, true_response.text, payloads=payloads
        )
        false_similarity = body_similarity(
            baseline.text, false_response.text, payloads=payloads
        )
        false_vs_true = body_similarity(
            true_response.text, false_response.text, payloads=payloads
        )
        length_gap = abs(len(true_response.text) - len(false_response.text))
        signal = (
            true_similarity >= 0.95
            and false_vs_true <= 0.90
            and (
                false_similarity <= 0.90
                or length_gap >= max(50, len(baseline.text) // 20)
            )
        )
        return signal, true_similarity, false_similarity

    async def _check_xss(
        self,
        endpoint: Endpoint,
        parameter: str,
        counter: _RequestCounter,
    ) -> Finding | None:
        first_url = self._endpoint_url(endpoint, query_values={parameter: XSS_PAYLOAD})
        first = await self._get(first_url, counter=counter)
        if first is None:
            return None
        first_count = count_reflection(first.text, XSS_PAYLOAD)
        first_html = is_html_content_type(first.header("content-type"))

        second_url = self._endpoint_url(
            endpoint, query_values={parameter: XSS_CONFIRM_PAYLOAD}
        )
        second = await self._get(second_url, counter=counter)
        if second is None:
            return None
        second_count = count_reflection(second.text, XSS_CONFIRM_PAYLOAD)
        second_html = is_html_content_type(second.header("content-type"))

        if not first_html and not second_html:
            return None
        if first.status_code >= 400 or second.status_code >= 400:
            return None
        if first_count == 0 and second_count == 0:
            return None

        confirmed = first_html and second_html and first_count > 0 and second_count > 0
        return self._build_xss_finding(
            endpoint=endpoint,
            parameter=parameter,
            confidence=Confidence.CONFIRMED if confirmed else Confidence.SUSPECTED,
            first=first,
            second=second,
            first_count=first_count,
            second_count=second_count,
        )

    async def _check_bola(
        self,
        endpoint: Endpoint,
        target: _BolaTarget,
        counter: _RequestCounter,
    ) -> Finding | None:
        if target.kind == "path":
            url_a = self._endpoint_url(
                endpoint, path_value=BOLA_ID_A, path_position=target.position
            )
            url_b = self._endpoint_url(
                endpoint, path_value=BOLA_ID_B, path_position=target.position
            )
        else:
            url_a = self._endpoint_url(endpoint, query_values={target.name: BOLA_ID_A})
            url_b = self._endpoint_url(endpoint, query_values={target.name: BOLA_ID_B})

        response_a = await self._get(url_a, counter=counter)
        if response_a is None:
            return None
        response_b = await self._get(url_b, counter=counter)
        if response_b is None:
            return None

        if response_a.status_code != 200 or response_b.status_code != 200:
            return None
        if not looks_like_object_response(
            response_a.text, response_a.header("content-type")
        ):
            return None
        if not looks_like_object_response(
            response_b.text, response_b.header("content-type")
        ):
            return None
        if response_a.content == response_b.content:
            return None

        similarity = body_similarity(response_a.text, response_b.text)
        return self._build_bola_finding(
            endpoint=endpoint,
            target=target,
            first=response_a,
            second=response_b,
            similarity=similarity,
        )

    async def _header_findings(
        self,
        endpoint: Endpoint,
        baseline: GuardedResponse,
        counter: _RequestCounter,
    ) -> list[Finding]:
        is_html = is_html_content_type(baseline.header("content-type"))
        issues = analyze_security_headers(
            baseline.headers,
            scheme=endpoint.scheme,
            is_html=is_html,
            request_origin=self._request_origin,
        )
        listing = is_html and detect_directory_listing(baseline.text)
        if not issues and not listing:
            return []

        confirmation = await self._get(
            self._endpoint_url(endpoint),
            method=endpoint.method.upper(),
            accept=_BASELINE_ACCEPT,
            counter=counter,
        )
        if confirmation is None:
            confidence = Confidence.SUSPECTED
            confirmed_issues = issues
            confirmed_listing = listing
        else:
            confidence = Confidence.CONFIRMED
            confirmed_keys = {
                issue.key
                for issue in analyze_security_headers(
                    confirmation.headers,
                    scheme=endpoint.scheme,
                    is_html=is_html_content_type(confirmation.header("content-type")),
                    request_origin=self._request_origin,
                )
            }
            confirmed_issues = tuple(
                issue for issue in issues if issue.key in confirmed_keys
            )
            confirmed_listing = listing and is_html_content_type(
                confirmation.header("content-type")
            ) and detect_directory_listing(confirmation.text)

        findings: list[Finding] = []
        for issue in confirmed_issues:
            findings.append(
                self._build_header_finding(
                    endpoint=endpoint,
                    issue=issue,
                    response=baseline,
                    confidence=confidence,
                )
            )
        if confirmed_listing:
            findings.append(
                self._build_directory_listing_finding(
                    endpoint=endpoint,
                    response=baseline,
                    confidence=confidence,
                )
            )
        return findings

    async def _get(
        self,
        url: str,
        *,
        method: str = "GET",
        accept: str = _BASELINE_ACCEPT,
        counter: _RequestCounter | None = None,
    ) -> GuardedResponse | None:
        headers = dict(self._auth_headers)
        headers.setdefault("Accept", accept)
        headers.setdefault("Origin", self._request_origin)
        try:
            response = await self._requester.request(method, url, headers=headers)
        except RequestBudgetExhausted as exc:
            raise ScanBudgetExhausted(SkipReason.REQUEST_BUDGET_EXHAUSTED) from exc
        except ScanBudgetExhausted:
            raise
        except PayloadRefused:
            return None
        except RedirectBlocked:
            self._coverage.add_note(f"redirect_blocked:{_path_of(url)}")
            return None
        except EgressError as exc:
            self._coverage.add_note(f"request_error:{exc.code}")
            return None

        if counter is not None:
            counter.count += 1
        if self._observations is not None:
            self._observations.record(method, response)
        return response

    def _injection_parameters(self, endpoint: Endpoint) -> tuple[str, ...]:
        parameters = sorted(set(endpoint.query_params))
        if len(parameters) > self._max_parameters:
            parameters = parameters[: self._max_parameters]
        return tuple(parameters)

    def _bola_targets(self, endpoint: Endpoint) -> tuple[_BolaTarget, ...]:
        targets: list[_BolaTarget] = []
        if endpoint.path_param_positions:
            for index, position in enumerate(endpoint.path_param_positions):
                name = (
                    endpoint.path_param_names[index]
                    if index < len(endpoint.path_param_names)
                    else "path"
                )
                targets.append(_BolaTarget(kind="path", name=name, position=position))
        else:
            for index, segment in enumerate(
                [part for part in endpoint.path.split("/") if part]
            ):
                if segment.isdigit():
                    targets.append(
                        _BolaTarget(kind="path", name="path", position=index)
                    )
                    break

        for name in sorted(set(endpoint.query_params)):
            lowered = name.lower()
            if lowered in _ID_PARAMETER or lowered.endswith(_ID_PARAMETER_SUFFIXES):
                targets.append(_BolaTarget(kind="query", name=name))

        return tuple(targets[:2])

    def _endpoint_url(
        self,
        endpoint: Endpoint,
        *,
        query_values: dict[str, str] | None = None,
        path_value: str | None = None,
        path_position: int | None = None,
    ) -> str:
        segments = endpoint.path.split("/")
        if path_value is not None and path_position is not None:
            index = path_position + 1
            if 0 < index < len(segments):
                segments[index] = path_value
        elif path_value is not None and endpoint.path_param_positions:
            for position in endpoint.path_param_positions:
                index = position + 1
                if 0 < index < len(segments):
                    segments[index] = path_value
        elif path_value is not None:
            for index, segment in enumerate(segments):
                if segment.isdigit():
                    segments[index] = path_value
                    break

        path = "/".join(segments) or "/"
        values = query_values or {}
        query = urlencode(
            [
                (name, values.get(name, BASELINE_VALUE))
                for name in endpoint.query_params
            ]
        )
        default_port = 80 if endpoint.scheme == "http" else 443
        netloc = (
            endpoint.host
            if endpoint.port == default_port
            else f"{endpoint.host}:{endpoint.port}"
        )
        suffix = f"?{query}" if query else ""
        return f"{endpoint.scheme}://{netloc}{path}{suffix}"

    def _build_header_finding(
        self,
        *,
        endpoint: Endpoint,
        issue: object,
        response: GuardedResponse,
        confidence: Confidence,
    ) -> Finding:
        from .checks import HeaderIssue

        assert isinstance(issue, HeaderIssue)
        evidence: dict[str, object] = {
            "kind": "security_header",
            "header": issue.key,
            "status_code": response.status_code,
            "request_url": sanitize_url(self._endpoint_url(endpoint)),
            "observations": 2 if confidence is Confidence.CONFIRMED else 1,
        }
        if issue.key == "set-cookie":
            evidence["cookie_count"] = len(
                [name for name, _value in response.headers if name.lower() == "set-cookie"]
            )

        return build_finding(
            domain_id=self._domain_id,
            vuln_type=VulnType.SECURITY_MISCONFIGURATION,
            severity=issue.severity,
            confidence=confidence,
            title=issue.title,
            description=issue.description,
            impact=issue.impact,
            owasp_category=issue.owasp_category,
            endpoint_path=endpoint.normalized_path,
            http_method=endpoint.method,
            parameter=issue.key,
            evidence=evidence,
        )

    def _build_directory_listing_finding(
        self,
        *,
        endpoint: Endpoint,
        response: GuardedResponse,
        confidence: Confidence,
    ) -> Finding:
        return build_finding(
            domain_id=self._domain_id,
            vuln_type=VulnType.SECURITY_MISCONFIGURATION,
            severity=Severity.MEDIUM,
            confidence=confidence,
            title="Directory listing enabled",
            description="The target returned an HTML directory index.",
            impact="Files and directory structure may be browsable without authorization.",
            owasp_category="A05:2021 - Security Misconfiguration",
            endpoint_path=endpoint.normalized_path,
            http_method=endpoint.method,
            parameter="directory-listing",
            evidence={
                "kind": "directory_listing",
                "status_code": response.status_code,
                "body_length": len(response.content),
                "body_sha256": sha256_text(response.text),
                "request_url": sanitize_url(self._endpoint_url(endpoint)),
            },
        )

    def _build_sqli_finding(
        self,
        *,
        endpoint: Endpoint,
        parameter: str,
        technique: str,
        confidence: Confidence,
        baseline: GuardedResponse,
        probes: tuple[GuardedResponse, ...],
        error_signature: str | None,
        similarity: dict[str, float] | None,
        request_url: str | None = None,
    ) -> Finding:
        evidence: dict[str, object] = {
            "kind": "sql_injection",
            "technique": technique,
            "parameter": parameter,
            "baseline_status": baseline.status_code,
            "baseline_length": len(baseline.content),
            "baseline_sha256": sha256_text(baseline.text),
            "probe_statuses": [probe.status_code for probe in probes],
            "probe_lengths": [len(probe.content) for probe in probes],
            "probe_sha256": [sha256_text(probe.text) for probe in probes],
            "repeatable": confidence is Confidence.CONFIRMED,
            "request_url": sanitize_url(
                request_url
                or self._endpoint_url(
                    endpoint, query_values={parameter: SQLI_ERROR_PAYLOAD}
                )
            ),
        }
        if error_signature is not None:
            evidence["error_signature"] = error_signature
        if similarity is not None:
            evidence["similarity"] = {
                key: round(value, 4) for key, value in similarity.items()
            }
        return build_finding(
            domain_id=self._domain_id,
            vuln_type=VulnType.SQL_INJECTION,
            severity=Severity.HIGH,
            confidence=confidence,
            title="SQL injection",
            description=(
                "A parameter changes database error output or boolean response "
                "content in a repeatable way."
            ),
            impact="An attacker may read or modify data the application can access.",
            owasp_category="A03:2021 - Injection",
            endpoint_path=endpoint.normalized_path,
            http_method=endpoint.method,
            parameter=parameter,
            evidence=evidence,
        )

    def _build_xss_finding(
        self,
        *,
        endpoint: Endpoint,
        parameter: str,
        confidence: Confidence,
        first: GuardedResponse,
        second: GuardedResponse,
        first_count: int,
        second_count: int,
    ) -> Finding:
        return build_finding(
            domain_id=self._domain_id,
            vuln_type=VulnType.REFLECTED_XSS,
            severity=Severity.HIGH,
            confidence=confidence,
            title="Reflected cross-site scripting",
            description=(
                "An HTML response reflects a parameter value without encoding the "
                "HTML metacharacters in the marker."
            ),
            impact="An attacker may execute script in a victim's browser session.",
            owasp_category="A03:2021 - Injection",
            endpoint_path=endpoint.normalized_path,
            http_method=endpoint.method,
            parameter=parameter,
            evidence={
                "kind": "reflected_xss",
                "parameter": parameter,
                "markers": [XSS_PAYLOAD, XSS_CONFIRM_PAYLOAD],
                "reflection_counts": [first_count, second_count],
                "statuses": [first.status_code, second.status_code],
                "content_types": [
                    _media_type(first.header("content-type")),
                    _media_type(second.header("content-type")),
                ],
                "body_sha256": [sha256_text(first.text), sha256_text(second.text)],
                "repeatable": confidence is Confidence.CONFIRMED,
                "request_url": sanitize_url(
                    self._endpoint_url(
                        endpoint, query_values={parameter: XSS_PAYLOAD}
                    )
                ),
            },
        )

    def _build_bola_finding(
        self,
        *,
        endpoint: Endpoint,
        target: _BolaTarget,
        first: GuardedResponse,
        second: GuardedResponse,
        similarity: float,
    ) -> Finding:
        return build_finding(
            domain_id=self._domain_id,
            vuln_type=VulnType.BOLA_IDOR,
            severity=Severity.HIGH,
            confidence=Confidence.SUSPECTED,
            title="Possible broken object-level authorization",
            description=(
                "Two object identifiers returned different, structurally valid "
                "responses. A second tenant identity is required to confirm "
                "cross-tenant access."
            ),
            impact="An attacker may read another user's object by changing an identifier.",
            owasp_category="A01:2021 - Broken Access Control",
            endpoint_path=endpoint.normalized_path,
            http_method=endpoint.method,
            parameter=target.name,
            evidence={
                "kind": "bola_idor",
                "identifier_location": target.kind,
                "identifiers": [BOLA_ID_A, BOLA_ID_B],
                "statuses": [first.status_code, second.status_code],
                "lengths": [len(first.content), len(second.content)],
                "body_sha256": [sha256_text(first.text), sha256_text(second.text)],
                "similarity": round(similarity, 4),
                "confirmation_requires_second_identity": True,
                "request_url": sanitize_url(
                    self._endpoint_url(
                        endpoint,
                        path_value=BOLA_ID_A,
                        path_position=target.position,
                    )
                    if target.kind == "path"
                    else self._endpoint_url(
                        endpoint, query_values={target.name: BOLA_ID_A}
                    )
                ),
            },
        )

    def _build_debug_finding(
        self,
        *,
        probe_path: str,
        signature: object,
        matches: int,
        first: GuardedResponse,
        second: GuardedResponse,
    ) -> Finding:
        from .checks import DebugSignature

        assert isinstance(signature, DebugSignature)
        return build_finding(
            domain_id=self._domain_id,
            vuln_type=(
                VulnType.EXPOSED_SECRET
                if signature.name in {"env_file", "git_config"}
                else VulnType.DEBUG_ENDPOINT
            ),
            severity=signature.severity,
            confidence=Confidence.CONFIRMED,
            title=signature.title,
            description=signature.description,
            impact=signature.impact,
            owasp_category=signature.owasp_category,
            endpoint_path=probe_path,
            http_method="GET",
            parameter=probe_path,
            evidence={
                "kind": "debug_endpoint",
                "path": probe_path,
                "signature": signature.name,
                "detail": signature.detail,
                "matched_structures": matches,
                "statuses": [first.status_code, second.status_code],
                "content_type": _media_type(first.header("content-type")),
                "body_length": len(first.content),
                "body_sha256": sha256_text(first.text),
                "body_stored": False,
                "repeatable": True,
            },
        )

    def _budget_reason(self) -> SkipReason:
        if self._budget.expired():
            return SkipReason.TIME_BUDGET_EXHAUSTED
        return SkipReason.REQUEST_BUDGET_EXHAUSTED

    @staticmethod
    def _derive_base_url(client: GuardedClient) -> str:
        policy = client.guard.policy
        return f"https://{policy.target.domain}"


def _path_of(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return "/"


def _media_type(value: str | None) -> str | None:
    if not value:
        return None
    return value.split(";", 1)[0].strip().lower()


def apply_endpoint_scan_result(
    coverage: CoverageTracker,
    endpoint: Endpoint,
    result: EndpointScanResult,
) -> None:
    """Record the outcome of scanning one endpoint onto ``coverage``."""

    if result.outcome is CoverageOutcome.SCANNED:
        coverage.mark_scanned(
            method=endpoint.method,
            path=endpoint.normalized_path,
            status_code=result.status_code,
            tests_run=result.tests_run,
            findings=len(result.findings),
        )
    elif result.outcome is CoverageOutcome.CAPPED:
        coverage.mark_capped(
            method=endpoint.method,
            path=endpoint.normalized_path,
            source=endpoint.source,
            reason=result.reason or SkipReason.REQUEST_BUDGET_EXHAUSTED,
        )
    elif result.outcome is CoverageOutcome.FAILED:
        coverage.mark_failed(
            method=endpoint.method,
            path=endpoint.normalized_path,
            source=endpoint.source,
            reason=result.reason or SkipReason.REQUEST_ERROR,
            status_code=result.status_code,
        )
    else:
        coverage.mark_skipped(
            method=endpoint.method,
            path=endpoint.normalized_path,
            source=endpoint.source,
            reason=result.reason or SkipReason.NOT_APPLICABLE,
            status_code=result.status_code,
        )
