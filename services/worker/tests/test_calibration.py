"""Unit tests for origin-level header finding calibration."""

from __future__ import annotations

from mirsad_worker.calibration import (
    SITE_WIDE_HEADER_KEYS,
    calibrate_site_wide_findings,
    is_site_wide_header_finding,
)
from mirsad_worker.findings import (
    Confidence,
    Finding,
    Severity,
    VulnType,
    build_finding,
    dedupe_findings,
)

DOMAIN_ID = "11111111-2222-3333-4444-555555555555"


def _header_finding(
    *,
    path: str,
    header: str,
    confidence: Confidence = Confidence.CONFIRMED,
    severity: Severity = Severity.MEDIUM,
) -> Finding:
    return build_finding(
        domain_id=DOMAIN_ID,
        vuln_type=VulnType.SECURITY_MISCONFIGURATION,
        severity=severity,
        confidence=confidence,
        title=f"Missing {header} header",
        description=f"The response does not set {header}.",
        impact="Header calibration test.",
        owasp_category="A05:2021 - Security Misconfiguration",
        endpoint_path=path,
        http_method="GET",
        parameter=header,
        evidence={
            "kind": "security_header",
            "header": header,
            "status_code": 200,
            "request_url": f"https://app.example.com{path}",
        },
    )


def _scoped_finding(*, path: str, header: str, severity: Severity) -> Finding:
    return build_finding(
        domain_id=DOMAIN_ID,
        vuln_type=VulnType.SECURITY_MISCONFIGURATION,
        severity=severity,
        confidence=Confidence.CONFIRMED,
        title=f"Scoped issue {header}",
        description="Endpoint-scoped misconfiguration.",
        impact="Scoped calibration test.",
        owasp_category="A05:2021 - Security Misconfiguration",
        endpoint_path=path,
        http_method="GET",
        parameter=header,
        evidence={
            "kind": "security_header",
            "header": header,
            "status_code": 200,
            "request_url": f"https://app.example.com{path}",
        },
    )


def test_site_wide_header_observations_collapse_to_origin() -> None:
    findings = [
        _header_finding(path="/", header="x-content-type-options", severity=Severity.LOW),
        _header_finding(path="/docs", header="x-content-type-options", severity=Severity.LOW),
        _header_finding(path="/search", header="x-content-type-options", severity=Severity.LOW),
        _header_finding(path="/", header="strict-transport-security"),
        _header_finding(path="/docs", header="strict-transport-security"),
    ]

    calibrated = calibrate_site_wide_findings(findings, domain_id=DOMAIN_ID)

    assert len(calibrated) == 2
    by_header = {
        finding.evidence["header"]: finding
        for finding in calibrated
    }
    assert set(by_header) == {"x-content-type-options", "strict-transport-security"}

    nosniff = by_header["x-content-type-options"]
    assert nosniff.endpoint_path == "/"
    assert nosniff.parameter == "x-content-type-options"
    assert nosniff.evidence["scope"] == "origin"
    assert nosniff.evidence["affected_endpoints"] == 3
    assert nosniff.evidence["duplicate_observations"] == 2
    assert nosniff.evidence["observed_paths"] == ["/", "/docs", "/search"]
    assert "3 scanned endpoint(s)" in nosniff.description


def test_endpoint_scoped_misconfigurations_are_not_collapsed() -> None:
    findings = [
        _scoped_finding(
            path="/api/export",
            header="access-control-allow-origin",
            severity=Severity.HIGH,
        ),
        _scoped_finding(
            path="/api/admin/export",
            header="access-control-allow-origin",
            severity=Severity.HIGH,
        ),
        _scoped_finding(path="/login", header="set-cookie", severity=Severity.MEDIUM),
        build_finding(
            domain_id=DOMAIN_ID,
            vuln_type=VulnType.SECURITY_MISCONFIGURATION,
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            title="Directory listing enabled",
            description="Directory index.",
            impact="Scoped calibration test.",
            owasp_category="A05:2021 - Security Misconfiguration",
            endpoint_path="/files/",
            http_method="GET",
            parameter="directory-listing",
            evidence={"kind": "directory_listing"},
        ),
    ]

    calibrated = calibrate_site_wide_findings(findings, domain_id=DOMAIN_ID)

    assert len(calibrated) == 4
    assert {finding.endpoint_path for finding in calibrated} == {
        "/api/export",
        "/api/admin/export",
        "/login",
        "/files",
    }
    assert all(
        not is_site_wide_header_finding(finding) for finding in calibrated
    )


def test_confirmed_observation_represents_a_mixed_group() -> None:
    findings = [
        _header_finding(
            path="/a",
            header="content-security-policy",
            confidence=Confidence.SUSPECTED,
        ),
        _header_finding(
            path="/z",
            header="content-security-policy",
            confidence=Confidence.CONFIRMED,
        ),
    ]

    calibrated = calibrate_site_wide_findings(findings, domain_id=DOMAIN_ID)

    assert len(calibrated) == 1
    assert calibrated[0].confidence is Confidence.CONFIRMED
    assert calibrated[0].evidence["affected_endpoints"] == 2
    assert calibrated[0].evidence["request_url"].endswith("/z")


def test_calibration_is_order_independent_after_deduplication() -> None:
    findings = [
        _header_finding(path="/b", header="x-frame-options"),
        _header_finding(path="/a", header="x-frame-options"),
        _header_finding(path="/", header="server", severity=Severity.LOW),
        _scoped_finding(
            path="/api/export",
            header="access-control-allow-origin",
            severity=Severity.HIGH,
        ),
    ]

    forward = dedupe_findings(
        list(calibrate_site_wide_findings(findings, domain_id=DOMAIN_ID))
    )
    reverse = dedupe_findings(
        list(
            calibrate_site_wide_findings(
                list(reversed(findings)),
                domain_id=DOMAIN_ID,
            )
        )
    )

    assert [finding.to_dict() for finding in forward] == [
        finding.to_dict() for finding in reverse
    ]


def test_site_wide_keys_include_the_documented_headers() -> None:
    assert {
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
    }.issubset(SITE_WIDE_HEADER_KEYS)


def test_non_header_findings_are_never_treated_as_site_wide() -> None:
    finding = build_finding(
        domain_id=DOMAIN_ID,
        vuln_type=VulnType.SQL_INJECTION,
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        title="SQL injection",
        description="Injection.",
        impact="Test.",
        owasp_category="A03:2021 - Injection",
        endpoint_path="/api/users",
        http_method="GET",
        parameter="id",
        evidence={"kind": "sql_injection"},
    )

    assert not is_site_wide_header_finding(finding)
    calibrated = calibrate_site_wide_findings([finding], domain_id=DOMAIN_ID)
    assert calibrated == (finding,)


def test_calibrated_fingerprint_is_scoped_to_the_domain() -> None:
    findings = [_header_finding(path="/", header="x-frame-options")]

    first = calibrate_site_wide_findings(findings, domain_id=DOMAIN_ID)
    second = calibrate_site_wide_findings(findings, domain_id=DOMAIN_ID)
    other_domain = calibrate_site_wide_findings(
        findings,
        domain_id="99999999-8888-7777-6666-555555555555",
    )

    assert first[0].fingerprint == second[0].fingerprint
    assert first[0].fingerprint != other_domain[0].fingerprint
