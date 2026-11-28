"""Fingerprint stability and evidence-size tests (plan.md §8.3)."""

from __future__ import annotations

import json

import pytest

from mirsad_worker.findings import (
    Confidence,
    Finding,
    Severity,
    VulnType,
    build_finding,
    dedupe_findings,
)
from mirsad_worker.fingerprint import (
    compute_fingerprint,
    normalize_endpoint_path,
    normalize_parameter_name,
)

DOMAIN_ID = "11111111-2222-3333-4444-555555555555"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/users/123", "/users/{id}"),
        ("/users/123/orders/456", "/users/{id}/orders/{id}"),
        (
            "/users/123e4567-e89b-12d3-a456-426614174000",
            "/users/{id}",
        ),
        ("/files/123.json", "/files/{id}.json"),
        ("/search?q=secret#fragment", "/search"),
        ("users/1", "/users/{id}"),
        ("/", "/"),
    ],
)
def test_normalize_endpoint_path(path: str, expected: str) -> None:
    assert normalize_endpoint_path(path) == expected


def test_normalize_endpoint_rejects_empty_and_non_string() -> None:
    with pytest.raises(ValueError):
        normalize_endpoint_path("   ")
    with pytest.raises(TypeError):
        normalize_endpoint_path(123)  # type: ignore[arg-type]


def test_parameter_normalization_is_stable() -> None:
    assert normalize_parameter_name(" User_ID ") == "user_id"
    assert normalize_parameter_name(None) == ""


def test_fingerprint_is_stable_across_repeated_runs() -> None:
    first = compute_fingerprint(
        domain_id=DOMAIN_ID,
        vuln_type=VulnType.SQL_INJECTION,
        endpoint_path="/api/users/123",
        parameter="id",
    )
    for _ in range(25):
        assert (
            compute_fingerprint(
                domain_id=DOMAIN_ID,
                vuln_type=VulnType.SQL_INJECTION,
                endpoint_path="/api/users/456",
                parameter="ID",
            )
            == first
        )
    assert len(first) == 64


def test_fingerprint_changes_with_parameter_or_type() -> None:
    base = compute_fingerprint(
        domain_id=DOMAIN_ID,
        vuln_type=VulnType.SQL_INJECTION,
        endpoint_path="/api/users/1",
        parameter="id",
    )
    other_parameter = compute_fingerprint(
        domain_id=DOMAIN_ID,
        vuln_type=VulnType.SQL_INJECTION,
        endpoint_path="/api/users/1",
        parameter="name",
    )
    other_type = compute_fingerprint(
        domain_id=DOMAIN_ID,
        vuln_type=VulnType.REFLECTED_XSS,
        endpoint_path="/api/users/1",
        parameter="id",
    )
    assert len({base, other_parameter, other_type}) == 3


def test_fingerprint_requires_domain_id() -> None:
    with pytest.raises(ValueError):
        compute_fingerprint(
            domain_id=" ",
            vuln_type=VulnType.SQL_INJECTION,
            endpoint_path="/",
            parameter="id",
        )


def test_build_finding_caps_huge_evidence() -> None:
    finding = build_finding(
        domain_id=DOMAIN_ID,
        vuln_type=VulnType.SECURITY_MISCONFIGURATION,
        severity=Severity.LOW,
        confidence=Confidence.CONFIRMED,
        title="Test",
        description="Test",
        impact="Test",
        owasp_category="A05:2021 - Security Misconfiguration",
        endpoint_path="/api/users/123",
        http_method="get",
        parameter="x-test",
        evidence={
            "kind": "test",
            "huge": "A" * 200_000,
            "nested": {"more": "B" * 200_000},
        },
    )
    serialized = json.dumps(finding.evidence)
    assert len(serialized) <= 50_000
    assert finding.http_method == "GET"
    assert finding.endpoint_path == "/api/users/{id}"


def _sql_finding(confidence: Confidence) -> Finding:
    return build_finding(
        domain_id=DOMAIN_ID,
        vuln_type=VulnType.SQL_INJECTION,
        severity=Severity.HIGH,
        confidence=confidence,
        title="SQL injection",
        description="Test",
        impact="Test",
        owasp_category="A03:2021 - Injection",
        endpoint_path="/api/users/1",
        http_method="GET",
        parameter="id",
        evidence={"kind": "sql_injection"},
    )


def test_dedupe_prefers_confirmed_finding() -> None:
    suspected = _sql_finding(Confidence.SUSPECTED)
    confirmed = _sql_finding(Confidence.CONFIRMED)
    result = dedupe_findings([suspected, confirmed])
    assert len(result) == 1
    assert result[0].confidence is Confidence.CONFIRMED
