"""Finding records shared by deterministic playbooks.

Evidence is sanitized twice by construction: the playbook recorder sanitizes
the exchanges, and ``build_finding`` re-sanitizes and caps the final document
before it can reach storage. Raw response bodies never enter this module.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .fingerprint import compute_fingerprint, normalize_endpoint_path
from .sanitizer import cap_evidence_document, sanitize_data


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Confidence(str, Enum):
    CONFIRMED = "confirmed"
    SUSPECTED = "suspected"


class VulnType(str, Enum):
    SECURITY_MISCONFIGURATION = "security_misconfiguration"
    EXPOSED_SECRET = "exposed_secret"
    DEBUG_ENDPOINT = "debug_endpoint"
    SQL_INJECTION = "sql_injection"
    REFLECTED_XSS = "reflected_xss"
    BOLA_IDOR = "bola_idor"


_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


@dataclass(frozen=True)
class Finding:
    """One deterministic finding with sanitized, size-capped evidence."""

    fingerprint: str
    vuln_type: VulnType
    severity: Severity
    confidence: Confidence
    title: str
    description: str
    impact: str
    owasp_category: str
    endpoint_path: str
    http_method: str
    parameter: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "vuln_type": self.vuln_type.value,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "title": self.title,
            "description": self.description,
            "impact": self.impact,
            "owasp_category": self.owasp_category,
            "endpoint_path": self.endpoint_path,
            "http_method": self.http_method,
            "parameter": self.parameter,
            "evidence": self.evidence,
        }


def build_finding(
    *,
    domain_id: str,
    vuln_type: VulnType,
    severity: Severity,
    confidence: Confidence,
    title: str,
    description: str,
    impact: str,
    owasp_category: str,
    endpoint_path: str,
    http_method: str,
    parameter: str,
    evidence: dict[str, Any],
) -> Finding:
    """Build a finding with a stable fingerprint and sanitized evidence."""

    normalized_path = normalize_endpoint_path(endpoint_path)
    fingerprint = compute_fingerprint(
        domain_id=domain_id,
        vuln_type=vuln_type,
        endpoint_path=normalized_path,
        parameter=parameter,
    )

    sanitized = sanitize_data(evidence)
    if not isinstance(sanitized, dict):
        raise TypeError("finding evidence must be a JSON object")
    capped = cap_evidence_document(sanitized)

    return Finding(
        fingerprint=fingerprint,
        vuln_type=vuln_type,
        severity=severity,
        confidence=confidence,
        title=title,
        description=description,
        impact=impact,
        owasp_category=owasp_category,
        endpoint_path=normalized_path,
        http_method=http_method.upper(),
        parameter=parameter,
        evidence=capped,
    )


def severity_rank(severity: Severity) -> int:
    return _SEVERITY_ORDER[severity]


def sort_findings(findings: list[Finding]) -> tuple[Finding, ...]:
    """Deterministic order: severity first, then fingerprint."""

    return tuple(
        sorted(
            findings,
            key=lambda finding: (severity_rank(finding.severity), finding.fingerprint),
        )
    )


def dedupe_findings(findings: list[Finding]) -> tuple[Finding, ...]:
    """Keep one finding per fingerprint, preferring confirmed evidence."""

    best: dict[str, Finding] = {}
    for finding in findings:
        current = best.get(finding.fingerprint)
        if current is None:
            best[finding.fingerprint] = finding
            continue
        if (
            finding.confidence is Confidence.CONFIRMED
            and current.confidence is not Confidence.CONFIRMED
        ):
            best[finding.fingerprint] = finding
            continue
        if (
            finding.confidence is current.confidence
            and severity_rank(finding.severity) < severity_rank(current.severity)
        ):
            best[finding.fingerprint] = finding
    return sort_findings(list(best.values()))
