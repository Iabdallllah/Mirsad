"""Origin-level calibration for site-wide header findings.

Security headers such as HSTS, CSP, X-Content-Type-Options, and X-Frame-Options
are properties of the origin/host, not of an individual endpoint. The playbook
engine observes them on every response it scans; without calibration the same
missing header becomes one finding per discovered path, which floods reports
and makes negative controls look noisy.

This module collapses those observations into one finding per header key at the
origin (``/``). Endpoint-specific misconfigurations (permissive CORS, insecure
cookies, directory listing) deliberately stay attached to the endpoint that
proved them.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence

from .findings import Confidence, Finding, VulnType, build_finding

# Header issues whose presence is determined by the origin's response policy.
# ``server`` and ``x-powered-by`` are included because they disclose the same
# host-level stack on every response.
SITE_WIDE_HEADER_KEYS = frozenset(
    {
        "content-security-policy",
        "server",
        "strict-transport-security",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-content-type-options",
        "x-frame-options",
        "x-powered-by",
    }
)


def is_site_wide_header_finding(finding: Finding) -> bool:
    """Return whether a finding is an origin-level header observation."""

    if finding.vuln_type is not VulnType.SECURITY_MISCONFIGURATION:
        return False
    if finding.evidence.get("kind") != "security_header":
        return False
    key = finding.evidence.get("header")
    return isinstance(key, str) and key in SITE_WIDE_HEADER_KEYS


def calibrate_site_wide_findings(
    findings: Sequence[Finding],
    *,
    domain_id: str,
) -> tuple[Finding, ...]:
    """Collapse site-wide header observations to one finding per header key.

    The representative observation is chosen deterministically (confirmed
    first, then lowest normalized path). The rebuilt finding has a stable
    origin-level fingerprint, so repeated scans and newly discovered endpoints
    do not create duplicates.
    """

    grouped: dict[str, list[Finding]] = defaultdict(list)
    endpoint_scoped: list[Finding] = []

    for finding in findings:
        if is_site_wide_header_finding(finding):
            header = finding.evidence.get("header")
            assert isinstance(header, str)
            grouped[header].append(finding)
        else:
            endpoint_scoped.append(finding)

    calibrated: list[Finding] = []
    for header in sorted(grouped):
        observations = grouped[header]
        confirmed = [
            finding
            for finding in observations
            if finding.confidence is Confidence.CONFIRMED
        ]
        representative = min(
            confirmed or observations,
            key=lambda finding: (finding.endpoint_path, finding.fingerprint),
        )
        affected_paths = sorted({finding.endpoint_path for finding in observations})

        evidence = dict(representative.evidence)
        evidence.update(
            {
                "scope": "origin",
                "affected_endpoints": len(affected_paths),
                "observed_paths": affected_paths[:10],
                "duplicate_observations": max(len(observations) - 1, 0),
            }
        )

        calibrated.append(
            build_finding(
                domain_id=domain_id,
                vuln_type=representative.vuln_type,
                severity=representative.severity,
                confidence=(
                    Confidence.CONFIRMED
                    if confirmed
                    else representative.confidence
                ),
                title=representative.title,
                description=(
                    f"{representative.description} Observed on "
                    f"{len(affected_paths)} scanned endpoint(s)."
                ),
                impact=representative.impact,
                owasp_category=representative.owasp_category,
                endpoint_path="/",
                http_method=representative.http_method,
                parameter=header,
                evidence=evidence,
            )
        )

    return tuple(calibrated + endpoint_scoped)
