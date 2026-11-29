"""Deterministic SARIF 2.1.0 serializer for Mirsad scan reports.

Produces schema-valid SARIF 2.1.0 output compatible with GitHub Code Scanning,
preserving stable fingerprints, honest CoverageReceipt metadata, strict
Confirmed vs. Suspected separation, and deterministic sanitizer redaction.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from app.sanitizer import sanitize_data, sanitize_text

from .context import ReportContext, ReportFinding

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_CONFIRMED_LEVEL_MAP: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

_SECURITY_SEVERITY_MAP: dict[str, str] = {
    "critical": "9.0",
    "high": "7.5",
    "medium": "5.0",
    "low": "2.5",
}


def _utc_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    utc_dt = dt.astimezone(UTC)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _rule_id_for_vuln(vuln_type: str) -> str:
    cleaned = re.sub(r"[^A-Z0-9]+", "_", vuln_type.upper()).strip("_") or "FINDING"
    return f"MIRSAD-{cleaned}"


def _rule_name_for_vuln(vuln_type: str) -> str:
    parts = [part for part in re.split(r"[^a-zA-Z0-9]+", vuln_type) if part]
    if not parts:
        return "SecurityFinding"
    return "".join(part[0].upper() + part[1:] for part in parts)


def _artifact_uri(endpoint_path: str | None) -> str:
    if not endpoint_path:
        return "root"
    cleaned = sanitize_text(endpoint_path).split("?", 1)[0].split("#", 1)[0]
    parts = [part for part in cleaned.split("/") if part and part not in {".", ".."}]
    if not parts:
        return "root"
    return "/".join(parts)


def _result_level(finding: ReportFinding) -> str:
    if finding.confidence == "suspected":
        return "note"
    return _CONFIRMED_LEVEL_MAP.get(finding.severity, "warning")


def _result_kind(finding: ReportFinding) -> str:
    if finding.status == "verified_fixed":
        return "pass"
    if finding.confidence == "confirmed":
        return "fail"
    return "review"


def _build_result_message(finding: ReportFinding) -> str:
    confidence_tag = (
        "[Confirmed]"
        if finding.confidence == "confirmed"
        else "[Suspected - Informational, not scored]"
    )
    location = (
        f"{finding.http_method or 'GET'} {finding.endpoint_path}"
        if finding.endpoint_path
        else "/"
    )
    parts = [f"{confidence_tag} {finding.title} ({location})"]
    if finding.parameter:
        parts.append(f"Parameter: {finding.parameter}")
    if finding.description:
        parts.append(finding.description)
    if finding.impact:
        parts.append(f"Impact: {finding.impact}")
    return sanitize_text(" | ".join(parts))


def _build_notifications(ctx: ReportContext) -> list[dict[str, Any]]:
    cov = ctx.coverage
    notifications: list[dict[str, Any]] = []

    if len(ctx.confirmed_findings) == 0:
        notifications.append(
            {
                "descriptor": {"id": "MIRSAD-COVERAGE-ZERO-CONFIRMED"},
                "level": "note",
                "message": {
                    "text": (
                        "No vulnerabilities detected within tested scope. "
                        f"Scanned {cov.endpoints_scanned}/{cov.endpoints_discovered} "
                        f"discovered endpoint(s); {cov.endpoints_skipped} skipped, "
                        f"{cov.endpoints_capped} capped, {cov.endpoints_failed} failed."
                    )
                },
            }
        )

    if cov.capped:
        notifications.append(
            {
                "descriptor": {"id": "MIRSAD-COVERAGE-CAPPED"},
                "level": "warning",
                "message": {
                    "text": sanitize_text(
                        f"Scan coverage was capped ({cov.cap_reason or 'budget_reached'}). "
                        f"{cov.endpoints_capped} endpoint(s) were not probed."
                    )
                },
            }
        )

    if not cov.reachable:
        notifications.append(
            {
                "descriptor": {"id": "MIRSAD-TARGET-UNREACHABLE"},
                "level": "error",
                "message": {
                    "text": "Target host was unreachable during this scan episode."
                },
            }
        )

    if cov.skipped_by_reason:
        reasons = ", ".join(f"{k}={v}" for k, v in sorted(cov.skipped_by_reason.items()))
        notifications.append(
            {
                "descriptor": {"id": "MIRSAD-COVERAGE-SKIPPED"},
                "level": "note",
                "message": {"text": sanitize_text(f"Skipped endpoints by reason: {reasons}")},
            }
        )

    if cov.refusals_by_reason:
        refusals = ", ".join(f"{k}={v}" for k, v in sorted(cov.refusals_by_reason.items()))
        notifications.append(
            {
                "descriptor": {"id": "MIRSAD-GUARDRAIL-REFUSALS"},
                "level": "note",
                "message": {"text": sanitize_text(f"Safety policy refusals: {refusals}")},
            }
        )

    return notifications


def build_sarif_document(ctx: ReportContext) -> dict[str, Any]:
    """Serialize ``ReportContext`` into a SARIF 2.1.0 JSON-serializable dict."""

    all_findings: list[ReportFinding] = [
        *ctx.confirmed_findings,
        *ctx.suspected_findings,
    ]

    rules_by_id: dict[str, dict[str, Any]] = {}
    for finding in all_findings:
        rule_id = _rule_id_for_vuln(finding.vuln_type)
        if rule_id in rules_by_id:
            continue
        tags = ["security"]
        if finding.owasp_category:
            tags.append(finding.owasp_category)
        rules_by_id[rule_id] = {
            "id": rule_id,
            "name": _rule_name_for_vuln(finding.vuln_type),
            "shortDescription": {"text": sanitize_text(finding.title)},
            "fullDescription": {
                "text": sanitize_text(
                    finding.description
                    or finding.impact
                    or f"Mirsad security check for {finding.vuln_type}."
                )
            },
            "defaultConfiguration": {"level": _result_level(finding)},
            "properties": {
                "tags": tags,
                "precision": "high" if finding.confidence == "confirmed" else "medium",
                "security-severity": _SECURITY_SEVERITY_MAP.get(finding.severity, "5.0"),
            },
        }

    ordered_rule_ids = sorted(rules_by_id.keys())
    rule_index_by_id = {rule_id: idx for idx, rule_id in enumerate(ordered_rule_ids)}
    rules = [rules_by_id[rule_id] for rule_id in ordered_rule_ids]

    results: list[dict[str, Any]] = []
    for finding in all_findings:
        rule_id = _rule_id_for_vuln(finding.vuln_type)
        method = finding.http_method or "GET"
        path = finding.endpoint_path or "/"
        result_obj: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": rule_index_by_id[rule_id],
            "kind": _result_kind(finding),
            "level": _result_level(finding),
            "message": {"text": _build_result_message(finding)},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": _artifact_uri(finding.endpoint_path),
                            "uriBaseId": "TARGET_ROOT",
                        },
                        "region": {"startLine": 1},
                    },
                    "logicalLocations": [
                        {
                            "name": f"{method} {path}",
                            "kind": "endpoint",
                            "fullyQualifiedName": f"{ctx.domain_name} {method} {path}",
                        }
                    ],
                }
            ],
            "partialFingerprints": {
                "mirsad/v1": finding.fingerprint,
                "primaryLocationLineHash": finding.fingerprint,
            },
            "fingerprints": {
                "mirsad/fingerprint/v1": finding.fingerprint,
            },
            "properties": {
                "confidence": finding.confidence,
                "informationalOnly": finding.confidence == "suspected",
                "severity": finding.severity,
                "findingStatus": finding.status,
                "owaspCategory": finding.owasp_category,
                "httpMethod": method,
                "endpointPath": path,
                "parameter": finding.parameter,
                "sanitizedEvidence": finding.evidence or {},
            },
        }
        if finding.status in {"false_positive", "wont_fix"}:
            result_obj["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": f"Triaged in Mirsad as {finding.status}.",
                }
            ]
        results.append(result_obj)

    invocation: dict[str, Any] = {
        "executionSuccessful": ctx.scan_status in {"completed", "partial"},
        "toolExecutionNotifications": _build_notifications(ctx),
        "properties": {
            "reportId": ctx.report_id,
            "scanId": ctx.scan_id,
            "domainId": ctx.domain_id,
            "domainName": ctx.domain_name,
            "environment": ctx.environment,
            "mode": ctx.mode,
            "policyMode": ctx.policy_mode,
            "trigger": ctx.trigger,
            "scanStatus": ctx.scan_status,
            "generatedAt": _utc_iso(ctx.generated_at),
            "scored": ctx.score_after is not None,
            "scoreBefore": ctx.score_before,
            "scoreAfter": ctx.score_after,
            "findingCounts": {
                "confirmed": len(ctx.confirmed_findings),
                "suspected": len(ctx.suspected_findings),
            },
            "coverageReceipt": ctx.coverage.to_sanitized_dict(),
            "diffSummary": ctx.diff.summary.model_dump(mode="json") if ctx.diff else None,
        },
    }
    start_iso = _utc_iso(ctx.started_at or ctx.created_at)
    end_iso = _utc_iso(ctx.finished_at)
    if start_iso:
        invocation["startTimeUtc"] = start_iso
    if end_iso:
        invocation["endTimeUtc"] = end_iso

    run_payload = sanitize_data(
        {
            "tool": {
                "driver": {
                    "name": "Mirsad",
                    "fullName": "Mirsad Security Scanner",
                    "informationUri": "https://mirsad.security",
                    "semanticVersion": "0.1.0",
                    "rules": rules,
                }
            },
            "originalUriBaseIds": {
                "TARGET_ROOT": {
                    "uri": f"https://{ctx.domain_name}/",
                }
            },
            "invocations": [invocation],
            "results": results,
        }
    )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [run_payload],
    }


def render_sarif_report(ctx: ReportContext) -> bytes:
    """Render a deterministic UTF-8 SARIF 2.1.0 document."""

    document = build_sarif_document(ctx)
    return (json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )
