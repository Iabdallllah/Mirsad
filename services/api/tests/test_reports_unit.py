"""Unit & OASIS schema validation tests for SARIF 2.1.0 and PDF report exporters."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema
import pypdf

from app.diff import BaselineScanInfo, ScanFindingObservation, compute_scan_diff
from app.reports import (
    build_sanitized_report_context,
    build_sarif_document,
    render_pdf_report,
    render_sarif_report,
)

_SARIF_SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "sarif-schema-2.1.0.json"


def _load_sarif_schema() -> dict[str, Any]:
    return json.loads(_SARIF_SCHEMA_PATH.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _sample_scan_and_domain(
    *, score_after: int | None = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    now = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
    domain = {
        "id": "11111111-1111-1111-1111-111111111111",
        "name": "staging.example.com",
        "verification_status": "verified",
        "verification_method": "dns_txt",
        "verified_at": now,
        "consent_version": "2026-11-v1",
        "consent_at": now,
    }
    scan = {
        "id": "22222222-2222-2222-2222-222222222222",
        "domain_id": domain["id"],
        "mode": "black_box",
        "policy_mode": "deep",
        "environment": "staging",
        "trigger": "manual",
        "status": "partial",
        "started_at": now,
        "finished_at": now,
        "created_at": now,
        "score_before": None,
        "score_after": score_after,
        "llm_tokens": 1200,
        "llm_calls": 2,
        "cost_estimate_usd": 0.004,
        "deterministic_ratio": 0.96,
        "error_code": None,
        "error_message": None,
        "coverage": {
            "target": "staging.example.com",
            "mode": "deep",
            "environment": "staging",
            "request_budget": 600,
            "requests_used": 140,
            "recon_request_budget": 80,
            "recon_requests_used": 20,
            "playbook_requests_used": 120,
            "endpoint_budget": 100,
            "endpoints_discovered": 4,
            "endpoints_scanned": 1,
            "endpoints_skipped": 1,
            "endpoints_capped": 1,
            "endpoints_failed": 1,
            "capped": True,
            "cap_reason": "request_budget_exhausted",
            "reachable": True,
            "discovery": [
                {
                    "kind": "openapi",
                    "path": "/openapi.json",
                    "status": "found",
                    "detail": "4 routes",
                }
            ],
            "entries": [
                {
                    "method": "GET",
                    "path": "/api/items",
                    "source": "openapi",
                    "outcome": "scanned",
                    "status_code": 200,
                    "tests_run": 12,
                    "findings": 2,
                },
                {
                    "method": "GET",
                    "path": "/admin/audit",
                    "source": "openapi",
                    "outcome": "skipped",
                    "reason": "auth_required",
                    "status_code": 401,
                    "tests_run": 0,
                    "findings": 0,
                },
                {
                    "method": "GET",
                    "path": "/api/export",
                    "source": "crawl",
                    "outcome": "capped",
                    "reason": "request_budget_exhausted",
                    "tests_run": 0,
                    "findings": 0,
                },
                {
                    "method": "GET",
                    "path": "/api/broken",
                    "source": "crawl",
                    "outcome": "failed",
                    "reason": "request_error",
                    "status_code": 502,
                    "tests_run": 1,
                    "findings": 0,
                },
            ],
            "skipped_by_reason": {"auth_required": 1},
            "refusals_by_reason": {"destructive_payload_refused": 1},
            "notes": ["payload_refused:destructive_payload_refused"],
        },
    }
    return scan, domain


def _sample_findings() -> list[dict[str, Any]]:
    return [
        {
            "id": "33333333-3333-3333-3333-333333333333",
            "fingerprint": "fp-confirmed-sqli",
            "vuln_type": "sql_injection",
            "severity": "critical",
            "confidence": "confirmed",
            "status": "open",
            "title": "SQL injection in item search",
            "description": "Parameter q triggers repeatable SQL error signatures.",
            "impact": "Unauthorized database read access.",
            "owasp_category": "A03:2021 - Injection",
            "endpoint_path": "/api/items",
            "http_method": "GET",
            "parameter": "q",
            "evidence": {
                "kind": "sql_injection",
                "technique": "error_based",
                "error_signature": "sqlite3.OperationalError",
                "request_url": "https://staging.example.com/api/items?q=%27",
            },
        },
        {
            "id": "44444444-4444-4444-4444-444444444444",
            "fingerprint": "fp-suspected-bola",
            "vuln_type": "bola_idor",
            "severity": "high",
            "confidence": "suspected",
            "status": "open",
            "title": "Possible broken object-level authorization",
            "description": "Requires second tenant identity to confirm.",
            "impact": "Potential cross-tenant record disclosure.",
            "owasp_category": "A01:2021 - Broken Access Control",
            "endpoint_path": "/api/orders/{id}",
            "http_method": "GET",
            "parameter": "id",
            "evidence": {
                "kind": "bola_idor",
                "similarity": 0.41,
                "confirmation_requires_second_identity": True,
            },
        },
    ]


def test_sarif_validates_against_official_oasis_schema_and_is_deterministic() -> None:
    scan, domain = _sample_scan_and_domain()
    findings = _sample_findings()
    now = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
    diff = compute_scan_diff(
        scan_id=scan["id"],
        domain_id=domain["id"],
        scan_status="partial",
        baseline=BaselineScanInfo(
            id="00000000-0000-0000-0000-000000000001",
            status="completed",
            trigger="manual",
            policy_mode="deep",
            created_at=now,
            finished_at=now,
        ),
        base_findings=[],
        target_findings=[
            ScanFindingObservation(
                fingerprint="fp-confirmed-sqli",
                finding_id=findings[0]["id"],
                vuln_type="sql_injection",
                severity="critical",
                confidence="confirmed",
                status_at_scan="open",
                current_status="open",
                title=findings[0]["title"],
                endpoint_path="/api/items",
                http_method="GET",
                parameter="q",
                owasp_category="A03:2021 - Injection",
                first_seen_scan_id=scan["id"],
                last_seen_scan_id=scan["id"],
                verified_at=None,
            )
        ],
    )
    ctx = build_sanitized_report_context(
        scan=scan,
        domain=domain,
        findings=findings,
        events=[
            {
                "phase": "recon",
                "level": "info",
                "message": "Phase recon completed.",
                "created_at": now,
            }
        ],
        diff=diff,
        generated_at=now,
    )

    bytes_a = render_sarif_report(ctx)
    bytes_b = render_sarif_report(ctx)
    assert bytes_a == bytes_b

    sarif_doc = build_sarif_document(ctx)
    schema = _load_sarif_schema()
    jsonschema.validate(instance=sarif_doc, schema=schema)

    run = sarif_doc["runs"][0]
    assert sarif_doc["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "Mirsad"
    assert len(run["results"]) == 2

    confirmed_res, suspected_res = run["results"]
    assert confirmed_res["kind"] == "fail"
    assert confirmed_res["level"] == "error"
    assert confirmed_res["properties"]["confidence"] == "confirmed"
    assert confirmed_res["partialFingerprints"]["mirsad/v1"] == "fp-confirmed-sqli"
    assert (
        confirmed_res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "api/items"
    )

    # Suspected findings must clearly separate as informational review items, never error/fail
    assert suspected_res["kind"] == "review"
    assert suspected_res["level"] == "note"
    assert suspected_res["properties"]["confidence"] == "suspected"
    assert suspected_res["properties"]["informationalOnly"] is True

    inv_props = run["invocations"][0]["properties"]
    assert inv_props["scored"] is False
    assert inv_props["scoreAfter"] is None
    assert inv_props["findingCounts"] == {"confirmed": 1, "suspected": 1}
    cov = inv_props["coverageReceipt"]
    assert cov["endpoints_scanned"] == 1
    assert cov["endpoints_skipped"] == 1
    assert cov["endpoints_capped"] == 1
    assert cov["endpoints_failed"] == 1
    assert cov["skipped_by_reason"] == {"auth_required": 1}
    assert cov["refusals_by_reason"] == {"destructive_payload_refused": 1}


def test_pdf_generator_renders_valid_honest_pdf_and_extracts_text() -> None:
    scan, domain = _sample_scan_and_domain()
    findings = _sample_findings()
    now = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
    ctx = build_sanitized_report_context(
        scan=scan,
        domain=domain,
        findings=findings,
        events=[
            {
                "phase": "playbooks",
                "level": "warn",
                "message": "Phase playbooks capped: request_budget_exhausted",
                "created_at": now,
            }
        ],
        generated_at=now,
    )

    pdf_bytes = render_pdf_report(ctx)
    assert pdf_bytes.startswith(b"%PDF-")

    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    assert len(reader.pages) >= 2
    full_text = "\n".join((page.extract_text() or "") for page in reader.pages)

    assert "staging.example.com" in full_text
    assert "Unscored" in full_text
    assert "Coverage Receipt" in full_text
    assert "auth_required" in full_text
    assert "request_budget_exhausted" in full_text
    assert "destructive_payload_refused" in full_text
    assert "/api/broken" in full_text
    assert "Confirmed Findings (1)" in full_text
    assert "Suspected Findings - Informational (1)" in full_text
    assert "fp-confirmed-sqli" in full_text
    assert "fp-suspected-bola" in full_text
    assert "100% secure" not in full_text.lower()
    assert "hacker-proof" not in full_text.lower()


def test_zero_findings_reports_honest_scope_headline_in_sarif_and_pdf() -> None:
    scan, domain = _sample_scan_and_domain()
    scan["status"] = "completed"
    now = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
    ctx = build_sanitized_report_context(
        scan=scan,
        domain=domain,
        findings=[],
        events=[],
        generated_at=now,
    )

    sarif_doc = build_sarif_document(ctx)
    jsonschema.validate(instance=sarif_doc, schema=_load_sarif_schema())
    notif_texts = " ".join(
        n["message"]["text"]
        for n in sarif_doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    )
    assert "No vulnerabilities detected within tested scope." in notif_texts

    pdf_bytes = render_pdf_report(ctx)
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    full_text = "\n".join((page.extract_text() or "") for page in reader.pages)
    assert "No vulnerabilities detected within tested scope." in full_text
    assert "100% secure" not in full_text.lower()
