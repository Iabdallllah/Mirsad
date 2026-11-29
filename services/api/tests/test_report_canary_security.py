"""Canary leak security tests for SARIF 2.1.0 and PDF report exports (offline).

Plants unique canary secrets across every input field (Confirmed & Suspected
findings, nested evidence, CoverageReceipt, scan events, and Scan Diff), renders
actual SARIF JSON and PDF bytes through both the report generators and FastAPI
HTTP routes, parses the SARIF JSON and extracts every PDF page/stream via
pypdf, and proves 0% canary survival (AGENTS.md §7, plan.md §14.1).
"""

from __future__ import annotations

import io
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema
import pypdf
import pytest
from conftest import UNIT_JWT_SECRET, make_token
from httpx import ASGITransport, AsyncClient

from app.diff import BaselineScanInfo, ScanFindingObservation, compute_scan_diff
from app.main import create_app
from app.reports import (
    build_sanitized_report_context,
    render_pdf_report,
    render_sarif_report,
)

_SARIF_SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "sarif-schema-2.1.0.json"

CANARIES: dict[str, str] = {
    "password": "CANARY_REP_PASSWORD_7f3a9c1d",
    "cookie": "CANARY_REP_COOKIE_2b8e4f6a",
    "bearer": "CANARY_REP_BEARER_9d1c3e5f",
    "jwt": (
        "eyJhbGciOiJIUzI1NiJ9."
        "eyJzdWIiOiJDQU5BUllfUkVQX0pXVCJ9."
        "c2lnbmF0dXJl"
    ),
    "api_key": "sk_live_CANARYREP9f3a7c1e5b2d",
    "github": "ghp_CANARYREP9f3a7c1e5b2d4a6c",
    "aws": "AKIA9F3A7C1E5B2D4A6C",
    "email": "canary.rep.7f3a9c1d@example.com",
    "phone": "+15550123456",
    "card": "4111111111111111",
    "private_key": "CANARY_REP_PRIVATE_KEY_5e2d4c6b",
    "query": "CANARY_REP_QUERY_1a2b3c4d",
    "userinfo": "CANARY_REP_USERINFO_6b7c8d9e",
    "path_hex": "deadbeefdeadbeefdeadbeefdeadbeef",
    "aws_secret": "CANARY_REP_AWS_SECRET_4a5b6c7d",
    "otp": "CANARY_REP_OTP_998877",
}


def _canary_blob() -> str:
    return (
        f"password={CANARIES['password']} "
        f"Authorization: Bearer {CANARIES['bearer']} "
        f"Cookie: sid={CANARIES['cookie']} "
        f"jwt={CANARIES['jwt']} "
        f"api_key={CANARIES['api_key']} "
        f"gh={CANARIES['github']} aws={CANARIES['aws']} "
        f"email={CANARIES['email']} phone={CANARIES['phone']} card={CANARIES['card']} "
        "-----BEGIN RSA PRIVATE KEY-----\n"
        f"{CANARIES['private_key']}\n"
        "-----END RSA PRIVATE KEY-----"
    )


def _canary_scan_and_domain() -> tuple[dict[str, Any], dict[str, Any]]:
    now = datetime(2026, 11, 29, 14, 30, tzinfo=UTC)
    blob = _canary_blob()
    domain = {
        "id": "11111111-1111-1111-1111-111111111111",
        "name": "canary.example.com",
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
        "score_after": None,
        "llm_tokens": 500,
        "llm_calls": 1,
        "cost_estimate_usd": 0.002,
        "deterministic_ratio": 0.99,
        "error_code": None,
        "error_message": blob,
        "coverage": {
            "target": "canary.example.com",
            "mode": "deep",
            "environment": "staging",
            "request_budget": 600,
            "requests_used": 45,
            "recon_request_budget": 80,
            "recon_requests_used": 10,
            "playbook_requests_used": 35,
            "endpoint_budget": 100,
            "endpoints_discovered": 3,
            "endpoints_scanned": 1,
            "endpoints_skipped": 1,
            "endpoints_capped": 1,
            "endpoints_failed": 0,
            "capped": True,
            "cap_reason": f"request_budget_exhausted {blob}",
            "reachable": True,
            "discovery": [
                {
                    "kind": "openapi",
                    "path": f"/openapi.json?token={CANARIES['query']}",
                    "status": "found",
                    "detail": blob,
                }
            ],
            "entries": [
                {
                    "method": "GET",
                    "path": f"/api/reset/{CANARIES['path_hex']}?token={CANARIES['query']}",
                    "source": "crawl",
                    "outcome": "scanned",
                    "status_code": 200,
                    "tests_run": 6,
                    "findings": 2,
                },
                {
                    "method": "GET",
                    "path": "/admin",
                    "source": "crawl",
                    "outcome": "skipped",
                    "reason": f"auth_required Bearer {CANARIES['bearer']}",
                    "status_code": 401,
                    "tests_run": 0,
                    "findings": 0,
                },
                {
                    "method": "GET",
                    "path": "/export",
                    "source": "crawl",
                    "outcome": "capped",
                    "reason": "request_budget_exhausted",
                    "tests_run": 0,
                    "findings": 0,
                },
            ],
            "skipped_by_reason": {"auth_required": 1},
            "refusals_by_reason": {"destructive_payload_refused": 1},
            "notes": [blob],
        },
    }
    return scan, domain


def _canary_findings() -> list[dict[str, Any]]:
    blob = _canary_blob()
    unsafe_url = (
        f"https://svc:{CANARIES['userinfo']}@canary.example.com"
        f"/reset/{CANARIES['path_hex']}?token={CANARIES['query']}&email={CANARIES['email']}"
    )
    return [
        {
            "id": "33333333-3333-3333-3333-333333333333",
            "fingerprint": "fp-canary-confirmed",
            "vuln_type": "exposed_secret",
            "severity": "critical",
            "confidence": "confirmed",
            "status": "open",
            "title": f"Confirmed secret leak {blob}",
            "description": f"Observed {blob} and {unsafe_url}",
            "impact": f"Credential exposure {CANARIES['api_key']}",
            "owasp_category": "A02:2021 - Cryptographic Failures",
            "endpoint_path": f"/reset/{CANARIES['path_hex']}",
            "http_method": "GET",
            "parameter": f"token={CANARIES['query']}",
            "evidence": {
                "request_url": unsafe_url,
                "request_headers": {
                    "Authorization": f"Bearer {CANARIES['bearer']}",
                    "Cookie": f"session={CANARIES['cookie']}",
                    "X-Api-Key": CANARIES["api_key"],
                },
                "response_headers": {
                    "Set-Cookie": f"sid={CANARIES['cookie']}; HttpOnly",
                },
                "aws_access_key_id": CANARIES["aws"],
                "aws_secret_access_key": CANARIES["aws_secret"],
                "one_time_password": CANARIES["otp"],
                "nested": [
                    {"raw": blob},
                    {"private_key": CANARIES["private_key"]},
                ],
            },
        },
        {
            "id": "44444444-4444-4444-4444-444444444444",
            "fingerprint": "fp-canary-suspected",
            "vuln_type": "bola_idor",
            "severity": "high",
            "confidence": "suspected",
            "status": "open",
            "title": f"Suspected IDOR {CANARIES['email']}",
            "description": f"Contact {CANARIES['phone']} card {CANARIES['card']}",
            "impact": f"Token {CANARIES['jwt']}",
            "owasp_category": "A01:2021 - Broken Access Control",
            "endpoint_path": "/api/orders/{id}",
            "http_method": "GET",
            "parameter": "id",
            "evidence": {
                "authorization": f"Bearer {CANARIES['bearer']}",
                "snippet": blob,
            },
        },
    ]


def _extract_pdf_all_text_and_streams(pdf_bytes: bytes) -> str:
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    assert len(reader.pages) >= 1
    chunks: list[str] = [page.extract_text() or "" for page in reader.pages]

    # Also decompress every PDF object stream so hidden/non-visible objects are checked.
    for obj_ref in reader.resolved_objects.values():
        if not isinstance(obj_ref, dict):
            continue
        for obj in obj_ref.values():
            if isinstance(obj, pypdf.generic.StreamObject):
                try:
                    chunks.append(obj.get_data().decode("latin-1", errors="ignore"))
                except Exception:  # noqa: BLE001
                    continue

    chunks.append(pdf_bytes.decode("latin-1", errors="ignore"))
    return "\n".join(chunks)


def _walk_json_strings(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        out: list[str] = []
        for key, val in node.items():
            out.append(str(key))
            out.extend(_walk_json_strings(val))
        return out
    if isinstance(node, list):
        out = []
        for item in node:
            out.extend(_walk_json_strings(item))
        return out
    return []


def test_canary_zero_survival_in_sarif_and_pdf_reports() -> None:
    scan, domain = _canary_scan_and_domain()
    findings = _canary_findings()
    now = datetime(2026, 11, 29, 14, 30, tzinfo=UTC)
    blob = _canary_blob()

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
                fingerprint="fp-canary-confirmed",
                finding_id=findings[0]["id"],
                vuln_type="exposed_secret",
                severity="critical",
                confidence="confirmed",
                status_at_scan="open",
                current_status="open",
                title=findings[0]["title"],
                endpoint_path=findings[0]["endpoint_path"],
                http_method="GET",
                parameter=findings[0]["parameter"],
                owasp_category=findings[0]["owasp_category"],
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
        events=[{"phase": "recon", "level": "warn", "message": blob, "created_at": now}],
        diff=diff,
        generated_at=now,
    )

    # 1. SARIF 2.1.0 canary check + schema check
    sarif_bytes = render_sarif_report(ctx)
    sarif_raw = sarif_bytes.decode("utf-8")
    sarif_doc = json.loads(sarif_raw)
    schema = json.loads(_SARIF_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(instance=sarif_doc, schema=schema)

    sarif_leaves = "\n".join(_walk_json_strings(sarif_doc))
    for name, canary in CANARIES.items():
        assert canary not in sarif_raw, f"canary {name} survived in SARIF bytes"
        assert canary not in sarif_leaves, f"canary {name} survived in SARIF JSON values"
    assert "[REDACTED]" in sarif_raw

    # 2. PDF byte extraction canary check (pages + streams + raw bytes)
    pdf_bytes = render_pdf_report(ctx)
    assert pdf_bytes.startswith(b"%PDF-")
    extracted_pdf = _extract_pdf_all_text_and_streams(pdf_bytes)

    for name, canary in CANARIES.items():
        assert canary not in extracted_pdf, f"canary {name} survived in extracted PDF text/streams"
    assert "[REDACTED]" in extracted_pdf


class _FakeConn:
    def __init__(
        self,
        *,
        caller_workspace_id: str,
        scan_workspace_id: str,
        scan: dict[str, Any],
        domain: dict[str, Any],
        findings: list[dict[str, Any]],
    ) -> None:
        self._caller_workspace_id = caller_workspace_id
        self._scan_workspace_id = scan_workspace_id
        self._scan = scan
        self._domain = domain
        self._findings = findings

    async def fetchrow(self, sql: str, *args: Any) -> dict[str, Any] | None:
        if "from public.workspace_members" in sql:
            return {
                "id": self._caller_workspace_id,
                "name": "Canary WS",
                "plan": "beta",
                "suspended_at": None,
                "role": "owner",
            }
        if "from public.scans s" in sql:
            if args[0] != self._scan["id"] or args[1] != self._scan_workspace_id:
                return None
            return {
                **self._scan,
                "parent_scan_id": None,
                "domain_name": self._domain["name"],
                "verification_status": self._domain["verification_status"],
                "verification_method": self._domain["verification_method"],
                "verified_at": self._domain["verified_at"],
                "consent_version": self._domain["consent_version"],
                "consent_at": self._domain["consent_at"],
            }
        return None

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        if "from public.scan_findings" in sql:
            return [
                {
                    **f,
                    "finding_id": f["id"],
                    "status_at_scan": f["status"],
                    "current_status": f["status"],
                    "first_seen_scan_id": self._scan["id"],
                    "last_seen_scan_id": self._scan["id"],
                    "verified_at": None,
                }
                for f in self._findings
            ]
        if "from public.scan_events" in sql:
            return [
                {
                    "phase": "recon",
                    "level": "warn",
                    "message": _canary_blob(),
                    "created_at": self._scan["created_at"],
                }
            ]
        return []


class _FakePool:
    def __init__(self, conn: _FakeConn) -> None:
        self._conn = conn

    @asynccontextmanager
    async def acquire(self) -> AsyncIterator[_FakeConn]:
        yield self._conn


@pytest.mark.asyncio
async def test_http_report_endpoints_never_leak_canaries_and_reject_cross_tenant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", UNIT_JWT_SECRET)
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.delenv("SUPABASE_JWKS_URL", raising=False)

    scan, domain = _canary_scan_and_domain()
    findings = _canary_findings()
    owner_ws = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    owner_user = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    other_user = "cccccccc-cccc-cccc-cccc-cccccccccccc"

    app = create_app()
    async with app.router.lifespan_context(app):
        app.state.pool = _FakePool(
            _FakeConn(
                caller_workspace_id=owner_ws,
                scan_workspace_id=owner_ws,
                scan=scan,
                domain=domain,
                findings=findings,
            )
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            owner_headers = {"Authorization": f"Bearer {make_token(owner_user, UNIT_JWT_SECRET)}"}
            sarif_res = await client.get(
                f"/api/v1/scans/{scan['id']}/report/sarif", headers=owner_headers
            )
            assert sarif_res.status_code == 200
            sarif_text = sarif_res.text
            for name, canary in CANARIES.items():
                assert canary not in sarif_text, f"canary {name} leaked over SARIF HTTP endpoint"

            pdf_res = await client.get(
                f"/api/v1/scans/{scan['id']}/report/pdf", headers=owner_headers
            )
            assert pdf_res.status_code == 200
            pdf_text = _extract_pdf_all_text_and_streams(pdf_res.content)
            for name, canary in CANARIES.items():
                assert canary not in pdf_text, f"canary {name} leaked over PDF HTTP endpoint"

            # Simulated user with different workspace must fail closed
            other_headers = {"Authorization": f"Bearer {make_token(other_user, UNIT_JWT_SECRET)}"}
            app.state.pool = _FakePool(
                _FakeConn(
                    caller_workspace_id="dddddddd-dddd-dddd-dddd-dddddddddddd",
                    scan_workspace_id=owner_ws,
                    scan=scan,
                    domain=domain,
                    findings=findings,
                )
            )
            assert (
                await client.get(
                    f"/api/v1/scans/{scan['id']}/report/pdf", headers=other_headers
                )
            ).status_code == 404
            assert (
                await client.get(
                    f"/api/v1/scans/{scan['id']}/report/sarif", headers=other_headers
                )
            ).status_code == 404
