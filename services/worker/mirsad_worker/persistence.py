"""Sanitized findings and CoverageReceipt persistence (AGENTS.md §7, plan.md §8.3)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import asyncpg

from .agents.red import RedAgentResult
from .coverage import CoverageReceipt
from .findings import Finding
from .sanitizer import cap_evidence_document, sanitize_data, sanitize_text

MAX_DB_EVIDENCE_BYTES = 45_000


class LeaseLostError(RuntimeError):
    """Raised when a job lease was lost or cancelled before completion."""


@dataclass(frozen=True)
class PreparedFinding:
    fingerprint: str
    vuln_type: str
    severity: str
    confidence: str
    endpoint_path: str
    http_method: str
    parameter: str
    title: str
    description: str
    impact: str
    owasp_category: str
    evidence_json: str


def prepare_sanitized_finding(finding: Finding) -> PreparedFinding:
    """Re-sanitize and size-cap every finding field before SQL persistence."""

    sanitized_evidence = sanitize_data(finding.evidence)
    if not isinstance(sanitized_evidence, dict):
        sanitized_evidence = {}
    capped = cap_evidence_document(sanitized_evidence, max_chars=MAX_DB_EVIDENCE_BYTES)
    # Postgres jsonb::text can expand whitespace slightly compared to compact JSON.
    # Re-cap conservatively if UTF-8 byte length approaches the 51,200 byte limit.
    evidence_json = json.dumps(capped, ensure_ascii=False, sort_keys=True)
    if len(evidence_json.encode("utf-8")) > MAX_DB_EVIDENCE_BYTES:
        capped = cap_evidence_document(capped, max_chars=32_000)
        evidence_json = json.dumps(capped, ensure_ascii=False, sort_keys=True)

    return PreparedFinding(
        fingerprint=finding.fingerprint,
        vuln_type=finding.vuln_type.value,
        severity=finding.severity.value,
        confidence=finding.confidence.value,
        endpoint_path=sanitize_text(finding.endpoint_path),
        http_method=finding.http_method.upper(),
        parameter=sanitize_text(finding.parameter),
        title=sanitize_text(finding.title)[:500],
        description=sanitize_text(finding.description),
        impact=sanitize_text(finding.impact),
        owasp_category=sanitize_text(finding.owasp_category)[:128],
        evidence_json=evidence_json,
    )


def prepare_sanitized_coverage(receipt: CoverageReceipt) -> dict[str, Any]:
    """Return a sanitized dict representation of ``CoverageReceipt``."""

    sanitized = sanitize_data(receipt.to_dict())
    if not isinstance(sanitized, dict):
        return {}
    return sanitized


def derive_scan_status(receipt: CoverageReceipt) -> str:
    if not receipt.reachable and receipt.endpoints_scanned == 0:
        return "unreachable"
    if receipt.capped:
        return "partial"
    return "completed"


def compute_deterministic_ratio(result: RedAgentResult) -> float:
    requests_used = max(int(result.coverage.requests_used), 0)
    llm_calls = max(int(result.llm_telemetry.calls), 0)
    total = requests_used + llm_calls
    if total == 0:
        return 1.0
    return round(requests_used / total, 4)


def prepare_sanitized_events(result: RedAgentResult) -> list[tuple[str, str, str, dict[str, Any]]]:
    """Build sanitized ``scan_events`` tuples ``(phase, level, message, metadata)``."""

    events: list[tuple[str, str, str, dict[str, Any]]] = []
    for checkpoint in result.checkpoints:
        level = "warn" if checkpoint.status in {"capped", "degraded"} else "info"
        detail = sanitize_text(checkpoint.detail)
        message = f"Phase {checkpoint.phase} {checkpoint.status}"
        if detail:
            message = f"{message}: {detail}"
        metadata = sanitize_data(checkpoint.to_dict())
        events.append(
            (
                checkpoint.phase,
                level,
                message[:500],
                metadata if isinstance(metadata, dict) else {},
            )
        )

    if result.llm_degraded:
        reason = sanitize_text(result.llm_degradation_reason or "degraded")
        events.append(
            (
                "llm_triage_and_prioritization",
                "warn",
                f"LLM triage degraded to deterministic-only mode ({reason})."[:500],
                {"llm_status": sanitize_text(result.llm_status)},
            )
        )

    final_status = derive_scan_status(result.coverage)
    events.append(
        (
            "completed",
            "warn" if final_status in {"partial", "unreachable"} else "info",
            (
                f"Scan {final_status}: {len(result.findings)} finding(s), "
                f"{result.coverage.endpoints_scanned}/{result.coverage.endpoints_discovered} "
                "endpoint(s) scanned."
            ),
            {
                "status": final_status,
                "findings_count": len(result.findings),
                "endpoints_scanned": result.coverage.endpoints_scanned,
                "endpoints_discovered": result.coverage.endpoints_discovered,
            },
        )
    )
    return events


async def persist_scan_result(
    conn: asyncpg.Connection,
    *,
    job_id: str,
    scan_id: str,
    workspace_id: str,
    domain_id: str,
    worker_id: str,
    attempts: int,
    result: RedAgentResult,
) -> str:
    """Persist findings, CoverageReceipt, scan telemetry, events, and audit record.

    Enforces lease fencing on ``(job_id, worker_id, attempts)`` inside a single
    transaction and refuses to overwrite a cancelled scan.
    """

    prepared_findings = [prepare_sanitized_finding(finding) for finding in result.findings]
    sanitized_coverage = prepare_sanitized_coverage(result.coverage)
    coverage_json = json.dumps(sanitized_coverage, ensure_ascii=False, sort_keys=True)
    final_status = derive_scan_status(result.coverage)
    deterministic_ratio = compute_deterministic_ratio(result)
    events = prepare_sanitized_events(result)

    async with conn.transaction():
        scan_row = await conn.fetchrow(
            """
            select status from public.scans
            where id = $1::uuid and workspace_id = $2::uuid
            for update
            """,
            scan_id,
            workspace_id,
        )
        if scan_row is None or str(scan_row["status"]) == "cancelled":
            raise LeaseLostError("Scan was cancelled or removed before persistence.")

        job_row = await conn.fetchrow(
            """
            update public.scan_jobs
            set status = 'completed',
                finished_at = now(),
                updated_at = now()
            where id = $1::uuid
              and workspace_id = $2::uuid
              and status = 'leased'
              and worker_id = $3
              and attempts = $4
            returning id
            """,
            job_id,
            workspace_id,
            worker_id,
            attempts,
        )
        if job_row is None:
            raise LeaseLostError("Worker lease was lost before persistence.")

        for item in prepared_findings:
            finding_row = await conn.fetchrow(
                """
                insert into public.findings (
                  workspace_id, domain_id, first_seen_scan_id, last_seen_scan_id,
                  fingerprint, vuln_type, severity, confidence, status,
                  endpoint_path, http_method, parameter, title, description,
                  impact, owasp_category, evidence
                )
                values (
                  $1::uuid, $2::uuid, $3::uuid, $3::uuid,
                  $4, $5, $6::public.severity, $7::public.confidence, 'open',
                  $8, $9, $10, $11, $12, $13, $14, $15::jsonb
                )
                on conflict (domain_id, fingerprint) do update set
                  last_seen_scan_id = excluded.last_seen_scan_id,
                  severity = excluded.severity,
                  confidence = excluded.confidence,
                  status = case
                    when public.findings.status = 'verified_fixed'
                      then 'regression'::public.finding_status
                    else public.findings.status
                  end,
                  endpoint_path = excluded.endpoint_path,
                  http_method = excluded.http_method,
                  parameter = excluded.parameter,
                  title = excluded.title,
                  description = excluded.description,
                  impact = excluded.impact,
                  owasp_category = excluded.owasp_category,
                  evidence = excluded.evidence,
                  updated_at = now()
                returning id, status
                """,
                workspace_id,
                domain_id,
                scan_id,
                item.fingerprint,
                item.vuln_type,
                item.severity,
                item.confidence,
                item.endpoint_path,
                item.http_method,
                item.parameter,
                item.title,
                item.description,
                item.impact,
                item.owasp_category,
                item.evidence_json,
            )
            assert finding_row is not None
            await conn.execute(
                """
                insert into public.scan_findings (
                  workspace_id, domain_id, scan_id, finding_id,
                  fingerprint, vuln_type, severity, confidence, finding_status,
                  endpoint_path, http_method, parameter, title, description,
                  impact, owasp_category, evidence
                )
                values (
                  $1::uuid, $2::uuid, $3::uuid, $4::uuid,
                  $5, $6, $7::public.severity, $8::public.confidence,
                  $9::public.finding_status,
                  $10, $11, $12, $13, $14, $15, $16, $17::jsonb
                )
                on conflict (scan_id, fingerprint) do update set
                  finding_id = excluded.finding_id,
                  vuln_type = excluded.vuln_type,
                  severity = excluded.severity,
                  confidence = excluded.confidence,
                  finding_status = excluded.finding_status,
                  endpoint_path = excluded.endpoint_path,
                  http_method = excluded.http_method,
                  parameter = excluded.parameter,
                  title = excluded.title,
                  description = excluded.description,
                  impact = excluded.impact,
                  owasp_category = excluded.owasp_category,
                  evidence = excluded.evidence
                """,
                workspace_id,
                domain_id,
                scan_id,
                str(finding_row["id"]),
                item.fingerprint,
                item.vuln_type,
                item.severity,
                item.confidence,
                str(finding_row["status"]),
                item.endpoint_path,
                item.http_method,
                item.parameter,
                item.title,
                item.description,
                item.impact,
                item.owasp_category,
                item.evidence_json,
            )

        await conn.execute(
            """
            update public.scans
            set status = $3::public.scan_status,
                finished_at = now(),
                coverage = $4::jsonb,
                llm_tokens = $5,
                llm_calls = $6,
                cost_estimate_usd = $7,
                deterministic_ratio = $8,
                updated_at = now()
            where id = $1::uuid and workspace_id = $2::uuid
            """,
            scan_id,
            workspace_id,
            final_status,
            coverage_json,
            int(result.llm_telemetry.total_tokens),
            int(result.llm_telemetry.calls),
            float(result.llm_telemetry.cost_usd),
            deterministic_ratio,
        )

        for phase, level, message, metadata in events:
            await conn.execute(
                """
                insert into public.scan_events (scan_id, phase, level, message, metadata)
                values ($1::uuid, $2, $3, $4, $5::jsonb)
                """,
                scan_id,
                phase,
                level,
                message,
                json.dumps(metadata, ensure_ascii=False, sort_keys=True),
            )

        audit_meta = sanitize_data(
            {
                "domain_id": domain_id,
                "status": final_status,
                "findings_count": len(prepared_findings),
                "endpoints_scanned": result.coverage.endpoints_scanned,
                "requests_used": result.coverage.requests_used,
                "llm_calls": result.llm_telemetry.calls,
                "llm_tokens": result.llm_telemetry.total_tokens,
            }
        )
        await conn.execute(
            """
            insert into public.audit_logs (
              workspace_id, action, resource_type, resource_id, metadata
            )
            values ($1::uuid, $2, 'scan', $3::uuid, $4::jsonb)
            """,
            workspace_id,
            f"scan.{final_status}",
            scan_id,
            json.dumps(audit_meta, ensure_ascii=False, sort_keys=True),
        )

    return final_status
