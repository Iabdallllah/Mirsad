"""Pydantic v2 response/request schemas (plan.md §10).

Shared API types for web/mobile are generated from the OpenAPI document
(packages/shared), not hand-written twice (plan.md §6).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

EnvironmentLiteral = Literal["staging", "production"]
VerificationStatusLiteral = Literal["pending", "verified", "failed"]
VerificationMethodLiteral = Literal["dns_txt", "well_known_file"]
ScanModeLiteral = Literal["black_box", "grey_box"]
PolicyModeLiteral = Literal["safe", "deep"]
ScanTriggerLiteral = Literal["manual", "push", "deploy", "schedule", "reverify"]
ScanStatusLiteral = Literal[
    "queued",
    "running",
    "completed",
    "partial",
    "blocked",
    "unreachable",
    "failed",
    "cancelled",
]
SeverityLiteral = Literal["critical", "high", "medium", "low"]
ConfidenceLiteral = Literal["confirmed", "suspected"]
FindingStatusLiteral = Literal[
    "open",
    "patch_needs_review",
    "pr_open",
    "waiting_deploy",
    "verifying",
    "verified_fixed",
    "still_vulnerable",
    "false_positive",
    "wont_fix",
    "regression",
]
AuthConfigTypeLiteral = Literal["cookie", "bearer"]
DiffCategoryLiteral = Literal[
    "new",
    "persistent",
    "verified_fixed",
    "regression",
    "not_observed",
]


class UserOut(BaseModel):
    id: str
    email: str | None = None
    github_username: str | None = None
    avatar_url: str | None = None


class WorkspaceOut(BaseModel):
    id: str
    name: str
    plan: str
    role: str
    suspended_at: datetime | None = None


class UsageOut(BaseModel):
    domains_used: int
    domains_limit: int
    scans_used: int
    scans_per_month: int
    period_start: datetime
    period_end: datetime


class MeOut(BaseModel):
    user: UserOut
    workspace: WorkspaceOut
    usage: UsageOut


class HealthOut(BaseModel):
    status: str = "ok"
    app_env: str


class ReadyChecks(BaseModel):
    database: bool
    queue: bool


class ReadyOut(BaseModel):
    status: str
    checks: ReadyChecks
    worker: str = "not_deployed"


# ---------------------------------------------------------------------------
# Domains, Verification, Consent, Auth Config (plan.md §10.2, §10.3)
# ---------------------------------------------------------------------------
class VerificationChallengeOut(BaseModel):
    method: VerificationMethodLiteral
    record_name: str
    record_value: str
    file_url: str
    file_content: str


class DomainCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=320)
    environment: EnvironmentLiteral


class DomainUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    environment: EnvironmentLiteral | None = None
    next_scan_at: datetime | None = None


class DomainAuthConfigSummaryOut(BaseModel):
    configured: bool
    type: AuthConfigTypeLiteral | None = None
    updated_at: datetime | None = None


class DomainOut(BaseModel):
    id: str
    name: str
    environment: EnvironmentLiteral
    verification_status: VerificationStatusLiteral
    verified_at: datetime | None = None
    verification_method: VerificationMethodLiteral | None = None
    verification: VerificationChallengeOut | None = None
    consent_required: bool
    consent_recorded: bool
    consent_version: str | None = None
    consent_at: datetime | None = None
    next_scan_at: datetime | None = None
    auth_config: DomainAuthConfigSummaryOut | None = None
    created_at: datetime
    updated_at: datetime


class DomainListOut(BaseModel):
    items: list[DomainOut]


class VerificationAttemptOut(BaseModel):
    id: str
    method: VerificationMethodLiteral
    status: VerificationStatusLiteral
    checked_at: datetime | None = None
    failure_reason: str | None = None
    created_at: datetime


class VerificationDetailOut(BaseModel):
    domain_id: str
    domain_name: str
    verification_status: VerificationStatusLiteral
    verified_at: datetime | None = None
    verification_method: VerificationMethodLiteral | None = None
    dns_txt: VerificationChallengeOut
    well_known_file: VerificationChallengeOut
    attempts: list[VerificationAttemptOut]


class DomainVerifyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: VerificationMethodLiteral = "dns_txt"


class DomainVerifyOut(BaseModel):
    domain_id: str
    method: VerificationMethodLiteral
    verification_status: VerificationStatusLiteral
    verified: bool
    verified_at: datetime | None = None
    failure_reason: str | None = None
    checked_at: datetime


class DomainConsentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    accepted: bool
    consent_version: str = Field(min_length=1, max_length=64)


class DomainConsentOut(BaseModel):
    domain_id: str
    consent_recorded: bool
    consent_version: str
    consent_at: datetime


class DomainAuthConfigIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: AuthConfigTypeLiteral
    value: str = Field(min_length=1, max_length=8192)


# ---------------------------------------------------------------------------
# Scans, Quota, Events, Findings (plan.md §10.2, §10.3, §10.5)
# ---------------------------------------------------------------------------
class ScanQuotaOut(BaseModel):
    used: int
    limit: int
    period_end: datetime


class ScanCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    trigger: Literal["manual", "reverify"] = "manual"
    mode: ScanModeLiteral = "black_box"
    policy_mode: PolicyModeLiteral | None = None
    target_finding_id: str | None = None


class ScanCreateOut(BaseModel):
    scan_id: str
    domain_id: str
    status: ScanStatusLiteral
    mode: ScanModeLiteral
    policy_mode: PolicyModeLiteral
    environment: EnvironmentLiteral
    trigger: ScanTriggerLiteral
    parent_scan_id: str | None = None
    quota: ScanQuotaOut


class ScanRetestIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: ScanModeLiteral | None = None
    policy_mode: PolicyModeLiteral | None = None
    trigger: Literal["manual", "reverify"] | None = None
    target_finding_id: str | None = None


class ScanDiffBaselineOut(BaseModel):
    id: str
    status: ScanStatusLiteral
    trigger: ScanTriggerLiteral
    policy_mode: PolicyModeLiteral
    created_at: datetime
    finished_at: datetime | None = None


class ScanDiffSummaryOut(BaseModel):
    new_count: int
    persistent_count: int
    verified_fixed_count: int
    regression_count: int
    not_observed_count: int
    confirmed_new_count: int
    suspected_new_count: int


class ScanDiffItemOut(BaseModel):
    fingerprint: str
    finding_id: str | None = None
    category: DiffCategoryLiteral
    vuln_type: str
    severity: SeverityLiteral
    confidence: ConfidenceLiteral
    status: FindingStatusLiteral
    title: str
    endpoint_path: str | None = None
    http_method: str | None = None
    parameter: str | None = None
    owasp_category: str | None = None
    first_seen_scan_id: str | None = None
    last_seen_scan_id: str | None = None
    verified_at: datetime | None = None


class ScanDiffOut(BaseModel):
    scan_id: str
    domain_id: str
    scan_status: ScanStatusLiteral
    comparison_ready: bool
    has_baseline: bool
    baseline_scan: ScanDiffBaselineOut | None = None
    summary: ScanDiffSummaryOut
    new: list[ScanDiffItemOut]
    persistent: list[ScanDiffItemOut]
    verified_fixed: list[ScanDiffItemOut]
    regression: list[ScanDiffItemOut]
    not_observed: list[ScanDiffItemOut]
    honesty_note: str | None = None


class ScanOut(BaseModel):
    id: str
    domain_id: str
    mode: ScanModeLiteral
    policy_mode: PolicyModeLiteral
    environment: EnvironmentLiteral
    trigger: ScanTriggerLiteral
    status: ScanStatusLiteral
    started_at: datetime | None = None
    finished_at: datetime | None = None
    coverage: dict[str, Any] | None = None
    score_before: int | None = None
    score_after: int | None = None
    llm_tokens: int
    llm_calls: int
    cost_estimate_usd: float
    deterministic_ratio: float | None = None
    parent_scan_id: str | None = None
    target_finding_id: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    created_at: datetime
    updated_at: datetime


class ScanListOut(BaseModel):
    items: list[ScanOut]
    next_cursor: str | None = None


class ScanEventOut(BaseModel):
    id: str
    scan_id: str
    phase: str | None = None
    level: str
    message: str
    metadata: dict[str, Any] | None = None
    created_at: datetime


class ScanEventListOut(BaseModel):
    items: list[ScanEventOut]
    next_cursor: str | None = None


class FindingOut(BaseModel):
    id: str
    domain_id: str
    first_seen_scan_id: str | None = None
    last_seen_scan_id: str | None = None
    fingerprint: str
    vuln_type: str
    severity: SeverityLiteral
    confidence: ConfidenceLiteral
    status: FindingStatusLiteral
    endpoint_path: str | None = None
    http_method: str | None = None
    parameter: str | None = None
    title: str
    description: str | None = None
    impact: str | None = None
    owasp_category: str | None = None
    evidence: dict[str, Any] | None = None
    verified_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class FindingListOut(BaseModel):
    items: list[FindingOut]
    next_cursor: str | None = None


class FindingUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["open", "false_positive", "wont_fix"]
