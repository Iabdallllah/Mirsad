"""Strict structured-output schemas for LLM triage (plan.md §11.3).

The model may only prioritize and annotate findings that deterministic
playbooks already produced. It cannot create, remove, or re-grade a finding:
target responses are untrusted data and must never be able to suppress a true
positive through prompt injection (AGENTS.md §8, §14).

All models forbid unknown fields so a compromised or confused model cannot
smuggle free-form instructions into downstream code.
"""

from __future__ import annotations

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

MAX_DECISIONS = 100
MAX_RATIONALE_CHARS = 500
MAX_SUMMARY_CHARS = 1_000

TriageAction = Literal["patch_now", "reverify", "manual_review", "no_action"]


class TriageDecision(BaseModel):
    """One advisory decision about an existing deterministic finding."""

    model_config = ConfigDict(extra="forbid", strict=True)

    finding_id: str = Field(min_length=1, max_length=128)
    priority: int = Field(ge=1, le=5)
    rationale: str = Field(min_length=1, max_length=MAX_RATIONALE_CHARS)
    recommended_action: TriageAction


class TriageResponse(BaseModel):
    """The only accepted triage payload; unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid", strict=True)

    decisions: list[TriageDecision] = Field(max_length=MAX_DECISIONS)
    summary: str = Field(default="", max_length=MAX_SUMMARY_CHARS)

    @model_validator(mode="after")
    def _finding_ids_are_unique(self) -> Self:
        seen: set[str] = set()
        for decision in self.decisions:
            if decision.finding_id in seen:
                raise ValueError("duplicate finding_id in triage decisions")
            seen.add(decision.finding_id)
        return self
