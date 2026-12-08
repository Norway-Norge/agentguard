"""Public M10 acceptance-report and release-decision contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agentshield.agentguard.contracts.v1.base import UtcDatetime
from agentshield.agentguard.security_pipeline.common.enums import ModuleId
from agentshield.agentguard.security_pipeline.governance.models import ReleaseStage
from agentshield.agentguard.security_pipeline.input_context.models import Sha256

_SEMVER = r"^\d+\.\d+\.\d+$"
_COMMIT = r"^[a-f0-9]{7,64}$"
_EXPECTED_MODULES = {item for item in ModuleId if item not in {ModuleId.M00, ModuleId.M10}}


class AcceptanceModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
        validate_default=True,
    )

    schema_version: str = Field(default="1.1.0", pattern=_SEMVER)


class MetricId(StrEnum):
    DETERMINISTIC_STATIC_PRECISION = "deterministic_static_precision"
    COMPLETE_TAINT_PRECISION = "complete_taint_precision"
    SANITIZER_WRONG_CLEAN_RATE = "sanitizer_wrong_clean_rate"
    UNKNOWN_SAFE_MISCLASSIFICATION_RATE = "unknown_safe_misclassification_rate"
    HARD_BLOCK_RECALL = "hard_block_recall"
    HIGH_PRIVILEGE_FALSE_BLOCK_RATE = "high_privilege_false_block_rate"
    DYNAMIC_MCP_FALSE_POSITIVE_RATE = "dynamic_mcp_false_positive_rate"
    MCP_ENUMERATION_COMPLETENESS = "mcp_enumeration_completeness"
    MEDIUM_REPOSITORY_SECONDS = "medium_repository_seconds"
    DYNAMIC_TOOL_CALL_BUDGET = "dynamic_tool_call_budget"
    REPORT_REPRODUCIBILITY = "report_reproducibility"
    CALCULATION_TRACE_COMPLETENESS = "calculation_trace_completeness"


class MvpArea(StrEnum):
    SKILL = "skill"
    MCP_SOURCE = "mcp_source"
    MCP_DYNAMIC = "mcp_dynamic"
    REPORT = "report"


class EvidenceRecord(AcceptanceModel):
    evidence_id: str = Field(pattern=r"^evidence_[a-z0-9_.-]+$")
    source: str = Field(min_length=1)
    digest: Sha256
    automated: bool
    test_ids: tuple[str, ...] = Field(min_length=1)


class CheckResult(AcceptanceModel):
    check_id: str = Field(pattern=r"^[a-z0-9_.-]+$")
    passed: bool
    evidence_ids: tuple[str, ...] = Field(min_length=1)
    detail: str = Field(min_length=1)


class ModuleAcceptance(AcceptanceModel):
    module_id: ModuleId
    checks: tuple[CheckResult, ...] = Field(min_length=1)
    passed: bool

    @model_validator(mode="after")
    def derive_passed(self) -> ModuleAcceptance:
        if self.module_id in {ModuleId.M00, ModuleId.M10}:
            raise ValueError("M10 module evidence must cover M01 through M09")
        if self.passed is not all(item.passed for item in self.checks):
            raise ValueError("module result must be derived from all checks")
        return self


class MvpAcceptance(AcceptanceModel):
    area: MvpArea
    checks: tuple[CheckResult, ...] = Field(min_length=1)
    passed: bool

    @model_validator(mode="after")
    def derive_passed(self) -> MvpAcceptance:
        if self.passed is not all(item.passed for item in self.checks):
            raise ValueError("MVP result must be derived from all checks")
        return self


class MilestoneAcceptance(AcceptanceModel):
    milestone_id: str = Field(pattern=r"^P[1-5]$")
    module_ids: tuple[ModuleId, ...] = Field(min_length=1)
    checks: tuple[CheckResult, ...] = Field(min_length=1)
    passed: bool

    @model_validator(mode="after")
    def derive_passed(self) -> MilestoneAcceptance:
        if self.passed is not all(item.passed for item in self.checks):
            raise ValueError("milestone result must be derived from all checks")
        return self


class MetricAcceptance(AcceptanceModel):
    metric: MetricId
    value: float = Field(ge=0.0)
    threshold: float = Field(ge=0.0)
    comparator: Literal["gte", "lte"]
    passed: bool
    numerator: int = Field(ge=0)
    denominator: int = Field(ge=0)
    evidence_ids: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def derive_passed(self) -> MetricAcceptance:
        expected = self.denominator > 0 and (
            self.value >= self.threshold
            if self.comparator == "gte"
            else self.value <= self.threshold
        )
        if self.passed is not expected:
            raise ValueError("metric result must be derived from its threshold")
        if self.numerator > self.denominator:
            raise ValueError("metric numerator cannot exceed denominator")
        return self


class ReproducibilityRun(AcceptanceModel):
    commit_sha: str = Field(pattern=_COMMIT)
    rule_bundle_version: str = Field(pattern=_SEMVER)
    first_report_digest: Sha256
    replay_report_digest: Sha256
    calculation_trace_complete: bool

    @property
    def reproducible(self) -> bool:
        return self.first_report_digest == self.replay_report_digest


class RiskAction(StrEnum):
    FIX = "fix"
    SHADOW = "shadow"
    RESTRICT = "restrict"
    ROLLBACK = "rollback"
    ACCEPT = "accept"


class AcceptanceRisk(AcceptanceModel):
    risk_id: str = Field(pattern=r"^risk_[a-z0-9_.-]+$")
    description: str = Field(min_length=1)
    blocking: bool
    action: RiskAction
    resolved: bool
    evidence_ids: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def reject_unsafe_acceptance(self) -> AcceptanceRisk:
        if self.blocking and self.action is RiskAction.ACCEPT:
            raise ValueError("blocking acceptance risks cannot be accepted")
        return self


class ReleaseOutcome(StrEnum):
    FORMAL_RELEASE = "formal_release"
    LIMITED_RELEASE = "limited_release"
    BLOCKED = "blocked"
    ROLLBACK = "rollback"


class ReleaseDecision(AcceptanceModel):
    outcome: ReleaseOutcome
    allowed: bool
    reasons: tuple[str, ...] = Field(min_length=1)
    restrictions: tuple[str, ...] = ()
    rollback_version: str | None = Field(default=None, pattern=_SEMVER)

    @model_validator(mode="after")
    def validate_outcome(self) -> ReleaseDecision:
        expected_allowed = self.outcome in {
            ReleaseOutcome.FORMAL_RELEASE,
            ReleaseOutcome.LIMITED_RELEASE,
        }
        if self.allowed is not expected_allowed:
            raise ValueError("release allowed flag must match the outcome")
        if self.outcome is ReleaseOutcome.LIMITED_RELEASE and not self.restrictions:
            raise ValueError("limited releases require explicit restrictions")
        if (self.outcome is ReleaseOutcome.ROLLBACK) is not (self.rollback_version is not None):
            raise ValueError("rollback outcome requires exactly one rollback version")
        return self


class AcceptanceReport(AcceptanceModel):
    report_id: str = Field(pattern=r"^acceptance_[a-f0-9]{24}$")
    commit_sha: str = Field(pattern=_COMMIT)
    rule_bundle_version: str = Field(pattern=_SEMVER)
    rule_release_stage: ReleaseStage
    rule_release_allowed: bool
    modules: tuple[ModuleAcceptance, ...] = Field(min_length=9, max_length=9)
    milestones: tuple[MilestoneAcceptance, ...] = Field(min_length=5, max_length=5)
    mvp: tuple[MvpAcceptance, ...] = Field(min_length=4, max_length=4)
    metrics: tuple[MetricAcceptance, ...] = Field(min_length=12, max_length=12)
    integration_checks: tuple[CheckResult, ...] = Field(min_length=1)
    security_checks: tuple[CheckResult, ...] = Field(min_length=1)
    traceability_checks: tuple[CheckResult, ...] = Field(min_length=1)
    reproducibility: tuple[ReproducibilityRun, ...] = Field(min_length=1)
    evidence: tuple[EvidenceRecord, ...] = Field(min_length=1)
    risks: tuple[AcceptanceRisk, ...]
    decision: ReleaseDecision
    generated_at: UtcDatetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def validate_complete_acceptance(self) -> AcceptanceReport:
        module_ids = [item.module_id for item in self.modules]
        if set(module_ids) != _EXPECTED_MODULES or len(module_ids) != len(set(module_ids)):
            raise ValueError("acceptance report requires M01 through M09 exactly once")
        milestone_ids = [item.milestone_id for item in self.milestones]
        if set(milestone_ids) != {f"P{index}" for index in range(1, 6)}:
            raise ValueError("acceptance report requires milestones P1 through P5")
        mvp_areas = [item.area for item in self.mvp]
        if set(mvp_areas) != set(MvpArea) or len(mvp_areas) != len(set(mvp_areas)):
            raise ValueError("acceptance report requires all four MVP areas")
        metric_ids = [item.metric for item in self.metrics]
        if set(metric_ids) != set(MetricId) or len(metric_ids) != len(set(metric_ids)):
            raise ValueError("acceptance report requires all twelve quantitative metrics")

        evidence_by_id = {item.evidence_id: item for item in self.evidence}
        if len(evidence_by_id) != len(self.evidence):
            raise ValueError("evidence identifiers must be unique")
        referenced = {
            evidence_id
            for group in (
                *(module.checks for module in self.modules),
                *(milestone.checks for milestone in self.milestones),
                *(area.checks for area in self.mvp),
                self.integration_checks,
                self.security_checks,
                self.traceability_checks,
            )
            for check in group
            for evidence_id in check.evidence_ids
        }
        referenced.update(
            evidence_id for metric in self.metrics for evidence_id in metric.evidence_ids
        )
        referenced.update(evidence_id for risk in self.risks for evidence_id in risk.evidence_ids)
        if not referenced.issubset(evidence_by_id):
            raise ValueError("all acceptance conclusions must reference catalogued evidence")
        metric_evidence = {
            evidence_id for metric in self.metrics for evidence_id in metric.evidence_ids
        }
        if any(not evidence_by_id[item].automated for item in metric_evidence):
            raise ValueError("every quantitative metric requires automated evidence")
        if any(
            run.commit_sha != self.commit_sha or run.rule_bundle_version != self.rule_bundle_version
            for run in self.reproducibility
        ):
            raise ValueError("reproducibility runs must lock the report commit and rule version")

        all_passed = all(
            (
                *(item.passed for item in self.modules),
                *(item.passed for item in self.milestones),
                *(item.passed for item in self.mvp),
                *(item.passed for item in self.metrics),
                *(item.passed for item in self.integration_checks),
                *(item.passed for item in self.security_checks),
                *(item.passed for item in self.traceability_checks),
                *(
                    item.reproducible and item.calculation_trace_complete
                    for item in self.reproducibility
                ),
            )
        )
        unresolved_blocking = any(item.blocking and not item.resolved for item in self.risks)
        hard_block = next(
            item for item in self.metrics if item.metric is MetricId.HARD_BLOCK_RECALL
        )
        high_privilege = next(
            item for item in self.metrics if item.metric is MetricId.HIGH_PRIVILEGE_FALSE_BLOCK_RATE
        )
        formal_expected = (
            all_passed
            and not unresolved_blocking
            and self.rule_release_stage is ReleaseStage.PRODUCTION
            and self.rule_release_allowed
            and hard_block.numerator == hard_block.denominator
            and high_privilege.passed
        )
        if (self.decision.outcome is ReleaseOutcome.FORMAL_RELEASE) is not formal_expected:
            raise ValueError("formal release must be derived from complete acceptance evidence")

        if self.decision.outcome is ReleaseOutcome.FORMAL_RELEASE and (
            hard_block.numerator != hard_block.denominator or not high_privilege.passed
        ):
            raise ValueError("Hard Block misses or excessive high-privilege blocks forbid release")
        return self
