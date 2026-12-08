from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity, TaintLabel
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.skill.risk_gate import (
    BaselineEntry,
    ConfidenceCalculator,
    LlmReview,
    LlmVerdict,
    ScoringConfig,
    SkillRiskGateService,
)
from agentshield.agentguard.tests.plans_v2.m04_helpers import (
    TARGET_HASH,
    cluster_result,
    exact_baseline,
    make_skill_raw,
)

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def test_exact_baseline_runs_before_scoring_and_preserves_audit() -> None:
    result = cluster_result(
        make_skill_raw(
            severity=Severity.MEDIUM,
            labels=(TaintLabel.TENANT_DATA,),
            sink_type="FILE_WRITE",
            root_cause="reviewed_local_export",
        )
    )
    finding = result.active_findings[0]
    decision = SkillRiskGateService().decide(
        result,
        baseline_entries=(exact_baseline(finding, now=NOW),),
        now=NOW,
    )

    assert decision.active_finding_ids == ()
    assert decision.accepted_finding_ids == (finding.finding_id,)
    assert decision.total_score == 0
    assert decision.baseline_audit[0].checked_before_scoring
    assert decision.calculation_trace[0].startswith("Step1 baseline")


def test_changed_rule_version_target_or_expired_baseline_does_not_match() -> None:
    result = cluster_result(
        make_skill_raw(
            severity=Severity.MEDIUM,
            labels=(TaintLabel.TENANT_DATA,),
            sink_type="FILE_WRITE",
            root_cause="reviewed_local_export",
        )
    )
    finding = result.active_findings[0]
    valid = exact_baseline(finding, now=NOW)
    variants = (
        valid.model_copy(update={"rule_version": "skill-rules-2.0.0"}),
        valid.model_copy(update={"target_hash": "5" * 64}),
        valid.model_copy(update={"expires_at": NOW - timedelta(seconds=1)}),
    )

    for entry in variants:
        decision = SkillRiskGateService().decide(result, baseline_entries=(entry,), now=NOW)
        assert finding.finding_id in decision.active_finding_ids
        assert decision.accepted_finding_ids == ()


def test_high_baseline_requires_full_approval_contract() -> None:
    with pytest.raises(ValidationError, match="HIGH/CRITICAL"):
        BaselineEntry(
            baseline_id="incomplete",
            target_hash=TARGET_HASH,
            rule_id="RULE",
            rule_version="1",
            finding_fingerprint="finding",
            location_fingerprint="1" * 64,
            severity=Severity.HIGH,
            approved_at=NOW,
            expires_at=NOW + timedelta(days=1),
        )


def test_static_confidence_is_ci_times_ki_clamped_without_ai() -> None:
    result = cluster_result(make_skill_raw(confidence=0.8, severity=Severity.MEDIUM))
    finding = result.active_findings[0]
    record = ConfidenceCalculator(ScoringConfig()).calculate(
        finding, None, independent_engine_count=1
    )

    assert record.c_i == 0.8
    assert record.k_i == 0.8
    assert record.static_confidence == pytest.approx(0.64)
    assert record.final_confidence == record.static_confidence
    assert "a_i" not in record.model_dump()
    assert not any("a_i" in item for item in record.calculation_trace)


@pytest.mark.parametrize(
    ("raw", "expected"),
    (
        (make_skill_raw(auto_triggered=True), 1.0),
        (make_skill_raw(file_role="production_entry"), 0.9),
        (make_skill_raw(context_coefficient=0.8), 0.8),
        (make_skill_raw(file_role="test"), 0.5),
        (make_skill_raw(file_role="example"), 0.4),
        (
            make_skill_raw(
                file_role="documentation",
                context_coefficient=0.3,
            ),
            0.2,
        ),
        (
            make_skill_raw(
                reachable=ReachabilityStatus.UNREACHABLE,
                include_context_coefficient=False,
                entry_location=None,
            ),
            0.1,
        ),
    ),
)
def test_context_coefficient_uses_m04_table(raw: RawAnalyzerFinding, expected: float) -> None:
    finding = cluster_result(raw).active_findings[0]
    record = ConfidenceCalculator(ScoringConfig()).calculate(
        finding, None, independent_engine_count=1
    )
    assert record.k_i == expected


def test_llm_confirmation_and_denial_use_constrained_formulas() -> None:
    result = cluster_result(make_skill_raw(confidence=0.8, severity=Severity.HIGH))
    finding = result.active_findings[0]
    calculator = ConfidenceCalculator(ScoringConfig())
    confirmed = calculator.calculate(
        finding,
        LlmReview(
            finding_id=finding.finding_id,
            verdict=LlmVerdict.CONFIRMED,
            probability=0.5,
        ),
        independent_engine_count=1,
    )
    denied = calculator.calculate(
        finding,
        LlmReview(
            finding_id=finding.finding_id,
            verdict=LlmVerdict.DENIED,
            probability=1.0,
        ),
        independent_engine_count=1,
    )

    assert confirmed.final_confidence == pytest.approx(1 - (1 - 0.64) * (1 - 0.65 * 0.5))
    assert denied.final_confidence == pytest.approx(0.64 * 0.8)
    assert not denied.filtered


def test_llm_can_filter_only_low_medium_without_independent_support() -> None:
    single = cluster_result(
        make_skill_raw(
            severity=Severity.MEDIUM,
            labels=(TaintLabel.TENANT_DATA,),
            sink_type="FILE_WRITE",
            root_cause="ambiguous_local_behavior",
            include_taint_path=False,
        )
    )
    finding = single.active_findings[0]
    review = LlmReview(
        finding_id=finding.finding_id,
        verdict=LlmVerdict.DENIED,
        probability=0.7,
    )
    filtered = SkillRiskGateService().decide(single, llm_reviews=(review,))
    assert filtered.llm_filtered_finding_ids == (finding.finding_id,)

    supported = cluster_result(
        make_skill_raw(
            engine=AnalyzerEngine.REGEX,
            rule_id="S-REG-ONE",
            severity=Severity.MEDIUM,
            labels=(TaintLabel.TENANT_DATA,),
            sink_type="FILE_WRITE",
            root_cause="ambiguous_local_behavior",
        ),
        make_skill_raw(
            engine=AnalyzerEngine.AST,
            rule_id="S-AST-TWO",
            severity=Severity.MEDIUM,
            labels=(TaintLabel.TENANT_DATA,),
            sink_type="FILE_WRITE",
            root_cause="ambiguous_local_behavior",
        ),
    )
    supported_finding = supported.active_findings[0]
    decision = SkillRiskGateService().decide(
        supported,
        llm_reviews=(
            LlmReview(
                finding_id=supported_finding.finding_id,
                verdict=LlmVerdict.DENIED,
                probability=1.0,
            ),
        ),
    )
    assert supported_finding.finding_id not in decision.llm_filtered_finding_ids
