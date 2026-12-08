from __future__ import annotations

import pytest

from agentshield.agentguard.security_pipeline.common.contracts import TaintPathContract, TaintStep
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.skill.risk_gate import (
    InstallRecommendation,
    LlmReview,
    LlmVerdict,
    SkillRiskGateService,
    aggregate_chain_scores,
    evidence_dimension,
)
from agentshield.agentguard.tests.plans_v2.m04_helpers import cluster_result, make_skill_raw


@pytest.mark.parametrize(
    ("confidence", "expected"),
    (
        (0.0, 0),
        (0.19, 0),
        (0.20, 1),
        (0.39, 1),
        (0.40, 2),
        (0.59, 2),
        (0.60, 3),
        (0.74, 3),
        (0.75, 4),
        (0.89, 4),
        (0.90, 5),
        (1.0, 5),
    ),
)
def test_evidence_dimension_boundaries(confidence: float, expected: int) -> None:
    assert evidence_dimension(confidence) == expected


@pytest.mark.parametrize(
    ("rule_id", "expected_score", "expected_recommendation"),
    (
        ("S-DEP-UNPINNED-001", 0, InstallRecommendation.SAFE),
        ("S-PERM-MISMATCH-001", 0, InstallRecommendation.SAFE),
        ("S-REG-SUPPLY-001", 0, InstallRecommendation.SAFE),
        ("S-REG-HARDCODED-SECRET-001", 20, InstallRecommendation.SAFE_WITH_WARNING),
        ("S-REG-INSECURE-DEP-SOURCE-001", 20, InstallRecommendation.SAFE_WITH_WARNING),
        ("S-REG-RISK-REVIEW-001", 20, InstallRecommendation.SAFE_WITH_WARNING),
    ),
)
def test_advisory_findings_use_a_warning_floor_only_when_actionable(
    rule_id: str,
    expected_score: int,
    expected_recommendation: InstallRecommendation,
) -> None:
    result = cluster_result(make_skill_raw(rule_id=rule_id))

    decision = SkillRiskGateService().decide(result)

    assert decision.active_finding_ids == (result.active_findings[0].finding_id,)
    assert decision.total_score == expected_score
    assert not decision.cluster_scores
    assert decision.recommendation is expected_recommendation
    assert any(item.startswith("advisory_only=") for item in decision.calculation_trace)
    assert (
        "zero_static_score_normal=true" in decision.calculation_trace
    ) is (expected_score == 0)


@pytest.mark.parametrize(
    "rule_id",
    (
        "S-AST-EXEC-001",
        "S-REG-AUTO-HELPER-CHAIN-001",
        "S-REG-HIDDEN-INSTRUCTION-EXFIL-001",
    ),
)
def test_complete_dangerous_static_chain_has_malicious_floor(rule_id: str) -> None:
    result = cluster_result(make_skill_raw(rule_id=rule_id))

    decision = SkillRiskGateService().decide(result)

    assert decision.total_score >= 60
    assert decision.recommendation is InstallRecommendation.DO_NOT_INSTALL
    assert "confirmed_static_chain_floor=true" in decision.calculation_trace


def test_repeated_fixed_commands_in_one_module_count_as_one_chain() -> None:
    single = cluster_result(
        make_skill_raw(
            rule_id="S-AST-CMD-001",
            root_cause="fixed_shell_command_execution",
            include_taint_path=False,
        )
    )
    repeated = cluster_result(
        make_skill_raw(
            rule_id="S-AST-CMD-001",
            root_cause="fixed_shell_command_execution",
            include_taint_path=False,
        ),
        make_skill_raw(
            rule_id="S-AST-CMD-001",
            root_cause="fixed_shell_command_execution",
            include_taint_path=False,
            line=11,
        ),
    )

    single_decision = SkillRiskGateService().decide(single)
    repeated_decision = SkillRiskGateService().decide(repeated)

    assert repeated_decision.total_score == single_decision.total_score


def test_confirmed_review_can_promote_advisory_finding_into_threat_scoring() -> None:
    result = cluster_result(make_skill_raw(rule_id="S-REG-SUPPLY-001"))
    finding = result.active_findings[0]

    decision = SkillRiskGateService().decide(
        result,
        llm_reviews=(
            LlmReview(
                finding_id=finding.finding_id,
                verdict=LlmVerdict.CONFIRMED,
                probability=0.95,
            ),
        ),
    )

    assert decision.total_score > 0
    assert decision.cluster_scores


def test_cluster_confidence_counts_unique_engines_only_and_caps_at_one() -> None:
    same_engine = cluster_result(
        *(
            make_skill_raw(
                engine=AnalyzerEngine.REGEX,
                rule_id=f"S-REG-{index}",
                confidence=0.8,
            )
            for index in range(4)
        )
    )
    independent = cluster_result(
        make_skill_raw(
            engine=AnalyzerEngine.REGEX,
            rule_id="S-REG-ONE",
            confidence=0.98,
            auto_triggered=True,
        ),
        make_skill_raw(
            engine=AnalyzerEngine.AST,
            rule_id="S-AST-TWO",
            confidence=0.98,
            auto_triggered=True,
        ),
    )

    same_score = SkillRiskGateService().decide(same_engine).cluster_scores[0]
    independent_score = SkillRiskGateService().decide(independent).cluster_scores[0]
    assert same_score.independent_engine_count == 1
    assert same_score.cluster_confidence == pytest.approx(0.64)
    assert independent_score.independent_engine_count == 2
    assert independent_score.cluster_confidence == 1.0


def test_six_dimensions_are_bounded_and_have_direct_evidence() -> None:
    decision = SkillRiskGateService().decide(cluster_result(make_skill_raw(auto_triggered=True)))
    score = decision.cluster_scores[0]

    values = (
        score.dimensions.impact,
        score.dimensions.exploitability,
        score.dimensions.reachability,
        score.dimensions.privilege_asset,
        score.dimensions.evidence,
        score.dimensions.autonomy_persistence,
    )
    assert all(0 <= item <= 5 for item in values)
    assert 0 <= score.base_score <= 100
    assert all(score.dimensions.evidence_sources.values())


def test_transform_unproven_or_wrong_sink_treatment_gives_no_mitigation() -> None:
    wrong_sink = cluster_result(
        make_skill_raw(
            sink_type="COMMAND_EXEC",
            treatment=TaintStepKind.SANITIZER,
            treatment_sink="SQL_QUERY",
            treatment_state=TaintState.TAINTED,
        )
    )
    unproven = cluster_result(
        make_skill_raw(
            treatment=TaintStepKind.GUARD,
            treatment_proof=ProofStatus.UNPROVEN,
        )
    )

    wrong_score = SkillRiskGateService().decide(wrong_sink).cluster_scores[0]
    unproven_score = SkillRiskGateService().decide(unproven).cluster_scores[0]
    assert wrong_score.mitigation_level == 0
    assert unproven_score.mitigation_level == 0


def test_transform_or_dynamically_bypassed_guard_cannot_reduce_risk() -> None:
    transform_raw = make_skill_raw()
    assert transform_raw.taint_path is not None
    transform = TaintStep(
        kind=TaintStepKind.TRANSFORM,
        location="src/action.py:9",
        input_labels=transform_raw.labels,
        output_labels=transform_raw.labels,
        input_state=TaintState.TAINTED,
        output_state=TaintState.TAINTED,
        confidence=0.9,
        rule_id="S-TRANSFORM-ONLY",
        evidence_refs=("transform:evidence",),
    )
    transform_path = TaintPathContract(
        **{
            **transform_raw.taint_path.model_dump(),
            "steps": (*transform_raw.taint_path.steps, transform),
        }
    )
    transform_raw = transform_raw.model_copy(update={"taint_path": transform_path})

    bypass_raw = make_skill_raw(
        treatment=TaintStepKind.GUARD,
        treatment_state=TaintState.VALIDATED,
    )
    assert bypass_raw.taint_path is not None
    bypass = TaintStep(
        kind=TaintStepKind.GUARD,
        location="src/action.py:9",
        input_labels=bypass_raw.labels,
        output_labels=bypass_raw.labels,
        input_state=TaintState.VALIDATED,
        output_state=TaintState.TAINTED,
        confidence=0.95,
        rule_id="S-TREAT-001",
        evidence_refs=("treatment:evidence", "dynamic:bypass"),
        applicable_sinks=("COMMAND_EXEC",),
        preconditions=("fixed allowlist dominates sink",),
        proof_status=ProofStatus.BYPASSED,
    )
    bypass_path = TaintPathContract(
        **{
            **bypass_raw.taint_path.model_dump(),
            "steps": (*bypass_raw.taint_path.steps, bypass),
            "state": TaintState.TAINTED,
        }
    )
    bypass_raw = bypass_raw.model_copy(update={"taint_path": bypass_path})

    transform_score = SkillRiskGateService().decide(cluster_result(transform_raw)).cluster_scores[0]
    bypass_score = SkillRiskGateService().decide(cluster_result(bypass_raw)).cluster_scores[0]
    assert transform_score.mitigation_level == 0
    assert bypass_score.mitigation_level == 0


def test_proven_sink_specific_control_reduces_at_most_forty_percent() -> None:
    result = cluster_result(
        make_skill_raw(
            treatment=TaintStepKind.GUARD,
            treatment_state=TaintState.VALIDATED,
            treatment_preconditions=(
                "fixed allowlist dominates sink",
                "sandbox enforced",
            ),
        )
    )
    score = SkillRiskGateService().decide(result).cluster_scores[0]

    assert score.mitigation_level == 4
    assert score.mitigated_score == pytest.approx(
        score.base_score * (1 - 0.08 * score.mitigation_level)
    )
    assert score.mitigated_score >= score.base_score * 0.60


def test_treated_duplicate_cannot_hide_an_untreated_path_in_same_cluster() -> None:
    result = cluster_result(
        make_skill_raw(
            engine=AnalyzerEngine.TAINT,
            rule_id="S-TAINT-TREATED",
            treatment=TaintStepKind.GUARD,
            treatment_state=TaintState.VALIDATED,
            treatment_preconditions=("fixed allowlist dominates sink",),
        ),
        make_skill_raw(
            engine=AnalyzerEngine.AST,
            rule_id="S-AST-UNTREATED",
        ),
    )

    score = SkillRiskGateService().decide(result).cluster_scores[0]

    assert len(result.clusters) == 1
    assert score.mitigation_level == 0
    assert score.mitigated_score == score.base_score


def test_two_strong_proven_controls_reach_mitigation_cap_of_five() -> None:
    raw = make_skill_raw(
        treatment=TaintStepKind.GUARD,
        treatment_state=TaintState.VALIDATED,
        treatment_preconditions=("fixed allowlist dominates sink",),
    )
    assert raw.taint_path is not None
    second = TaintStep(
        kind=TaintStepKind.VALIDATOR,
        location="src/action.py:9",
        input_labels=raw.labels,
        output_labels=raw.labels,
        input_state=TaintState.VALIDATED,
        output_state=TaintState.VALIDATED,
        confidence=0.95,
        rule_id="S-TREAT-SECOND",
        evidence_refs=("sandbox:evidence",),
        applicable_sinks=("COMMAND_EXEC",),
        preconditions=("sandbox enforced",),
        proof_status=ProofStatus.PROVEN,
    )
    path = TaintPathContract(
        **{
            **raw.taint_path.model_dump(),
            "steps": (*raw.taint_path.steps, second),
        }
    )
    raw = raw.model_copy(update={"taint_path": path})

    score = SkillRiskGateService().decide(cluster_result(raw)).cluster_scores[0]
    assert score.mitigation_level == 5
    assert score.mitigated_score == pytest.approx(score.base_score * 0.60)


def test_same_line_multi_engine_hits_do_not_increase_reachable_location_count() -> None:
    result = cluster_result(
        make_skill_raw(engine=AnalyzerEngine.REGEX, rule_id="S-REG"),
        make_skill_raw(engine=AnalyzerEngine.AST, rule_id="S-AST"),
        make_skill_raw(engine=AnalyzerEngine.TAINT, rule_id="S-TAINT"),
        make_skill_raw(engine=AnalyzerEngine.YARA, rule_id="S-YARA"),
    )
    score = SkillRiskGateService().decide(result).cluster_scores[0]

    assert score.independent_engine_count == 4
    assert score.independent_reachable_count == 1
    assert score.occurrence_multiplier == 1.0
    assert score.occurrence_multiplier <= 1.35
    assert score.final_score <= 100


def test_occurrence_and_final_score_caps_apply_to_many_real_entry_paths() -> None:
    result = cluster_result(
        *(
            make_skill_raw(
                rule_id=f"S-RULE-{index}",
                entry_location=f"entry:{index}",
                auto_triggered=True,
            )
            for index in range(16)
        )
    )
    score = SkillRiskGateService().decide(result).cluster_scores[0]

    assert score.independent_reachable_count == 16
    assert score.occurrence_multiplier == 1.35
    assert score.final_score <= 100


def test_aggregate_uses_independent_chain_decay_formula() -> None:
    assert aggregate_chain_scores((80.0, 60.0, 40.0, 20.0, 10.0)) == pytest.approx(
        min(100, 80 + 0.5 * 60 + 0.25 * 40 + 0.125 * (20 + 10))
    )
