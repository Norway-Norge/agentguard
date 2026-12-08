from __future__ import annotations

import pytest

from agentshield.agentguard.security_pipeline.skill.risk_gate import (
    InstallRecommendation,
    RiskLevel,
    SkillRiskGateService,
    risk_and_recommendation,
)
from agentshield.agentguard.tests.plans_v2.m04_helpers import cluster_result, make_skill_raw


@pytest.mark.parametrize(
    ("score", "level", "recommendation"),
    (
        (0.0, RiskLevel.LOW, InstallRecommendation.SAFE),
        (19.999, RiskLevel.LOW, InstallRecommendation.SAFE),
        (20.0, RiskLevel.GUARDED, InstallRecommendation.SAFE_WITH_WARNING),
        (39.999, RiskLevel.GUARDED, InstallRecommendation.SAFE_WITH_WARNING),
        (40.0, RiskLevel.MEDIUM, InstallRecommendation.MANUAL_REVIEW),
        (59.999, RiskLevel.MEDIUM, InstallRecommendation.MANUAL_REVIEW),
        (60.0, RiskLevel.HIGH, InstallRecommendation.DO_NOT_INSTALL),
        (79.999, RiskLevel.HIGH, InstallRecommendation.DO_NOT_INSTALL),
        (80.0, RiskLevel.CRITICAL, InstallRecommendation.DO_NOT_INSTALL),
        (100.0, RiskLevel.CRITICAL, InstallRecommendation.DO_NOT_INSTALL),
    ),
)
def test_risk_level_threshold_boundaries(
    score: float,
    level: RiskLevel,
    recommendation: InstallRecommendation,
) -> None:
    assert risk_and_recommendation(score, hard_block=False) == (
        level,
        recommendation,
    )


def test_hard_block_overrides_low_score_recommendation() -> None:
    level, recommendation = risk_and_recommendation(5.0, hard_block=True)
    assert level is RiskLevel.LOW
    assert recommendation is InstallRecommendation.DO_NOT_INSTALL


def test_full_trace_exposes_every_required_formula_value() -> None:
    decision = SkillRiskGateService().decide(cluster_result(make_skill_raw(auto_triggered=True)))
    trace = "\n".join(decision.calculation_trace)

    for field in (
        "c_i=",
        "k_i=",
        "C_i^s=",
        "C_i=",
        "C_j^c=",
        "I=",
        "X=",
        "R=",
        "P=",
        "E=",
        "A=",
        "M_j=",
        "n_j=",
        "S_j=",
        "total_score=",
    ):
        assert field in trace


def test_same_input_and_config_produce_identical_decision() -> None:
    result = cluster_result(make_skill_raw(auto_triggered=True))
    service = SkillRiskGateService()

    first = service.decide(result)
    second = service.decide(result)

    assert first == second
    assert first.decision_id == second.decision_id


def test_repeated_findings_in_one_root_cause_do_not_create_extra_chain_scores() -> None:
    single = cluster_result(make_skill_raw(rule_id="S-RULE-ONE"))
    repeated = cluster_result(
        make_skill_raw(rule_id="S-RULE-ONE"),
        make_skill_raw(rule_id="S-RULE-TWO"),
        make_skill_raw(rule_id="S-RULE-THREE"),
    )

    single_decision = SkillRiskGateService().decide(single)
    repeated_decision = SkillRiskGateService().decide(repeated)
    assert len(single_decision.cluster_scores) == 1
    assert len(repeated_decision.cluster_scores) == 1
    assert single_decision.total_score == repeated_decision.total_score
