from __future__ import annotations

import json

from agentshield.agentguard.security_pipeline.skill.risk_gate import SkillRiskDecision, SkillRiskGateService
from agentshield.agentguard.tests.plans_v2.m04_helpers import cluster_result, make_skill_raw


def test_skill_risk_decision_schema_contains_all_public_gate_fields() -> None:
    properties = SkillRiskDecision.model_json_schema()["properties"]

    assert {
        "target_hash",
        "scoring_config_version",
        "active_finding_ids",
        "accepted_finding_ids",
        "finding_confidences",
        "cluster_scores",
        "total_score",
        "risk_level",
        "hard_block",
        "hard_block_reasons",
        "recommendation",
        "calculation_trace",
    }.issubset(properties)


def test_contract_and_trace_have_no_independent_analyzer_reliability_ai() -> None:
    schema = json.dumps(SkillRiskDecision.model_json_schema(), sort_keys=True)
    decision = SkillRiskGateService().decide(cluster_result(make_skill_raw()))
    payload = json.dumps(decision.model_dump(mode="json"), sort_keys=True)

    assert '"a_i"' not in schema
    assert "a_i=" not in payload
    assert "independent_engine_count" in payload


def test_decision_round_trip_preserves_complete_calculation_contract() -> None:
    decision = SkillRiskGateService().decide(cluster_result(make_skill_raw(auto_triggered=True)))

    restored = SkillRiskDecision.model_validate_json(decision.model_dump_json())
    assert restored == decision
    assert restored.finding_confidences
    assert restored.cluster_scores
    assert restored.calculation_trace
