from __future__ import annotations

from agentshield.agentguard.contracts.v1 import TaintLabel
from agentshield.agentguard.security_pipeline.common.enums import TaintState
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine, OracleStatus
from agentshield.agentguard.security_pipeline.mcp.risk_gate import McpRiskGateService
from agentshield.agentguard.tests.plans_v2.m07_helpers import make_mcp_raw, mcp_cluster_result


def test_static_and_dynamic_same_root_are_one_scoring_unit() -> None:
    result = mcp_cluster_result(
        make_mcp_raw(engine=AnalyzerEngine.TAINT, rule_id="STATIC"),
        make_mcp_raw(
            engine=AnalyzerEngine.DYNAMIC,
            rule_id="DYNAMIC",
            dynamic_oracle=OracleStatus.CONFIRMED,
            side_effect="process",
        ),
    )

    decision = McpRiskGateService().decide(result)

    assert len(result.clusters) == 1
    assert len(decision.aggregations) == 1
    assert decision.aggregations[0].scoring_units == 1
    assert len(decision.aggregations[0].static_finding_ids) == 1
    assert len(decision.aggregations[0].dynamic_finding_ids) == 1
    assert len(decision.cluster_scores) == 1


def test_confirmed_dynamic_evidence_increases_confidence_but_unconfirmed_does_not() -> None:
    unconfirmed = McpRiskGateService().decide(
        mcp_cluster_result(
            make_mcp_raw(
                engine=AnalyzerEngine.DYNAMIC,
                dynamic_oracle=OracleStatus.NOT_CONFIRMED,
            )
        )
    )
    confirmed = McpRiskGateService().decide(
        mcp_cluster_result(
            make_mcp_raw(
                engine=AnalyzerEngine.DYNAMIC,
                dynamic_oracle=OracleStatus.CONFIRMED,
                side_effect="process",
            )
        )
    )

    assert unconfirmed.finding_confidences[0].c_i == 0.40
    assert confirmed.finding_confidences[0].c_i == 0.99
    assert confirmed.cluster_scores[0].dimensions.evidence == 5
    assert confirmed.cluster_scores[0].cluster_confidence > (
        unconfirmed.cluster_scores[0].cluster_confidence
    )


def test_llm_confidence_cannot_override_structured_taint_or_dynamic_evidence() -> None:
    decision = McpRiskGateService().decide(
        mcp_cluster_result(
            make_mcp_raw(engine=AnalyzerEngine.LLM, rule_id="LLM"),
            make_mcp_raw(engine=AnalyzerEngine.TAINT, rule_id="TAINT"),
            make_mcp_raw(
                engine=AnalyzerEngine.DYNAMIC,
                rule_id="DYNAMIC",
                dynamic_oracle=OracleStatus.CONFIRMED,
            ),
        )
    )
    by_id = {finding.finding_id: finding for finding in decision.finding_confidences}
    source = {
        finding.finding_id: finding.engine
        for finding in mcp_cluster_result(
            make_mcp_raw(engine=AnalyzerEngine.LLM, rule_id="LLM"),
            make_mcp_raw(engine=AnalyzerEngine.TAINT, rule_id="TAINT"),
            make_mcp_raw(
                engine=AnalyzerEngine.DYNAMIC,
                rule_id="DYNAMIC",
                dynamic_oracle=OracleStatus.CONFIRMED,
            ),
        ).active_findings
    }

    llm = next(by_id[item] for item, engine in source.items() if engine is AnalyzerEngine.LLM)
    dynamic = next(
        by_id[item] for item, engine in source.items() if engine is AnalyzerEngine.DYNAMIC
    )
    assert llm.c_i == 0.65
    assert dynamic.c_i == 0.99
    assert not llm.filtered


def test_rug_pull_remains_an_independent_attack_chain() -> None:
    result = mcp_cluster_result(
        make_mcp_raw(root_cause="ordinary_schema_risk", rule_id="STATIC"),
        make_mcp_raw(
            engine=AnalyzerEngine.DYNAMIC,
            rule_id="DRIFT",
            root_cause="implementation_drift",
            dynamic_oracle=OracleStatus.CONFIRMED,
        ),
    )

    decision = McpRiskGateService().decide(result)

    assert len(decision.aggregations) == 2
    drift = next(item for item in decision.aggregations if item.implementation_drift)
    assert drift.pure_dynamic
    assert drift.cluster_id != next(
        item.cluster_id for item in decision.aggregations if not item.implementation_drift
    )


def test_unknown_dynamic_non_reproduction_never_becomes_sanitized() -> None:
    result = mcp_cluster_result(
        make_mcp_raw(
            engine=AnalyzerEngine.TAINT,
            state=TaintState.UNKNOWN,
            rule_id="STATIC-UNKNOWN",
        ),
        make_mcp_raw(
            engine=AnalyzerEngine.DYNAMIC,
            state=TaintState.UNKNOWN,
            rule_id="DYNAMIC-NOT-CONFIRMED",
            dynamic_oracle=OracleStatus.NOT_CONFIRMED,
        ),
    )

    decision = McpRiskGateService().decide(result)

    assert result.attack_paths[0].state is TaintState.UNKNOWN
    assert decision.cluster_scores[0].mitigation_level == 0


def test_partial_or_single_sink_treatment_does_not_hide_untreated_chain() -> None:
    result = mcp_cluster_result(
        make_mcp_raw(
            engine=AnalyzerEngine.TAINT,
            rule_id="TREATED",
            labels=(TaintLabel.USER_CONTROLLED, TaintLabel.SECRET),
            treatment_preconditions=("fixed allowlist dominates sink",),
        ),
        make_mcp_raw(
            engine=AnalyzerEngine.AST,
            rule_id="UNTREATED",
            labels=(TaintLabel.USER_CONTROLLED, TaintLabel.SECRET),
        ),
    )

    decision = McpRiskGateService().decide(result)

    assert len(decision.cluster_scores) == 1
    assert decision.cluster_scores[0].mitigation_level == 0


def test_repeated_findings_do_not_create_repeated_chain_scores() -> None:
    single = McpRiskGateService().decide(mcp_cluster_result(make_mcp_raw(rule_id="ONE")))
    repeated = McpRiskGateService().decide(
        mcp_cluster_result(
            make_mcp_raw(rule_id="ONE"),
            make_mcp_raw(rule_id="TWO"),
            make_mcp_raw(rule_id="THREE"),
        )
    )

    assert len(single.cluster_scores) == len(repeated.cluster_scores) == 1
    assert single.total_score == repeated.total_score
