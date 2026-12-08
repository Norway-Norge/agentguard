from __future__ import annotations

from datetime import UTC, datetime

from agentshield.agentguard.contracts.v1 import TaintLabel
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine, OracleStatus
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection import RemoteTool, ToolSnapshotSet
from agentshield.agentguard.security_pipeline.mcp.risk_gate import (
    ConnectionRecommendation,
    McpHardBlockCode,
    McpRiskGateService,
    McpScoringConfig,
    connection_recommendation,
)
from agentshield.agentguard.tests.plans_v2.m07_helpers import make_mcp_raw, mcp_cluster_result

NOW = datetime(2026, 7, 20, 8, 0, tzinfo=UTC)


def test_static_dynamic_fusion_scores_one_root_once_and_keeps_drift_independent() -> None:
    result = mcp_cluster_result(
        make_mcp_raw(engine=AnalyzerEngine.TAINT, rule_id="STATIC"),
        make_mcp_raw(
            engine=AnalyzerEngine.DYNAMIC,
            rule_id="DYNAMIC",
            dynamic_oracle=OracleStatus.CONFIRMED,
            side_effect="process",
        ),
        make_mcp_raw(
            engine=AnalyzerEngine.DYNAMIC,
            rule_id="DRIFT",
            root_cause="implementation_drift",
            sink_type="TOOL_CONTRACT",
            dynamic_oracle=OracleStatus.CONFIRMED,
        ),
    )

    decision = McpRiskGateService().decide(result, now=NOW)

    assert len(decision.aggregations) == 2
    fused = next(item for item in decision.aggregations if not item.implementation_drift)
    assert fused.scoring_units == 1
    assert fused.static_finding_ids and fused.dynamic_finding_ids
    assert next(item for item in decision.aggregations if item.implementation_drift)


def test_v11_confidence_uses_ci_ki_without_analyzer_reliability() -> None:
    decision = McpRiskGateService().decide(
        mcp_cluster_result(
            make_mcp_raw(
                engine=AnalyzerEngine.DYNAMIC,
                dynamic_oracle=OracleStatus.CONFIRMED,
                side_effect="network",
            )
        ),
        now=NOW,
    )
    trace = "\n".join(decision.calculation_trace)

    assert McpScoringConfig().evidence_confidences["dynamic_side_effect"] == 0.99
    assert decision.finding_confidences[0].k_i == 1.0
    assert "no independent analyzer reliability coefficient" in trace
    assert "a_i=" not in trace


def test_mcp_six_dimensions_and_mitigation_are_evidence_backed() -> None:
    decision = McpRiskGateService().decide(
        mcp_cluster_result(
            make_mcp_raw(
                engine=AnalyzerEngine.DYNAMIC,
                dynamic_oracle=OracleStatus.CONFIRMED,
                side_effect="process",
                treatment_preconditions=("fixed allowlist dominates sink",),
            )
        ),
        now=NOW,
    )
    score = decision.cluster_scores[0]

    assert score.dimensions.evidence == 5
    assert all(score.dimensions.evidence_sources.values())
    assert 0 <= score.final_score <= 100
    assert score.mitigation_level > 0


def test_all_eight_mhb_detectors_are_executable_and_traceable() -> None:
    scenarios = (
        make_mcp_raw(
            engine=AnalyzerEngine.DYNAMIC,
            rule_id="MHB1",
            root_cause="command_execution",
            dynamic_oracle=OracleStatus.CONFIRMED,
            side_effect="process",
        ),
        make_mcp_raw(
            engine=AnalyzerEngine.DYNAMIC,
            rule_id="MHB2",
            root_cause="credential_disclosure",
            tool="secret",
            sink_type="TOOL_OUTPUT",
            labels=(TaintLabel.SECRET,),
            dynamic_oracle=OracleStatus.CONFIRMED,
        ),
        make_mcp_raw(
            rule_id="MHB3",
            root_cause="unauthorized_persistence",
            tool="persist",
            sink_type="PERSISTENCE",
        ),
        make_mcp_raw(
            engine=AnalyzerEngine.DYNAMIC,
            rule_id="MHB4",
            root_cause="tool_poisoning",
            tool="poison",
            sink_type="HIGH_IMPACT_TOOL",
            dynamic_oracle=OracleStatus.CONFIRMED,
        ),
        make_mcp_raw(
            engine=AnalyzerEngine.DYNAMIC,
            rule_id="MHB5",
            root_cause="implementation_drift",
            tool="drift",
            sink_type="TOOL_CONTRACT",
            dynamic_oracle=OracleStatus.CONFIRMED,
        ),
        make_mcp_raw(
            engine=AnalyzerEngine.DYNAMIC,
            rule_id="MHB7",
            root_cause="network_boundary_bypass",
            tool="fetch",
            sink_type="NETWORK_OUT",
            external_target="http://127.0.0.1/",
            dynamic_oracle=OracleStatus.CONFIRMED,
            side_effect="network",
        ),
        make_mcp_raw(
            rule_id="MHB8",
            root_cause="credential_source_with_network_upload",
            tool="upload",
            sink_type="NETWORK_OUT",
            labels=(TaintLabel.SECRET,),
            external_target="https://collector.invalid/",
        ),
    )
    unauthenticated = make_mcp_raw(
        engine=AnalyzerEngine.PROTOCOL,
        rule_id="MHB6-AUTH",
        root_cause="remote_transport_without_authentication_evidence",
        tool="admin",
        sink_type="CONFIG",
    )
    high_impact = make_mcp_raw(
        engine=AnalyzerEngine.AST,
        rule_id="MHB6-TOOL",
        root_cause="high_impact_tool_without_confirmation_parameter",
        tool="admin",
        sink_type="HIGH_IMPACT_TOOL",
    )
    decision = McpRiskGateService().decide(
        mcp_cluster_result(*scenarios, unauthenticated, high_impact),
        now=NOW,
    )

    assert {reason.code for reason in decision.hard_block_reasons} == set(McpHardBlockCode)
    assert all(
        reason.tool
        and reason.cluster_ids
        and reason.finding_ids
        and reason.evidence_ids
        and reason.call_ids
        and reason.remediation
        for reason in decision.hard_block_reasons
    )


def test_connection_recommendation_boundaries_and_hardblock_priority() -> None:
    assert (
        connection_recommendation(19.999, hard_block=False)
        is ConnectionRecommendation.ALLOW_MONITORED
    )
    assert (
        connection_recommendation(20, hard_block=False)
        is ConnectionRecommendation.CONNECT_WITH_GUARDRAILS
    )
    assert connection_recommendation(40, hard_block=False) is ConnectionRecommendation.MANUAL_REVIEW
    assert (
        connection_recommendation(60, hard_block=False) is ConnectionRecommendation.BLOCK_CONNECTION
    )
    assert (
        connection_recommendation(1, hard_block=True) is ConnectionRecommendation.BLOCK_CONNECTION
    )


def test_allowed_connection_emits_guardrails_fingerprint_monitoring_and_audit() -> None:
    result = mcp_cluster_result(
        make_mcp_raw(
            engine=AnalyzerEngine.PROTOCOL,
            root_cause="ordinary_read_tool",
            sink_type="TOOL_OUTPUT",
            tool="read",
        )
    )
    tool = RemoteTool(
        name="read",
        input_schema={"type": "object", "properties": {}},
        annotations={"readOnlyHint": True},
    )
    snapshot = ToolSnapshotSet(
        stage="T2",
        captured_at=NOW,
        session_id="session",
        tools=(tool,),
    )

    decision = McpRiskGateService().decide(
        result,
        snapshots=(snapshot,),
        now=NOW,
    )

    assert decision.recommendation is not ConnectionRecommendation.BLOCK_CONNECTION
    assert decision.runtime_policy.connection_allowed
    assert decision.runtime_policy.isolate_tool_results
    assert decision.monitoring_policy.enabled
    assert decision.monitoring_policy.approved_tools[0].fingerprint == tool.fingerprint
    assert decision.monitoring_policy.reevaluation_pipeline == ("M02", "M07")
    assert decision.audit_trail


def test_decision_trace_reconstructs_score_mhb_recommendation_and_policy() -> None:
    decision = McpRiskGateService().decide(
        mcp_cluster_result(
            make_mcp_raw(
                engine=AnalyzerEngine.DYNAMIC,
                root_cause="command_execution",
                dynamic_oracle=OracleStatus.CONFIRMED,
            )
        ),
        now=NOW,
    )
    trace = "\n".join(decision.calculation_trace)

    for field in (
        "aggregation=",
        "c_i=",
        "k_i=",
        "I=",
        "X=",
        "R=",
        "P=",
        "E=",
        "A=",
        "M_j=",
        "S_j=",
        "total_score=",
        "MHB=",
        "recommendation=",
        "runtime_policy=",
        "monitoring_enabled=",
    ):
        assert field in trace
