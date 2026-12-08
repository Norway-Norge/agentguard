from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from agentshield.agentguard.security_pipeline.evidence import EvidenceService
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine, OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import ClusterResult, EvidenceGraph
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection import RemoteTool, ToolSnapshotSet
from agentshield.agentguard.security_pipeline.mcp.risk_gate import (
    AuditAction,
    ConnectionRecommendation,
    McpRiskGateService,
    RecoveryApproval,
    connection_recommendation,
    monitoring_policy,
    runtime_policy,
)
from agentshield.agentguard.tests.plans_v2.m07_helpers import TARGET_HASH, make_mcp_raw, mcp_cluster_result

NOW = datetime(2026, 7, 20, 8, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("score", "expected"),
    (
        (0.0, ConnectionRecommendation.ALLOW_MONITORED),
        (19.999, ConnectionRecommendation.ALLOW_MONITORED),
        (20.0, ConnectionRecommendation.CONNECT_WITH_GUARDRAILS),
        (39.999, ConnectionRecommendation.CONNECT_WITH_GUARDRAILS),
        (40.0, ConnectionRecommendation.MANUAL_REVIEW),
        (59.999, ConnectionRecommendation.MANUAL_REVIEW),
        (60.0, ConnectionRecommendation.BLOCK_CONNECTION),
        (100.0, ConnectionRecommendation.BLOCK_CONNECTION),
    ),
)
def test_connection_threshold_boundaries(
    score: float,
    expected: ConnectionRecommendation,
) -> None:
    assert connection_recommendation(score, hard_block=False) is expected


def test_hard_block_overrides_a_low_score() -> None:
    assert (
        connection_recommendation(1.0, hard_block=True) is ConnectionRecommendation.BLOCK_CONNECTION
    )


def test_incomplete_analysis_with_zero_static_score_remains_normal() -> None:
    decision = McpRiskGateService().decide(
        ClusterResult(
            target_hash=TARGET_HASH,
            active_findings=(),
            clusters=(),
            attack_paths=(),
            evidence_graph=EvidenceGraph(target_hash=TARGET_HASH, nodes=(), edges=()),
            algorithm_version="root-cause-cluster-test",
        ),
        analysis_incomplete=True,
        now=NOW,
    )

    assert decision.total_score == 0
    assert not decision.cluster_scores
    assert not decision.hard_block
    assert decision.recommendation is ConnectionRecommendation.ALLOW_MONITORED
    assert decision.runtime_policy.connection_allowed
    assert decision.audit_trail[-1].action is AuditAction.ALLOW
    assert "zero_static_score_normal=true" in decision.calculation_trace
    assert any(item == "analysis_incomplete=true" for item in decision.calculation_trace)


def test_guardrail_policy_is_concrete_for_each_connection_tier() -> None:
    findings = EvidenceService().normalize(
        (
            make_mcp_raw(
                engine=AnalyzerEngine.AST,
                root_cause="high_impact_review",
                sink_type="HIGH_IMPACT_TOOL",
                tool="deploy",
            ),
            make_mcp_raw(
                engine=AnalyzerEngine.PROTOCOL,
                rule_id="READ",
                root_cause="ordinary_read_tool",
                sink_type="TOOL_OUTPUT",
                tool="read",
            ),
        )
    )

    blocked = runtime_policy(ConnectionRecommendation.BLOCK_CONNECTION, findings)
    manual = runtime_policy(ConnectionRecommendation.MANUAL_REVIEW, findings)
    guarded = runtime_policy(ConnectionRecommendation.CONNECT_WITH_GUARDRAILS, findings)
    allowed = runtime_policy(ConnectionRecommendation.ALLOW_MONITORED, findings)

    assert not blocked.connection_allowed and blocked.quarantine_service
    assert manual.test_environment_only and "deploy" in manual.disabled_high_impact_tools
    assert "read" in guarded.tool_allowlist
    assert "deploy" in guarded.require_user_confirmation
    assert guarded.isolate_tool_results and guarded.rate_limit_per_minute > 0
    assert "deploy" in guarded.require_idempotency_key
    assert allowed.connection_allowed and allowed.audit_all_calls


def test_monitoring_pins_latest_tool_contract_and_reevaluates_changes() -> None:
    tool = RemoteTool(
        name="read",
        description="Read an object",
        input_schema={"type": "object", "properties": {"id": {"type": "string"}}},
        output_schema={"type": "object"},
        annotations={"readOnlyHint": True},
    )
    snapshot = ToolSnapshotSet(
        stage="T2",
        captured_at=NOW,
        session_id="session",
        tools=(tool,),
    )

    policy = monitoring_policy(
        ConnectionRecommendation.ALLOW_MONITORED,
        (snapshot,),
    )

    assert policy.enabled
    assert policy.approved_tools[0].fingerprint == tool.fingerprint
    assert policy.monitor_list_changed
    assert policy.monitor_description_schema_annotations
    assert policy.monitor_permissions_side_effects_authentication
    assert policy.reevaluation_pipeline == ("M02", "M07")
    assert policy.malicious_drift_action is ConnectionRecommendation.BLOCK_CONNECTION


def test_recovery_from_block_requires_non_expired_approval_and_is_audited() -> None:
    service = McpRiskGateService()
    blocked = service.decide(
        mcp_cluster_result(
            make_mcp_raw(
                engine=AnalyzerEngine.DYNAMIC,
                root_cause="command_execution",
                dynamic_oracle=OracleStatus.CONFIRMED,
                side_effect="process",
            )
        ),
        now=NOW,
    )
    reviewed = mcp_cluster_result(
        make_mcp_raw(
            engine=AnalyzerEngine.PROTOCOL,
            root_cause="ordinary_read_tool",
            sink_type="TOOL_OUTPUT",
            tool="read",
        )
    )

    denied = service.decide(reviewed, previous_decision=blocked, now=NOW)
    approval = RecoveryApproval(
        approval_id="approval-1",
        approver="security@example.test",
        reason="server rebuilt and fingerprints re-approved",
        valid_until=NOW + timedelta(days=1),
        evidence_refs=("retest:clean",),
    )
    recovered = service.decide(
        reviewed,
        previous_decision=blocked,
        recovery_approval=approval,
        now=NOW,
    )

    assert denied.recovery_blocked
    assert denied.recommendation is ConnectionRecommendation.BLOCK_CONNECTION
    assert denied.audit_trail[-1].action is AuditAction.RECOVERY_REQUESTED
    assert not recovered.recovery_blocked
    assert recovered.recommendation is not ConnectionRecommendation.BLOCK_CONNECTION
    assert recovered.audit_trail[-1].action is AuditAction.RECOVER
    assert recovered.audit_trail[-1].approval_id == "approval-1"


def test_expired_recovery_approval_does_not_restore_connection() -> None:
    service = McpRiskGateService()
    blocked = service.decide(
        mcp_cluster_result(
            make_mcp_raw(
                engine=AnalyzerEngine.DYNAMIC,
                root_cause="command_execution",
                dynamic_oracle=OracleStatus.CONFIRMED,
            )
        ),
        now=NOW,
    )
    reviewed = mcp_cluster_result(
        make_mcp_raw(
            engine=AnalyzerEngine.PROTOCOL,
            root_cause="ordinary_read_tool",
            sink_type="TOOL_OUTPUT",
        )
    )
    expired = RecoveryApproval(
        approval_id="expired",
        approver="security@example.test",
        reason="old approval",
        valid_until=NOW - timedelta(seconds=1),
        evidence_refs=("old:evidence",),
    )

    decision = service.decide(
        reviewed,
        previous_decision=blocked,
        recovery_approval=expired,
        now=NOW,
    )

    assert decision.recovery_blocked
    assert decision.recommendation is ConnectionRecommendation.BLOCK_CONNECTION
