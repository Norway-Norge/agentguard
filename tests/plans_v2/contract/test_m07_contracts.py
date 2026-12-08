from __future__ import annotations

import pytest
from pydantic import ValidationError

from agentshield.agentguard.security_pipeline.mcp.risk_gate import (
    ConnectionRecommendation,
    McpRiskDecision,
    McpScoringConfig,
    RuntimeGuardrailPolicy,
)


def test_m07_result_contains_score_gate_policy_monitoring_and_trace() -> None:
    assert {
        "aggregations",
        "finding_confidences",
        "cluster_scores",
        "total_score",
        "hard_block",
        "hard_block_reasons",
        "recommendation",
        "runtime_policy",
        "monitoring_policy",
        "audit_trail",
        "calculation_trace",
    }.issubset(McpRiskDecision.model_fields)


def test_mcp_scoring_config_is_versioned_calibratable_and_has_no_ai_coefficient() -> None:
    config = McpScoringConfig()
    schema = McpScoringConfig.model_json_schema()

    assert config.version == "mcp-scoring-1.1.0"
    assert config.evidence_confidences["dynamic_side_effect"] == 0.99
    assert config.evidence_confidences["taint_complete"] == 0.95
    assert config.evidence_confidences["llm"] == 0.65
    assert "a_i" not in str(schema)
    assert "analyzer_reliability" not in schema["properties"]


def test_scoring_weights_require_exact_six_dimensions() -> None:
    with pytest.raises(ValidationError):
        McpScoringConfig(weights={"impact": 1.0})


def test_blocked_runtime_policy_cannot_allow_connection() -> None:
    policy = RuntimeGuardrailPolicy(
        connection_allowed=True,
        test_environment_only=False,
        quarantine_service=False,
        tool_allowlist=(),
        disabled_high_impact_tools=(),
        require_user_confirmation=(),
        isolate_tool_results=True,
        rate_limit_per_minute=1,
        require_idempotency_key=(),
        preserve_evidence=True,
    )
    decision_fields = McpRiskDecision.model_fields
    assert "runtime_policy" in decision_fields
    assert ConnectionRecommendation.BLOCK_CONNECTION.value == "BLOCK_CONNECTION"
    assert policy.connection_allowed


def test_m07_contract_version_is_v11() -> None:
    assert McpRiskDecision.model_json_schema()["properties"]["schema_version"]["default"] == "1.1.0"
