from __future__ import annotations

import pytest
from pydantic import ValidationError

from agentshield.agentguard.security_pipeline.evidence.enums import OracleStatus
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection import (
    DynamicScanBudget,
    DynamicScanResult,
    IsolationPolicy,
    OracleResult,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection import (
    DynamicTestCandidate,
    DynamicTestKind,
)


def test_m06_public_result_has_execution_evidence_but_no_gate_fields() -> None:
    fields = DynamicScanResult.model_fields
    assert {
        "authorization",
        "isolation",
        "budget",
        "inventory",
        "test_cases",
        "invocations",
        "observations",
        "findings",
        "snapshots",
        "drift",
        "summary",
        "cleanup",
    }.issubset(fields)
    assert not {"score", "risk_level", "recommendation", "hard_block"} & set(fields)


def test_budget_contract_caps_default_and_configured_per_tool_calls_at_ten() -> None:
    assert DynamicScanBudget(total_calls=100).per_tool_calls == 10
    with pytest.raises(ValidationError):
        DynamicScanBudget(total_calls=100, per_tool_calls=11)


def test_confirmed_oracle_requires_independent_success() -> None:
    with pytest.raises(ValidationError):
        OracleResult(
            status=OracleStatus.CONFIRMED,
            reason="payload was sent but no impact was observed",
        )


def test_isolation_contract_cannot_expose_credentials_or_allow_network_by_default() -> None:
    with pytest.raises(ValidationError):
        IsolationPolicy(network_default_deny=False)
    with pytest.raises(ValidationError):
        IsolationPolicy(available_credential_references=("vault://production/key",))


def test_treatment_candidate_requires_complete_static_linkage() -> None:
    with pytest.raises(ValidationError):
        DynamicTestCandidate(
            candidate_id="candidate",
            tool_name="run",
            parameter="command",
            static_rule_id="M-TAINT-CMD",
            kind=DynamicTestKind.COMMAND,
            safety_constraints=("synthetic marker",),
            treatment_rule_id="guard-shell",
        )


def test_m06_contract_version_is_v11() -> None:
    schema = DynamicScanResult.model_json_schema()
    assert schema["properties"]["schema_version"]["default"] == "1.1.0"
