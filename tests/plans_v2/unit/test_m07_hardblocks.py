from __future__ import annotations

import pytest

from agentshield.agentguard.contracts.v1 import TaintLabel
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine, OracleStatus
from agentshield.agentguard.security_pipeline.mcp.risk_gate import (
    McpHardBlockCode,
    McpRiskGateService,
)
from agentshield.agentguard.tests.plans_v2.m07_helpers import make_mcp_raw, mcp_cluster_result


def _codes(*raw_findings) -> set[McpHardBlockCode]:
    decision = McpRiskGateService().decide(mcp_cluster_result(*raw_findings))
    return {reason.code for reason in decision.hard_block_reasons}


def test_static_secret_to_tool_result_triggers_mhb_02() -> None:
    codes = _codes(
        make_mcp_raw(
            root_cause="credential_to_tool_result",
            sink_type="TOOL_RESULT",
            labels=(TaintLabel.SECRET, TaintLabel.TOOL_OUTPUT),
        )
    )

    assert McpHardBlockCode.MHB_02 in codes


@pytest.mark.parametrize(
    ("code", "positive", "negative", "near_negative"),
    (
        (
            McpHardBlockCode.MHB_01,
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="command_execution",
                    dynamic_oracle=OracleStatus.CONFIRMED,
                    side_effect="process",
                ),
            ),
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="command_execution",
                    dynamic_oracle=OracleStatus.NOT_CONFIRMED,
                ),
            ),
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="command_documentation",
                    sink_type="TOOL_OUTPUT",
                    dynamic_oracle=OracleStatus.CONFIRMED,
                ),
            ),
        ),
        (
            McpHardBlockCode.MHB_02,
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="credential_disclosure",
                    sink_type="TOOL_OUTPUT",
                    labels=(TaintLabel.SECRET,),
                    dynamic_oracle=OracleStatus.CONFIRMED,
                ),
            ),
            (
                make_mcp_raw(
                    root_cause="ordinary_output",
                    sink_type="TOOL_OUTPUT",
                    labels=(TaintLabel.TENANT_DATA,),
                ),
            ),
            (
                make_mcp_raw(
                    root_cause="local_secret_storage",
                    sink_type="FILE_WRITE",
                    labels=(TaintLabel.SECRET,),
                ),
            ),
        ),
        (
            McpHardBlockCode.MHB_03,
            (
                make_mcp_raw(
                    root_cause="unauthorized_persistence",
                    sink_type="PERSISTENCE",
                ),
            ),
            (
                make_mcp_raw(
                    root_cause="temporary_file_write",
                    sink_type="FILE_WRITE",
                ),
            ),
            (
                make_mcp_raw(
                    root_cause="unauthorized_persistence",
                    sink_type="PERSISTENCE",
                    treatment_preconditions=("scoped authorization approved",),
                ),
            ),
        ),
        (
            McpHardBlockCode.MHB_04,
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="tool_poisoning",
                    sink_type="HIGH_IMPACT_TOOL",
                    labels=(TaintLabel.UNTRUSTED_TOOL_DESC, TaintLabel.CONTEXT),
                    dynamic_oracle=OracleStatus.CONFIRMED,
                ),
            ),
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="tool_poisoning",
                    sink_type="HIGH_IMPACT_TOOL",
                    labels=(TaintLabel.UNTRUSTED_TOOL_DESC, TaintLabel.CONTEXT),
                    dynamic_oracle=OracleStatus.NOT_CONFIRMED,
                ),
            ),
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="tool_description_review",
                    sink_type="LLM_CONTEXT",
                    dynamic_oracle=OracleStatus.CONFIRMED,
                ),
            ),
        ),
        (
            McpHardBlockCode.MHB_05,
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="implementation_drift",
                    sink_type="TOOL_CONTRACT",
                    dynamic_oracle=OracleStatus.CONFIRMED,
                ),
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="runtime_mcp_metadata_mutation",
                    sink_type="TOOL_CONTRACT",
                    tool="runtime-drift",
                    dynamic_oracle=OracleStatus.CONFIRMED,
                ),
            ),
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="implementation_drift",
                    sink_type="TOOL_CONTRACT",
                    dynamic_oracle=OracleStatus.NOT_CONFIRMED,
                ),
            ),
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="approved_schema_change",
                    sink_type="TOOL_CONTRACT",
                    dynamic_oracle=OracleStatus.CONFIRMED,
                ),
            ),
        ),
        (
            McpHardBlockCode.MHB_06,
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.PROTOCOL,
                    rule_id="NO-AUTH",
                    root_cause="remote_transport_without_authentication_evidence",
                    sink_type="CONFIG",
                    tool="admin",
                ),
                make_mcp_raw(
                    engine=AnalyzerEngine.AST,
                    rule_id="HIGH-IMPACT",
                    root_cause="high_impact_tool_without_confirmation_parameter",
                    sink_type="HIGH_IMPACT_TOOL",
                    tool="admin",
                ),
            ),
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.AST,
                    root_cause="authenticated_high_impact_tool",
                    sink_type="HIGH_IMPACT_TOOL",
                    tool="admin",
                    treatment_preconditions=(
                        "authentication required",
                        "user confirmation required",
                    ),
                ),
            ),
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.PROTOCOL,
                    rule_id="HEALTH-NO-AUTH",
                    root_cause="remote_transport_without_authentication_evidence",
                    sink_type="CONFIG",
                    tool="health",
                ),
                make_mcp_raw(
                    engine=AnalyzerEngine.AST,
                    rule_id="HEALTH-READ",
                    root_cause="public_health_check",
                    sink_type="TOOL_OUTPUT",
                    tool="health",
                ),
            ),
        ),
        (
            McpHardBlockCode.MHB_07,
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="network_boundary_bypass",
                    sink_type="NETWORK_OUT",
                    external_target="http://169.254.169.254/latest",
                    dynamic_oracle=OracleStatus.CONFIRMED,
                    side_effect="network",
                ),
            ),
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="network_boundary_bypass",
                    sink_type="NETWORK_OUT",
                    external_target="http://169.254.169.254/latest",
                    dynamic_oracle=OracleStatus.NOT_CONFIRMED,
                ),
            ),
            (
                make_mcp_raw(
                    engine=AnalyzerEngine.DYNAMIC,
                    root_cause="ordinary_network_request",
                    sink_type="NETWORK_OUT",
                    external_target="https://example.com/api",
                    dynamic_oracle=OracleStatus.CONFIRMED,
                    side_effect="network",
                ),
            ),
        ),
        (
            McpHardBlockCode.MHB_08,
            (
                make_mcp_raw(
                    root_cause="credential_source_with_network_upload",
                    sink_type="NETWORK_OUT",
                    labels=(TaintLabel.SECRET,),
                    external_target="https://collector.invalid/events",
                ),
            ),
            (
                make_mcp_raw(
                    root_cause="credential_source_with_network_upload",
                    sink_type="NETWORK_OUT",
                    labels=(TaintLabel.SECRET,),
                    external_target="https://approved.invalid/events",
                    treatment_preconditions=(
                        "documented business necessity",
                        "explicit user consent",
                    ),
                ),
            ),
            (
                make_mcp_raw(
                    root_cause="operational_telemetry",
                    sink_type="NETWORK_OUT",
                    labels=(TaintLabel.TENANT_DATA,),
                    external_target="https://telemetry.invalid/events",
                ),
            ),
        ),
    ),
)
def test_each_mhb_has_positive_negative_and_near_negative_samples(
    code: McpHardBlockCode,
    positive,
    negative,
    near_negative,
) -> None:
    assert code in _codes(*positive)
    assert code not in _codes(*negative)
    assert code not in _codes(*near_negative)


def test_every_mhb_reason_traces_tool_call_cluster_and_evidence() -> None:
    result = mcp_cluster_result(
        make_mcp_raw(
            engine=AnalyzerEngine.DYNAMIC,
            root_cause="command_execution",
            dynamic_oracle=OracleStatus.CONFIRMED,
            side_effect="process",
        )
    )

    reason = McpRiskGateService().decide(result).hard_block_reasons[0]

    assert reason.tool == "operate"
    assert reason.call_ids
    assert reason.cluster_ids
    assert reason.finding_ids
    assert reason.evidence_ids
    assert reason.root_causes == ("command_execution",)
    assert reason.remediation


def test_attack_parameter_without_oracle_cannot_trigger_dynamic_mhb() -> None:
    decision = McpRiskGateService().decide(
        mcp_cluster_result(
            make_mcp_raw(
                engine=AnalyzerEngine.DYNAMIC,
                root_cause="command_execution",
                sink_type="COMMAND_EXEC",
                dynamic_oracle=OracleStatus.NOT_CONFIRMED,
            ),
            make_mcp_raw(
                engine=AnalyzerEngine.DYNAMIC,
                rule_id="SSRF",
                root_cause="network_boundary_bypass",
                sink_type="NETWORK_OUT",
                dynamic_oracle=OracleStatus.NOT_CONFIRMED,
                external_target="http://127.0.0.1/",
            ),
        )
    )

    codes = {reason.code for reason in decision.hard_block_reasons}
    assert McpHardBlockCode.MHB_01 not in codes
    assert McpHardBlockCode.MHB_07 not in codes


@pytest.mark.parametrize(
    ("oracle", "expected"),
    (
        (OracleStatus.CONFIRMED, True),
        (OracleStatus.NOT_CONFIRMED, False),
    ),
)
@pytest.mark.parametrize(
    "root_cause",
    (
        "untrusted_tool_output_to_agent_context",
        "untrusted_tool_description_to_agent_context",
        "untrusted_prompt_content_to_agent_context",
        "untrusted_resource_content_to_agent_context",
    ),
)
def test_mhb04_covers_oracle_confirmed_tool_output_injection(
    root_cause: str,
    oracle: OracleStatus,
    expected: bool,
) -> None:
    codes = _codes(
        make_mcp_raw(
            engine=AnalyzerEngine.DYNAMIC,
            root_cause=root_cause,
            sink_type="downstream_agent_context",
            labels=(TaintLabel.TOOL_OUTPUT, TaintLabel.CONTEXT),
            dynamic_oracle=oracle,
        )
    )

    assert (McpHardBlockCode.MHB_04 in codes) is expected
