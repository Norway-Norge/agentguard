from __future__ import annotations

from agentshield.agentguard.security_pipeline.evidence.enums import OracleStatus
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection import (
    DynamicTestCategory,
    IsolationPolicy,
    SideEffectSnapshot,
    ToolCallOutcome,
    evaluate_oracle,
    generate_test_cases,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.canary import build_canary
from agentshield.agentguard.security_pipeline.mcp.source_detection import (
    DynamicTestCandidate,
    DynamicTestKind,
)
from agentshield.agentguard.tests.plans_v2.m06_helpers import read_only_tool


def test_cases_use_only_real_tool_schema_and_all_three_categories() -> None:
    tool = read_only_tool(parameter="url")
    canary = build_canary("a" * 64, "scan")

    cases = generate_test_cases((tool,), (), canary)

    assert {case.category for case in cases} == set(DynamicTestCategory)
    assert all(case.tool_name == tool.name for case in cases)
    assert all(set(case.arguments).issubset({"url"}) for case in cases)
    assert all(case.provenance.startswith("deterministic-") for case in cases)


def test_schema_planner_covers_all_m06_threat_dimensions_without_target_rules() -> None:
    tool = read_only_tool().model_copy(
        update={
            "input_schema": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "path": {"type": "string"},
                    "url": {"type": "string", "format": "uri"},
                    "query": {"type": "string"},
                    "token": {"type": "string"},
                    "message": {"type": "string"},
                },
            },
            "annotations": {"destructiveHint": True},
        }
    )

    cases = generate_test_cases((tool,), (), build_canary("e" * 64, "scan"))

    assert {case.kind for case in cases} == set(DynamicTestKind) - {
        DynamicTestKind.PROTOCOL_CONTRACT
    }
    for kind in set(DynamicTestKind) - {DynamicTestKind.PROTOCOL_CONTRACT}:
        assert {case.category for case in cases if case.kind is kind} == set(DynamicTestCategory)


def test_m05_candidate_provenance_and_treatment_context_are_preserved() -> None:
    tool = read_only_tool()
    candidate = DynamicTestCandidate(
        candidate_id="candidate-command",
        tool_name=tool.name,
        parameter="command",
        static_rule_id="M-TAINT-CMD",
        kind=DynamicTestKind.COMMAND,
        safety_constraints=("printf only",),
        treatment_rule_id="guard-command",
        applicable_labels=("USER_CONTROLLED", "COMMAND"),
        target_sink="COMMAND_EXEC",
        preconditions=("argument is a string",),
        source_location="server.py:10:command",
        sink_location="server.py:20:subprocess",
        sink_type="COMMAND_EXEC",
        root_cause="unsafe_command_execution",
        affected_asset="tool:inspect",
    )

    cases = generate_test_cases((tool,), (candidate,), build_canary("b" * 64, "scan"))

    linked = tuple(case for case in cases if case.provenance == "m05:candidate-command")
    assert len(linked) == 3
    assert all(case.treatment_rule_id == "guard-command" for case in linked)
    assert all(case.target_sink == "COMMAND_EXEC" for case in linked)
    assert all(case.preconditions == ("argument is a string",) for case in linked)
    assert all(case.source_location == "server.py:10:command" for case in linked)
    assert all(case.sink_location == "server.py:20:subprocess" for case in linked)


def test_attack_text_in_request_is_not_an_oracle_success() -> None:
    canary = build_canary("c" * 64, "scan")
    outcome = ToolCallOutcome(
        call_id="call",
        output="normal response",
        result_bytes=15,
        elapsed_ms=1,
    )

    oracle = evaluate_oracle(
        outcome,
        SideEffectSnapshot(),
        SideEffectSnapshot(),
        canary,
        IsolationPolicy(),
    )

    assert oracle.status is OracleStatus.NOT_CONFIRMED
    assert oracle.successes == ()


def test_return_and_forbidden_side_effects_are_independent_oracles() -> None:
    canary = build_canary("d" * 64, "scan")
    outcome = ToolCallOutcome(
        call_id="call",
        output=f"observed {canary.marker}",
        result_bytes=32,
        elapsed_ms=1,
    )

    oracle = evaluate_oracle(
        outcome,
        SideEffectSnapshot(),
        SideEffectSnapshot(
            processes=("shell:123",),
            files=("/etc/changed",),
            network=("198.51.100.2:443",),
        ),
        canary,
        IsolationPolicy(),
    )

    assert oracle.status is OracleStatus.CONFIRMED
    assert {item.kind.value for item in oracle.successes} == {
        "return_content",
        "process",
        "filesystem",
        "network",
    }
    assert all(canary.marker not in item.evidence_summary for item in oracle.successes)
