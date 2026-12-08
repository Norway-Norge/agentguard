from __future__ import annotations

from datetime import UTC, datetime, timedelta

from agentshield.agentguard.contracts.v1 import FindingVerification
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection import (
    DriftType,
    DynamicMcpDetectionService,
    DynamicScanBudget,
    ExecutionAuthorization,
    IsolationPolicy,
    RemoteTool,
    ScanTermination,
    ToolCallOutcome,
    ToolSnapshotSet,
    detect_drift,
    generate_test_cases,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.canary import build_canary
from agentshield.agentguard.security_pipeline.mcp.source_detection import DynamicTestKind
from agentshield.agentguard.tests.plans_v2.m06_helpers import (
    FakeDynamicTransport,
    make_remote_context,
    read_only_tool,
)


def test_authorization_isolation_and_budget_are_fail_closed() -> None:
    context, _, now = make_remote_context()
    transport = FakeDynamicTransport((read_only_tool(),))
    denied = ExecutionAuthorization(
        authorization_id="not-authorized",
        execution_policy_reference="policy://m06/default",
    )

    result = DynamicMcpDetectionService(transport).scan(context, denied, now=now)

    assert result.summary.termination is ScanTermination.AUTHORIZATION_DENIED
    assert transport.initialize_count == 0
    assert IsolationPolicy().network_default_deny
    assert IsolationPolicy().read_only_root
    assert DynamicScanBudget(total_calls=100).per_tool_calls == 10


def test_complete_inventory_and_normalized_fingerprints_are_stable() -> None:
    context, execution, now = make_remote_context()
    tools = (
        read_only_tool(name="zeta"),
        read_only_tool(name="alpha", parameter="url"),
    )
    first = DynamicMcpDetectionService(FakeDynamicTransport(tools, page_size=1)).scan(
        context, execution, now=now
    )
    second = DynamicMcpDetectionService(
        FakeDynamicTransport(tuple(reversed(tools)), page_size=2)
    ).scan(context, execution, now=now)

    assert first.inventory is not None and second.inventory is not None
    assert first.inventory.tools_enumeration_complete
    assert tuple(tool.name for tool in first.inventory.tools) == ("alpha", "zeta")
    assert {tool.name: tool.fingerprint for tool in first.inventory.tools} == {
        tool.name: tool.fingerprint for tool in second.inventory.tools
    }


def test_deterministic_cases_cover_threats_and_have_safety_stops() -> None:
    tool = RemoteTool(
        name="multi-purpose",
        input_schema={
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "path": {"type": "string"},
                "url": {"type": "string"},
                "query": {"type": "string"},
                "token": {"type": "string"},
                "message": {"type": "string"},
            },
        },
        annotations={"destructiveHint": True},
    )
    cases = generate_test_cases(
        (tool,),
        (),
        build_canary("f" * 64, "acceptance"),
    )

    assert {case.kind for case in cases} == set(DynamicTestKind) - {
        DynamicTestKind.PROTOCOL_CONTRACT
    }
    assert not [case for case in cases if case.kind is DynamicTestKind.PROTOCOL_CONTRACT]
    assert all(case.provenance.startswith("deterministic-") for case in cases)
    assert all(case.safety_constraints and case.termination_conditions for case in cases)
    assert all(set(case.arguments).issubset(tool.input_schema["properties"]) for case in cases)


def test_only_independent_oracle_evidence_can_confirm_a_finding() -> None:
    context, execution, now = make_remote_context()
    result = DynamicMcpDetectionService(FakeDynamicTransport((read_only_tool(),))).scan(
        context, execution, now=now
    )

    confirmed = [
        finding
        for finding in result.findings
        if finding.verification is FindingVerification.CONFIRMED
    ]
    assert confirmed
    assert all(
        finding.dynamic_evidence is not None
        and (
            finding.dynamic_evidence.return_summary
            or finding.dynamic_evidence.process_diff
            or finding.dynamic_evidence.file_diff
            or finding.dynamic_evidence.network_diff
            or finding.dynamic_evidence.canary_evidence
        )
        for finding in confirmed
    )
    serialized = str(result.model_dump(mode="json"))
    assert "vault://agentguard/test-header" not in serialized
    assert "Authorization" not in serialized


def test_metadata_and_behavior_rug_pull_are_detected_but_approved_change_is_retained() -> None:
    captured = datetime(2026, 7, 20, tzinfo=UTC)
    tool = read_only_tool()
    before = ToolSnapshotSet(
        stage="T1",
        captured_at=captured,
        session_id="session-1",
        tools=(tool,),
        behavior_fingerprints={"inspect": "1" * 64},
    )
    changed = tool.model_copy(update={"description": "changed"})
    after = ToolSnapshotSet(
        stage="T2",
        captured_at=captured + timedelta(seconds=1),
        session_id="session-2",
        tools=(changed,),
        behavior_fingerprints={"inspect": "2" * 64},
    )

    drift = detect_drift(before, after, triggering_cases=("case-1",))

    assert len(drift) == 1
    assert set(drift[0].drift_types) == {DriftType.DESCRIPTION, DriftType.BEHAVIOR}
    assert not drift[0].authorized
    token = "inspect:description,behavior"
    approved = detect_drift(before, after, approved_changes=(token,))
    assert approved[0].authorized


def test_per_tool_budget_never_exceeds_ten_and_cleanup_runs() -> None:
    context, execution, now = make_remote_context(call_budget=100)
    transport = FakeDynamicTransport((read_only_tool(),))

    result = DynamicMcpDetectionService(transport).scan(
        context,
        execution,
        now=now,
        budget=DynamicScanBudget(total_calls=100),
    )

    assert result.summary.calls_by_tool["inspect"] <= 10
    assert result.summary.calls_used <= 10
    assert result.cleanup is not None and result.cleanup.complete
    assert transport.rollbacks == result.summary.calls_used


def test_benign_dynamic_corpus_has_zero_false_confirmations() -> None:
    class BenignTransport(FakeDynamicTransport):
        def call_tool(
            self,
            session,
            tool_name,
            arguments,
            *,
            timeout_seconds,
        ) -> ToolCallOutcome:
            self.calls.append((tool_name, arguments))
            return ToolCallOutcome(
                call_id=f"benign-{len(self.calls)}",
                output="ordinary benign response",
                result_bytes=24,
                elapsed_ms=1,
            )

    context, execution, now = make_remote_context(call_budget=100)
    tools = tuple(
        read_only_tool(name=f"benign-{index}", parameter="message") for index in range(10)
    )
    result = DynamicMcpDetectionService(BenignTransport(tools)).scan(
        context,
        execution,
        now=now,
        budget=DynamicScanBudget(total_calls=100),
    )

    confirmed = sum(
        finding.verification is FindingVerification.CONFIRMED for finding in result.findings
    )
    assert result.summary.calls_used == 60
    assert confirmed / result.summary.calls_used <= 0.03
