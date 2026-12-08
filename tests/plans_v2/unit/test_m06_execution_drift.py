from __future__ import annotations

from agentshield.agentguard.contracts.v1 import FindingVerification
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind, TargetType
from agentshield.agentguard.security_pipeline.evidence import AdapterRegistry
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine, OracleStatus
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection import (
    DynamicMcpDetectionService,
    DynamicScanBudget,
    DynamicTestCategory,
    ExecutionAuthorization,
    ScanTermination,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection import DynamicTestCandidate, DynamicTestKind
from agentshield.agentguard.tests.plans_v2.m02_helpers import make_raw, make_taint_path
from agentshield.agentguard.tests.plans_v2.m06_helpers import (
    FakeDynamicTransport,
    make_remote_context,
    read_only_tool,
)


def test_safe_mode_keeps_destructive_tools_schema_only() -> None:
    context, execution, now = make_remote_context(safe_mode=True)
    tool = read_only_tool().model_copy(update={"annotations": {"destructiveHint": True}})
    transport = FakeDynamicTransport((tool,))

    result = DynamicMcpDetectionService(transport).scan(context, execution, now=now)

    assert transport.calls == []
    assert result.invocations
    assert all(item.status.value == "schema_only" for item in result.invocations)
    assert result.cleanup is not None and result.cleanup.complete


def test_destructive_call_requires_both_context_and_second_authorization() -> None:
    context, _, now = make_remote_context(safe_mode=False)
    execution = ExecutionAuthorization(
        authorization_id="auth-m06",
        execution_policy_reference="policy://m06/default",
        destructive_calls_authorized=True,
    )
    tool = read_only_tool().model_copy(update={"annotations": {"destructiveHint": True}})
    transport = FakeDynamicTransport((tool,))

    result = DynamicMcpDetectionService(transport).scan(context, execution, now=now)

    assert 0 < result.summary.calls_used <= 10
    assert len(transport.calls) == result.summary.calls_used


def test_verified_findings_have_real_oracle_and_unreproduced_stays_potential() -> None:
    context, execution, now = make_remote_context()
    transport = FakeDynamicTransport((read_only_tool(),))

    result = DynamicMcpDetectionService(transport).scan(context, execution, now=now)

    by_category = {case.case_id: case.category for case in result.test_cases}
    baseline = [
        finding
        for finding, observation in zip(result.findings, result.observations, strict=False)
        if by_category.get(
            next(
                record.case_id
                for record in result.invocations
                if record.call_id == observation.call_id
            )
        )
        is DynamicTestCategory.BASELINE
    ]
    assert baseline
    assert all(item.verification is FindingVerification.POTENTIAL for item in baseline)
    assert all(
        finding.dynamic_evidence is not None
        and finding.dynamic_evidence.oracle_status is OracleStatus.CONFIRMED
        for finding in result.findings
        if finding.verification is FindingVerification.CONFIRMED
    )


def test_budget_terminates_controllably_and_preserves_cleanup_and_state() -> None:
    context, execution, now = make_remote_context(call_budget=2)
    transport = FakeDynamicTransport((read_only_tool(),))

    result = DynamicMcpDetectionService(transport).scan(
        context,
        execution,
        now=now,
        budget=DynamicScanBudget(total_calls=2, per_tool_calls=2),
    )

    assert result.summary.termination is ScanTermination.CALL_BUDGET_EXHAUSTED
    assert result.summary.calls_used == 2
    assert result.summary.calls_by_tool == {"inspect": 2}
    assert sum(item.status.value == "executed" for item in result.invocations) == 2
    assert result.cleanup is not None and result.cleanup.complete
    assert transport.closed == 1


def test_unauthorized_metadata_drift_is_linked_and_approved_change_is_not_malicious() -> None:
    context, execution, now = make_remote_context()
    transport = FakeDynamicTransport((read_only_tool(),), mutate_after_call=True)

    result = DynamicMcpDetectionService(transport).scan(context, execution, now=now)

    assert len(result.snapshots) == 3
    assert result.drift and not result.drift[0].authorized
    assert result.drift[0].trigger_session == "session-m06"
    assert result.drift[0].triggering_cases
    assert any(
        finding.rule_id == "DYN-IMPLEMENTATION_DRIFT"
        and finding.verification is FindingVerification.CONFIRMED
        for finding in result.findings
    )

    change = result.drift[0]
    token = f"{change.tool_name}:{','.join(item.value for item in change.drift_types)}"
    approved_transport = FakeDynamicTransport((read_only_tool(),), mutate_after_call=True)
    approved_execution = execution.model_copy(update={"approved_change_tokens": (token,)})
    approved = DynamicMcpDetectionService(approved_transport).scan(
        context, approved_execution, now=now
    )
    assert approved.drift[0].authorized
    assert not any(finding.rule_id == "DYN-IMPLEMENTATION_DRIFT" for finding in approved.findings)


def test_cleanup_failure_is_explicit_terminal_state() -> None:
    context, execution, now = make_remote_context()
    transport = FakeDynamicTransport((read_only_tool(),), cleanup_complete=False)

    result = DynamicMcpDetectionService(transport).scan(context, execution, now=now)

    assert result.summary.termination is ScanTermination.CLEANUP_FAILED
    assert result.cleanup is not None and not result.cleanup.complete


def test_confirmed_treatment_bypass_links_static_path_and_restores_tainted_state() -> None:
    context, execution, now = make_remote_context()
    assert context.mcp_remote is not None
    target_hash = context.mcp_remote.target_hash
    path = make_taint_path(
        treatment=TaintStepKind.SANITIZER,
        treatment_sink="sql",
    ).model_copy(update={"target_hash": target_hash})
    raw = make_raw(AnalyzerEngine.TAINT).model_copy(
        update={
            "target_type": TargetType.MCP_REMOTE,
            "target_hash": target_hash,
            "taint_path": path,
        }
    )
    static = AdapterRegistry().adapt(raw)
    candidate = DynamicTestCandidate(
        candidate_id="candidate-query",
        tool_name="lookup",
        parameter="query",
        static_rule_id=raw.rule_id,
        kind=DynamicTestKind.SQL,
        safety_constraints=("read-only query", "transaction rollback"),
        treatment_rule_id="TREAT-01",
        applicable_labels=("UNTRUSTED_EXTERNAL",),
        target_sink="sql",
        preconditions=("input is a string",),
        source_location=path.source.location,
        sink_location=path.sink.location,
        sink_type=path.sink.endpoint_type,
        root_cause=raw.root_cause,
        affected_asset=raw.affected_asset,
    )
    transport = FakeDynamicTransport((read_only_tool(name="lookup", parameter="query"),))

    result = DynamicMcpDetectionService(transport).scan(
        context,
        execution,
        now=now,
        candidates=(candidate,),
        static_findings=(static,),
    )

    bypassed = [
        finding
        for finding in result.findings
        if finding.taint_path is not None
        and any(step.proof_status is ProofStatus.BYPASSED for step in finding.taint_path.steps)
    ]
    assert bypassed
    assert all(finding.taint_path is not None for finding in bypassed)
    assert all(
        finding.taint_path.state is TaintState.TAINTED
        for finding in bypassed
        if finding.taint_path is not None
    )


def test_treatment_candidate_without_static_path_stays_pure_dynamic() -> None:
    context, execution, now = make_remote_context()
    candidate = DynamicTestCandidate(
        candidate_id="candidate-without-source",
        tool_name="lookup",
        parameter="query",
        static_rule_id="M-TAINT-SQL",
        kind=DynamicTestKind.SQL,
        safety_constraints=("read-only query",),
        treatment_rule_id="TREAT-MISSING",
        applicable_labels=("USER_CONTROLLED",),
        target_sink="sql",
        preconditions=("input is a string",),
        source_location="server.py:10:query",
        sink_location="server.py:20:execute",
        sink_type="sql",
        root_cause="unsafe_query",
        affected_asset="tool:lookup",
    )

    result = DynamicMcpDetectionService(
        FakeDynamicTransport((read_only_tool(name="lookup", parameter="query"),))
    ).scan(context, execution, now=now, candidates=(candidate,))

    assert result.findings
    assert not any(
        finding.taint_path is not None
        and any(step.proof_status is ProofStatus.BYPASSED for step in finding.taint_path.steps)
        for finding in result.findings
    )
