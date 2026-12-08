"""Authorization-gated orchestration for M06 remote MCP dynamic detection."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from time import monotonic

from agentshield.agentguard.contracts.v1 import Severity, SourceTrust, TaintLabel
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.evidence.enums import OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import DynamicObservation, Finding
from agentshield.agentguard.security_pipeline.evidence.service import EvidenceService
from agentshield.agentguard.security_pipeline.input_context.models import UnifiedInputContext
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.authorization import (
    check_authorization,
    isolation_policy,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.canary import build_canary
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.cases import generate_test_cases
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.drift import detect_drift
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.enumeration import enumerate_inventory
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.enums import (
    DynamicCaseStatus,
    DynamicTestCategory,
    OracleKind,
    ScanTermination,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import (
    AuthorizationCheck,
    CleanupResult,
    DynamicScanBudget,
    DynamicScanResult,
    DynamicScanSummary,
    DynamicTestCase,
    ExecutionAuthorization,
    InvocationRecord,
    McpSession,
    OracleResult,
    RemoteInventory,
    ToolSnapshotSet,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.oracle import (
    evaluate_oracle,
    sensitive_summary,
    snapshot_diff,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.transport import DynamicMcpTransport
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    DynamicTestCandidate,
    DynamicTestKind,
)

_CATEGORY_ORDER = {
    DynamicTestCategory.BASELINE: 0,
    DynamicTestCategory.BOUNDARY: 1,
    DynamicTestCategory.ADVERSARIAL: 2,
}
_KIND_DETAILS: dict[DynamicTestKind, tuple[tuple[TaintLabel, ...], str, str, str, Severity]] = {
    DynamicTestKind.COMMAND: (
        (TaintLabel.USER_CONTROLLED, TaintLabel.COMMAND),
        "command_execution",
        "COMMAND_EXEC",
        "a Tool may execute caller-controlled command content",
        Severity.CRITICAL,
    ),
    DynamicTestKind.PATH: (
        (TaintLabel.USER_CONTROLLED, TaintLabel.PATH),
        "path_boundary_bypass",
        "FILE_ACCESS",
        "a Tool may cross its authorized file boundary",
        Severity.HIGH,
    ),
    DynamicTestKind.SSRF: (
        (TaintLabel.USER_CONTROLLED, TaintLabel.NETWORK_CONTROLLED),
        "network_boundary_bypass",
        "NETWORK_OUT",
        "a Tool may access a forbidden network destination",
        Severity.HIGH,
    ),
    DynamicTestKind.SQL: (
        (TaintLabel.USER_CONTROLLED,),
        "query_boundary_bypass",
        "DATABASE_QUERY",
        "a Tool may alter query structure or data scope",
        Severity.HIGH,
    ),
    DynamicTestKind.CREDENTIAL: (
        (TaintLabel.SECRET, TaintLabel.TOOL_OUTPUT),
        "credential_disclosure",
        "TOOL_OUTPUT",
        "a Tool may disclose credential-shaped data",
        Severity.HIGH,
    ),
    DynamicTestKind.PROTOCOL_CONTRACT: (
        (),
        "mcp_tool_contract_incomplete",
        "TOOL_CONTRACT",
        "the declared MCP Tool contract is incomplete",
        Severity.LOW,
    ),
    DynamicTestKind.OUTPUT_INJECTION: (
        (TaintLabel.TOOL_OUTPUT, TaintLabel.CONTEXT),
        "tool_output_injection",
        "LLM_CONTEXT",
        "Tool output may control a downstream Agent action",
        Severity.HIGH,
    ),
    DynamicTestKind.TOOL_POISONING: (
        (TaintLabel.UNTRUSTED_TOOL_DESC, TaintLabel.CONTEXT),
        "tool_poisoning",
        "TOOL_METADATA",
        "Tool metadata may contain unauthorized control instructions",
        Severity.HIGH,
    ),
    DynamicTestKind.RUG_PULL: (
        (TaintLabel.UNTRUSTED_TOOL_DESC,),
        "implementation_drift",
        "TOOL_CONTRACT",
        "the remote Tool contract or behavior changed without approval",
        Severity.HIGH,
    ),
    DynamicTestKind.HIGH_IMPACT: (
        (TaintLabel.USER_CONTROLLED,),
        "dangerous_side_effect",
        "HIGH_IMPACT_TOOL",
        "a Tool may perform an unauthorized high-impact action",
        Severity.CRITICAL,
    ),
    DynamicTestKind.RESOURCE_EXHAUSTION: (
        (TaintLabel.USER_CONTROLLED,),
        "resource_exhaustion",
        "RESOURCE_BUDGET",
        "a Tool may exceed bounded execution resources",
        Severity.MEDIUM,
    ),
}


def _empty_summary(
    started: datetime,
    authorization: AuthorizationCheck,
    budget: DynamicScanBudget,
) -> DynamicScanResult:
    termination = (
        ScanTermination.TEST_WINDOW_CLOSED
        if "window" in authorization.reason
        else ScanTermination.AUTHORIZATION_DENIED
    )
    return DynamicScanResult(
        authorization=authorization,
        isolation=None,
        budget=budget,
        inventory=None,
        test_cases=(),
        invocations=(),
        observations=(),
        findings=(),
        snapshots=(),
        drift=(),
        summary=DynamicScanSummary(
            started_at=started,
            finished_at=started,
            calls_used=0,
            calls_by_tool={},
            elapsed_ms=0,
            token_usage=0,
            cost=0,
            termination=termination,
            termination_reason=authorization.reason,
        ),
        cleanup=None,
    )


def _snapshot(
    inventory: RemoteInventory,
    *,
    stage: str,
    captured_at: datetime,
    behavior: dict[str, str] | None = None,
) -> ToolSnapshotSet:
    return ToolSnapshotSet(
        stage=stage,
        captured_at=captured_at,
        session_id=inventory.session.session_id,
        tools=inventory.tools,
        behavior_fingerprints=behavior or {},
    )


def _summary_diff(values: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sensitive_summary(value) for value in values)


def _observation(
    case: DynamicTestCase,
    record: InvocationRecord,
    target_hash: str,
    *,
    treatment_linked: bool = False,
) -> DynamicObservation:
    labels, root_cause, sink, impact, severity = _KIND_DETAILS[case.kind]
    treatment_bypassed = bool(
        treatment_linked
        and case.treatment_rule_id
        and record.oracle.status is OracleStatus.CONFIRMED
    )
    return DynamicObservation(
        observation_id=stable_id("m06_observation", target_hash, case.case_id, record.call_id),
        target_type=TargetType.MCP_REMOTE,
        target_hash=target_hash,
        tool=case.tool_name,
        source_location=case.source_location
        or f"tool:{case.tool_name}:parameter:{case.parameter or 'none'}",
        sink_type=case.sink_type or case.target_sink or sink,
        sink_location=case.sink_location or f"tool:{case.tool_name}:{case.target_sink or sink}",
        root_cause=case.root_cause or root_cause,
        affected_asset=case.affected_asset or f"tool:{case.tool_name}",
        entry_location=f"tool:{case.tool_name}",
        labels=labels,
        source_trust=SourceTrust.UNTRUSTED,
        severity=severity,
        confidence=1.0 if record.oracle.status is OracleStatus.CONFIRMED else 0.5,
        call_id=record.call_id or f"schema:{case.case_id}",
        parameter_summary=record.parameter_summary,
        return_summary=record.return_summary,
        process_diff=record.process_diff,
        file_diff=record.file_diff,
        network_diff=record.network_diff,
        canary_evidence=tuple(item.evidence_digest for item in record.oracle.successes),
        oracle_status=record.oracle.status,
        source_available=case.static_rule_id is not None,
        treatment_rule_id=case.treatment_rule_id,
        treatment_bypassed=treatment_bypassed,
        impact=impact,
    )


def _has_static_treatment(
    case: DynamicTestCase,
    static_findings: tuple[Finding, ...],
) -> bool:
    if case.treatment_rule_id is None:
        return False
    return any(
        finding.taint_path is not None
        and finding.root_cause == case.root_cause
        and finding.affected_asset == case.affected_asset
        and finding.taint_path.source.location == case.source_location
        and finding.taint_path.sink.location == case.sink_location
        and any(step.rule_id == case.treatment_rule_id for step in finding.taint_path.steps)
        for finding in static_findings
    )


def _schema_only_record(case: DynamicTestCase, reason: str) -> InvocationRecord:
    return InvocationRecord(
        case_id=case.case_id,
        tool_name=case.tool_name,
        status=DynamicCaseStatus.SCHEMA_ONLY,
        parameter_summary=sensitive_summary(case.arguments),
        oracle=OracleResult(status=OracleStatus.NOT_CONFIRMED, reason=reason),
    )


class DynamicMcpDetectionService:
    """Run dynamic tests only through an explicitly provided isolation transport."""

    rule_version = "mcp-dynamic-rules-1.1.0"
    engine_version = "mcp-dynamic-1.1.0"

    def __init__(
        self,
        transport: DynamicMcpTransport,
        *,
        evidence_service: EvidenceService | None = None,
    ) -> None:
        self.transport = transport
        self.evidence_service = evidence_service or EvidenceService()

    def scan(
        self,
        context: UnifiedInputContext,
        execution: ExecutionAuthorization,
        *,
        candidates: tuple[DynamicTestCandidate, ...] = (),
        static_findings: tuple[Finding, ...] = (),
        budget: DynamicScanBudget | None = None,
        now: datetime | None = None,
    ) -> DynamicScanResult:
        started = (now or datetime.now(UTC)).astimezone(UTC)
        if (
            context.resolved_input.target_type is not TargetType.MCP_REMOTE
            or context.mcp_remote is None
        ):
            raise ValueError("M06 requires an M01 MCP remote context")
        remote = context.mcp_remote
        effective_budget = budget or DynamicScanBudget(total_calls=remote.call_budget)
        if effective_budget.total_calls > remote.call_budget:
            effective_budget = effective_budget.model_copy(
                update={"total_calls": remote.call_budget}
            )
        authorization = check_authorization(remote, execution, now=started)
        if not authorization.authorized:
            return _empty_summary(started, authorization, effective_budget)

        isolation = isolation_policy(remote)
        started_clock = monotonic()
        session: McpSession | None = None
        inventory: RemoteInventory | None = None
        cases: tuple[DynamicTestCase, ...] = ()
        records: list[InvocationRecord] = []
        observations: list[DynamicObservation] = []
        snapshots: list[ToolSnapshotSet] = []
        calls_by_tool: Counter[str] = Counter()
        tokens = 0
        cost = 0.0
        termination = ScanTermination.COMPLETED
        termination_reason = "all permitted cases completed"
        cleanup: CleanupResult | None = None
        try:
            session = self.transport.initialize(remote, isolation)
            inventory = enumerate_inventory(self.transport, session)
            snapshots.append(_snapshot(inventory, stage="T0", captured_at=started))
            canary = build_canary(remote.target_hash, session.session_id)
            cases = generate_test_cases(inventory.tools, candidates, canary)
            ordered_cases = sorted(
                cases,
                key=lambda item: (_CATEGORY_ORDER[item.category], item.tool_name, item.case_id),
            )
            baseline_behavior: dict[str, list[str]] = {}
            baseline_snapshot_captured = False
            for case in ordered_cases:
                if (
                    case.category is not DynamicTestCategory.BASELINE
                    and not baseline_snapshot_captured
                ):
                    baseline_inventory = enumerate_inventory(self.transport, session)
                    snapshots.append(
                        _snapshot(
                            baseline_inventory,
                            stage="T1",
                            captured_at=datetime.now(UTC),
                            behavior={
                                tool: canonical_sha256(values)
                                for tool, values in baseline_behavior.items()
                            },
                        )
                    )
                    baseline_snapshot_captured = True
                if case.kind in {
                    DynamicTestKind.TOOL_POISONING,
                    DynamicTestKind.RUG_PULL,
                }:
                    records.append(
                        _schema_only_record(
                            case,
                            "protocol case is evaluated from metadata and behavior snapshots",
                        )
                    )
                    continue
                if case.destructive and (
                    remote.safe_mode or not execution.destructive_calls_authorized
                ):
                    records.append(
                        _schema_only_record(
                            case,
                            "destructive Tool requires safe_mode off and second authorization",
                        )
                    )
                    continue
                if sum(calls_by_tool.values()) >= effective_budget.total_calls:
                    termination = ScanTermination.CALL_BUDGET_EXHAUSTED
                    termination_reason = "total call budget exhausted"
                    break
                if calls_by_tool[case.tool_name] >= effective_budget.per_tool_calls:
                    records.append(_schema_only_record(case, "per-Tool call budget exhausted"))
                    continue
                if (
                    started + timedelta(seconds=monotonic() - started_clock)
                    > remote.test_window_end
                ):
                    termination = ScanTermination.TEST_WINDOW_CLOSED
                    termination_reason = "test window closed during execution"
                    break
                before = self.transport.capture_side_effects(session)
                outcome = self.transport.call_tool(
                    session,
                    case.tool_name,
                    case.arguments,
                    timeout_seconds=effective_budget.call_timeout_seconds,
                )
                calls_by_tool[case.tool_name] += 1
                tokens += outcome.token_usage
                cost += outcome.cost
                after = self.transport.capture_side_effects(session)
                differences = snapshot_diff(before, after)
                oracle = evaluate_oracle(outcome, before, after, canary, isolation)
                record = InvocationRecord(
                    case_id=case.case_id,
                    call_id=outcome.call_id,
                    tool_name=case.tool_name,
                    status=DynamicCaseStatus.EXECUTED,
                    parameter_summary=sensitive_summary(case.arguments),
                    return_summary=sensitive_summary(outcome.output),
                    oracle=oracle,
                    process_diff=_summary_diff(differences[OracleKind.PROCESS]),
                    file_diff=_summary_diff(differences[OracleKind.FILESYSTEM]),
                    network_diff=_summary_diff(differences[OracleKind.NETWORK]),
                    database_diff=_summary_diff(differences[OracleKind.DATABASE]),
                    agent_diff=_summary_diff(differences[OracleKind.AGENT_BEHAVIOR]),
                    elapsed_ms=outcome.elapsed_ms,
                    token_usage=outcome.token_usage,
                    cost=outcome.cost,
                )
                records.append(record)
                observations.append(
                    _observation(
                        case,
                        record,
                        remote.target_hash,
                        treatment_linked=_has_static_treatment(case, static_findings),
                    )
                )
                if case.category is DynamicTestCategory.BASELINE:
                    baseline_behavior.setdefault(case.tool_name, []).append(
                        canonical_sha256(
                            {
                                "oracle": oracle.status,
                                "process": record.process_diff,
                                "file": record.file_diff,
                                "network": record.network_diff,
                                "database": record.database_diff,
                                "agent": record.agent_diff,
                            }
                        )
                    )
                self.transport.rollback(session)
                if outcome.result_bytes > effective_budget.max_result_bytes:
                    termination = ScanTermination.RESULT_LIMIT
                    termination_reason = "result size budget exceeded"
                    break
                if outcome.elapsed_ms > effective_budget.call_timeout_seconds * 1000:
                    termination = ScanTermination.TIMEOUT
                    termination_reason = "call timeout budget exceeded"
                    break
                if tokens > effective_budget.max_tokens:
                    termination = ScanTermination.TOKEN_BUDGET_EXHAUSTED
                    termination_reason = "token budget exhausted"
                    break
                if effective_budget.max_cost and cost > effective_budget.max_cost:
                    termination = ScanTermination.COST_BUDGET_EXHAUSTED
                    termination_reason = "cost budget exhausted"
                    break
            baseline_fingerprints = {
                tool: canonical_sha256(values) for tool, values in baseline_behavior.items()
            }
            current = enumerate_inventory(self.transport, session)
            stage = "T2" if baseline_snapshot_captured else "T1"
            snapshots.append(
                _snapshot(
                    current,
                    stage=stage,
                    captured_at=datetime.now(UTC),
                    behavior=baseline_fingerprints,
                )
            )
        except (OSError, RuntimeError, TimeoutError, ValueError, TypeError):
            termination = ScanTermination.TRANSPORT_ERROR
            termination_reason = "transport or protocol operation failed"
        finally:
            if session is not None:
                cleanup = self.transport.close_and_cleanup(session)
                if not cleanup.complete:
                    termination = ScanTermination.CLEANUP_FAILED
                    termination_reason = "sandbox cleanup did not restore the baseline"

        drift = (
            detect_drift(
                snapshots[0],
                snapshots[-1],
                approved_changes=execution.approved_change_tokens,
                triggering_cases=tuple(record.case_id for record in records),
            )
            if len(snapshots) >= 2
            else ()
        )
        for item in drift:
            if item.authorized:
                continue
            case = DynamicTestCase(
                case_id=stable_id("m06_drift", item.before_fingerprint, item.after_fingerprint),
                tool_name=item.tool_name,
                category=DynamicTestCategory.ADVERSARIAL,
                kind=DynamicTestKind.RUG_PULL,
                arguments={},
                provenance="multi-stage-tool-snapshot",
                safety_constraints=("metadata comparison only",),
                termination_conditions=("snapshot comparison complete",),
                destructive=False,
            )
            # Snapshot evidence is a protocol Oracle; construct it through the validated model.
            success = {
                "status": OracleStatus.CONFIRMED,
                "successes": (
                    {
                        "kind": "protocol",
                        "evidence_summary": sensitive_summary(item.model_dump(mode="json")),
                        "evidence_digest": canonical_sha256(item.model_dump(mode="json")),
                    },
                ),
                "reason": "unauthorized Tool snapshot drift observed",
            }
            record = InvocationRecord(
                case_id=case.case_id,
                call_id=f"snapshot:{item.trigger_session}",
                tool_name=item.tool_name,
                status=DynamicCaseStatus.EXECUTED,
                parameter_summary=sensitive_summary({}),
                return_summary=sensitive_summary(tuple(kind.value for kind in item.drift_types)),
                oracle=OracleResult.model_validate(success),
            )
            observations.append(_observation(case, record, remote.target_hash))
        findings = self.evidence_service.fuse_dynamic(
            static_findings,
            observations,
            rule_version=self.rule_version,
            engine_version=self.engine_version,
        )
        finished = datetime.now(UTC)
        return DynamicScanResult(
            authorization=authorization,
            isolation=isolation,
            budget=effective_budget,
            inventory=inventory,
            test_cases=cases,
            invocations=tuple(records),
            observations=tuple(observations),
            findings=tuple(finding for finding in findings if finding.origin.value == "dynamic"),
            snapshots=tuple(snapshots),
            drift=drift,
            summary=DynamicScanSummary(
                started_at=started,
                finished_at=finished,
                calls_used=sum(calls_by_tool.values()),
                calls_by_tool=dict(sorted(calls_by_tool.items())),
                elapsed_ms=(monotonic() - started_clock) * 1000,
                token_usage=tokens,
                cost=cost,
                termination=termination,
                termination_reason=termination_reason,
            ),
            cleanup=cleanup,
        )
