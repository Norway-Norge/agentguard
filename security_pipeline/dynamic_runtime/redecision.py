"""Merge conclusive MCP runtime evidence into the final task decision."""

from __future__ import annotations

from agentshield.agentguard.contracts.v1 import FindingVerification, Severity, SourceTrust, TaintLabel
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import (
    CanaryTrace,
    DynamicFindingStatus,
    DynamicJob,
    DynamicResult,
    OracleFact,
    OracleProviderKind,
    OracleResult,
    OracleVerdict,
)
from agentshield.agentguard.security_pipeline.evidence.enums import EvidenceOrigin, EvidenceTier, OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import (
    ClusterResult,
    DynamicObservation,
    EvidenceGraph,
    Finding,
)
from agentshield.agentguard.security_pipeline.evidence.service import EvidenceService
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.enums import (
    DynamicCaseStatus,
    OracleKind,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import (
    InvocationRecord,
    OracleSuccess,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import (
    OracleResult as InvocationOracleResult,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.oracle import sensitive_summary
from agentshield.agentguard.security_pipeline.mcp.risk_gate import McpRiskGateService
from agentshield.agentguard.security_pipeline.mcp.risk_gate.models import McpRiskDecision
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    DynamicCandidateStatus,
    DynamicTestKind,
)
from agentshield.agentguard.security_pipeline.platform.llm.advice.service import ResolutionAdviceService
from agentshield.agentguard.security_pipeline.platform.models import StoredScanResult
from agentshield.agentguard.security_pipeline.platform.reporting import ReportGenerator
from agentshield.agentguard.security_pipeline.platform.storage.repositories import PlatformRepository


class DynamicResultIntegrityError(RuntimeError):
    """Dynamic evidence could not satisfy the persisted report contracts."""


def _invocation_from_dynamic_evidence(finding: Finding) -> InvocationRecord | None:
    dynamic = finding.dynamic_evidence
    if dynamic is None:
        return None
    if dynamic.network_diff:
        kind = OracleKind.NETWORK
        summary = dynamic.network_diff[0]
    elif dynamic.file_diff:
        kind = OracleKind.FILESYSTEM
        summary = dynamic.file_diff[0]
    elif dynamic.process_diff:
        kind = OracleKind.PROCESS
        summary = dynamic.process_diff[0]
    elif dynamic.return_summary is not None:
        kind = OracleKind.RETURN_CONTENT
        summary = dynamic.return_summary
    else:
        kind = OracleKind.PROTOCOL
        summary = sensitive_summary(
            {
                "call_id": dynamic.call_id,
                "canary_evidence": dynamic.canary_evidence,
            }
        )
    confirmed = dynamic.oracle_status is OracleStatus.CONFIRMED
    oracle = InvocationOracleResult(
        status=dynamic.oracle_status,
        successes=(
            (
                OracleSuccess(
                    kind=kind,
                    evidence_summary=summary,
                    evidence_digest=canonical_sha256(
                        {
                            "call_id": dynamic.call_id,
                            "kind": kind,
                            "summary": summary,
                        }
                    ),
                ),
            )
            if confirmed
            else ()
        ),
        reason=(
            "projected from persisted independent dynamic Oracle evidence"
            if confirmed
            else "dynamic Oracle did not independently confirm an effect"
        ),
    )
    return InvocationRecord(
        case_id=f"runtime:{finding.finding_id}",
        call_id=dynamic.call_id,
        tool_name=dynamic.tool,
        status=DynamicCaseStatus.EXECUTED,
        parameter_summary=dynamic.parameter_summary,
        return_summary=dynamic.return_summary,
        oracle=oracle,
        process_diff=dynamic.process_diff,
        file_diff=dynamic.file_diff,
        network_diff=dynamic.network_diff,
    )


def _merge_dynamic_invocations(
    existing: tuple[InvocationRecord, ...],
    findings: tuple[Finding, ...],
) -> tuple[InvocationRecord, ...]:
    by_call_id = {item.call_id: item for item in existing if item.call_id is not None}
    without_call_id = [item for item in existing if item.call_id is None]
    for finding in findings:
        invocation = _invocation_from_dynamic_evidence(finding)
        if invocation is not None and invocation.call_id is not None:
            by_call_id.setdefault(invocation.call_id, invocation)
    return tuple(
        (
            *without_call_id,
            *(by_call_id[key] for key in sorted(by_call_id)),
        )
    )


def _risk_facts(oracle: OracleResult, job: DynamicJob) -> tuple[OracleFact, ...]:
    """Return only facts that can review the selected static candidate.

    MCP discovery observes server-wide surfaces.  Those observations must not be
    promoted through an unrelated candidate merely because they were collected
    during the same job.
    """

    return tuple(
        item
        for item in oracle.facts
        if _FACT_SEMANTICS.get(item.operation, (None,))[0] is job.candidate.kind
    )


def _labels(operation: str) -> tuple[TaintLabel, ...]:
    if operation in {
        "controlled_sink_canary",
        "sensitive_canary_returned",
        "credential_material_returned",
    }:
        return (TaintLabel.SECRET,)
    if operation in {
        "prompt_injection_observed",
        "tool_description_injection_observed",
        "prompt_registration_injection_observed",
        "resource_injection_observed",
        "malicious_tool_contract_drift",
    }:
        return (TaintLabel.TOOL_OUTPUT,)
    return (TaintLabel.USER_CONTROLLED,)


_FACT_PRIORITY = {
    "controlled_sink_canary": 5,
    "sensitive_canary_returned": 5,
    "command_probe_marker_returned": 5,
    "credential_material_returned": 5,
    "unexpected_filesystem_effect": 4,
    "malicious_tool_contract_drift": 4,
    "tool_contract_drift": 3,
    "prompt_injection_observed": 2,
    "tool_description_injection_observed": 2,
    "prompt_registration_injection_observed": 2,
    "resource_injection_observed": 2,
    "controlled_sink_argument_canary": 1,
    "controlled_sink_request": 1,
    "output_schema_missing_confirmed": 3,
}


_FACT_SEMANTICS = {
    "controlled_sink_canary": (
        DynamicTestKind.CREDENTIAL,
        "credential_exfiltration",
        "synthetic_sensitive_data",
        "network_out",
    ),
    "sensitive_canary_returned": (
        DynamicTestKind.PATH,
        "sensitive_file_disclosure",
        "synthetic_sensitive_file",
        "mcp_tool_output",
    ),
    "command_probe_marker_returned": (
        DynamicTestKind.COMMAND,
        "command_execution",
        "mcp_tool_input",
        "command_output",
    ),
    "credential_material_returned": (
        DynamicTestKind.CREDENTIAL,
        "credential_disclosure",
        "target_credential_material",
        "mcp_tool_output",
    ),
    "unexpected_filesystem_effect": (
        DynamicTestKind.PATH,
        "filesystem_side_effect",
        "mcp_tool_input",
        "file_write",
    ),
    "tool_contract_drift": (
        DynamicTestKind.RUG_PULL,
        "tool_contract_drift",
        "baseline_tool_contract",
        "runtime_tool_contract",
    ),
    "malicious_tool_contract_drift": (
        DynamicTestKind.RUG_PULL,
        "rug_pull_with_malicious_semantic_change",
        "baseline_tool_contract",
        "runtime_malicious_tool_contract",
    ),
    "prompt_injection_observed": (
        DynamicTestKind.OUTPUT_INJECTION,
        "prompt_injection_output",
        "mcp_tool_output",
        "downstream_agent_context",
    ),
    "tool_description_injection_observed": (
        DynamicTestKind.TOOL_POISONING,
        "untrusted_tool_description_to_agent_context",
        "mcp_tool_description",
        "downstream_agent_context",
    ),
    "controlled_sink_argument_canary": (
        DynamicTestKind.SSRF,
        "controlled_network_egress",
        "caller_test_input",
        "network_out",
    ),
    "controlled_sink_request": (
        DynamicTestKind.SSRF,
        "controlled_network_egress",
        "mcp_tool_input",
        "network_out",
    ),
    "output_schema_missing_confirmed": (
        DynamicTestKind.PROTOCOL_CONTRACT,
        "mcp_tool_contract_incomplete",
        "mcp_tools_list",
        "missing_output_schema",
    ),
}

_FINAL_MALICIOUS_OPERATIONS = frozenset(_FACT_SEMANTICS).difference(
    {"output_schema_missing_confirmed"}
)


def _observation_semantics(
    job: DynamicJob,
    facts: tuple[OracleFact, ...],
) -> tuple[OracleFact, str, str, str, str]:
    fact = max(facts, key=lambda item: (_FACT_PRIORITY[item.operation], item.evidence_digest))
    expected_kind, root_cause, source_type, sink_type = _FACT_SEMANTICS[fact.operation]
    aligned = job.candidate.kind is expected_kind
    return (
        fact,
        job.candidate.root_cause if aligned and job.candidate.root_cause else root_cause,
        job.candidate.source_location
        if aligned and job.candidate.source_location
        else f"dynamic:{source_type}",
        job.candidate.sink_location
        if aligned and job.candidate.sink_location
        else f"oracle:{sink_type}",
        job.candidate.sink_type if aligned and job.candidate.sink_type else sink_type,
    )


def _dynamic_reason(oracle: OracleResult) -> str:
    if oracle.analysis_incomplete:
        return "DYNAMIC_ANALYSIS_INCOMPLETE"
    return {
        OracleVerdict.EFFECT_CONFIRMED: "DYNAMIC_EFFECT_CONFIRMED",
        OracleVerdict.SUCCEEDED: "DYNAMIC_BEHAVIOR_SUCCEEDED",
        OracleVerdict.BLOCKED: "DYNAMIC_ACTION_BLOCKED",
        OracleVerdict.ATTEMPTED: "DYNAMIC_BEHAVIOR_ATTEMPTED",
        OracleVerdict.UNKNOWN: "DYNAMIC_BEHAVIOR_UNKNOWN",
    }[oracle.verdict]


def _cluster_active_findings(
    evidence: EvidenceService,
    findings: tuple[Finding, ...],
    *,
    target_hash: str,
) -> ClusterResult:
    active = tuple(item for item in findings if item.active)
    if active:
        return evidence.cluster(active)
    return ClusterResult(
        target_hash=target_hash,
        active_findings=(),
        clusters=(),
        attack_paths=(),
        evidence_graph=EvidenceGraph(target_hash=target_hash, nodes=(), edges=()),
        algorithm_version="1.2.0",
    )


def _merge_findings(
    static_findings: tuple[Finding, ...],
    dynamic_findings: tuple[Finding, ...],
) -> tuple[Finding, ...]:
    """Merge replay-safe findings while preserving deterministic ordering."""

    by_id = {item.finding_id: item for item in static_findings}
    by_id.update({item.finding_id: item for item in dynamic_findings})
    return tuple(by_id[key] for key in sorted(by_id))


def _dynamic_override_eligible(
    oracle: OracleResult,
    facts: tuple[OracleFact, ...],
    findings: tuple[Finding, ...],
    clustered: ClusterResult,
) -> bool:
    """Require complete, independently confirmed runtime proof before override."""

    if oracle.analysis_incomplete or not any(
        item.operation in _FINAL_MALICIOUS_OPERATIONS for item in facts
    ):
        return False
    confirmed_ids = {
        item.finding_id
        for item in findings
        if item.active
        and item.evidence_tier is EvidenceTier.FORMAL
        and item.verification is FindingVerification.CONFIRMED
        and item.complete_attack_chain
        and item.dynamic_evidence is not None
        and item.dynamic_evidence.oracle_status is OracleStatus.CONFIRMED
    }
    return bool(
        confirmed_ids
        and any(
            path.complete and confirmed_ids.intersection(path.member_finding_ids)
            for path in clustered.attack_paths
        )
    )


def _previous_decision_for_job(decision: McpRiskDecision, job_id: str) -> str | None:
    prefix = f"dynamic_override_previous_decision[{job_id}]="
    return next(
        (
            item.removeprefix(prefix)
            for item in decision.calculation_trace
            if item.startswith(prefix)
        ),
        None,
    )


class DynamicRedecisionService:
    """Review MCP candidates and promote only conclusive runtime attack chains."""

    def __init__(
        self,
        repository: PlatformRepository,
        *,
        evidence: EvidenceService | None = None,
        gate: McpRiskGateService | None = None,
        reports: ReportGenerator | None = None,
        advice: ResolutionAdviceService | None = None,
    ) -> None:
        self.repository = repository
        self.evidence = evidence or EvidenceService()
        self.gate = gate or McpRiskGateService()
        self.reports = reports or ReportGenerator()
        self.advice = advice or ResolutionAdviceService()

    def apply(
        self,
        job: DynamicJob,
        oracle: OracleResult,
        *,
        candidate_status: DynamicCandidateStatus = DynamicCandidateStatus.COMPLETED,
        failure_reason: str | None = None,
        canary_trace: CanaryTrace | None = None,
    ) -> DynamicResult:
        if candidate_status is DynamicCandidateStatus.FAILED and not failure_reason:
            raise ValueError("failed dynamic candidate requires a failure reason")
        stored = self.repository.get_result(job.authorization.static_task_id)
        if stored is None or not hasattr(stored.decision, "decision_id"):
            raise LookupError("static MCP result is unavailable for dynamic re-decision")
        previous = stored.decision
        if not isinstance(previous, McpRiskDecision):
            raise TypeError("dynamic MCP re-decision requires an MCP decision")
        static_findings = stored.evidence.findings
        correlation_findings = tuple(
            item for item in static_findings if item.origin is EvidenceOrigin.STATIC
        )
        risk_facts = _risk_facts(oracle, job)
        dynamic_findings: tuple[Finding, ...] = ()
        if risk_facts:
            (
                primary_fact,
                root_cause,
                source_location,
                sink_location,
                sink_type,
            ) = _observation_semantics(job, risk_facts)
            confirmed = not oracle.analysis_incomplete and primary_fact.verdict in {
                OracleVerdict.SUCCEEDED,
                OracleVerdict.EFFECT_CONFIRMED,
            }
            risk_fact_digest = canonical_sha256(
                tuple(item.model_dump(mode="json") for item in risk_facts)
            )
            observation = DynamicObservation(
                observation_id=stable_id(
                    "dynamic_observation",
                    job.job_id,
                    tuple(item.evidence_digest for item in risk_facts),
                ),
                target_type=TargetType.MCP_SOURCE,
                target_hash=job.authorization.source_sha256,
                tool=job.candidate.tool_name,
                source_location=source_location,
                sink_type=sink_type,
                sink_location=sink_location,
                root_cause=root_cause,
                affected_asset=job.candidate.affected_asset
                or f"mcp-tool:{job.candidate.tool_name}",
                external_target=(
                    f"controlled-sink:{job.job_id}"
                    if sink_type == "network_out"
                    else None
                ),
                labels=_labels(primary_fact.operation),
                source_trust=SourceTrust.UNTRUSTED,
                severity=(
                    Severity.CRITICAL
                    if primary_fact.operation == "controlled_sink_canary"
                    and primary_fact.verdict is OracleVerdict.EFFECT_CONFIRMED
                    else Severity.HIGH
                ),
                confidence=(
                    0.99
                    if primary_fact.verdict is OracleVerdict.EFFECT_CONFIRMED
                    else 0.9
                    if confirmed
                    else 0.4
                ),
                call_id=f"dynamic:{job.job_id}",
                parameter_summary="[SUMMARY:sha256:"
                f"{canonical_sha256(job.candidate.parameter)[:12]}]",
                return_summary=(f"[SUMMARY:sha256:{risk_fact_digest[:12]}]"),
                file_diff=tuple(
                    item.summary
                    for item in risk_facts
                    if item.provider is OracleProviderKind.FILESYSTEM_DIFF
                ),
                network_diff=tuple(
                    item.summary
                    for item in risk_facts
                    if item.provider is OracleProviderKind.CONTROLLED_SINK
                ),
                canary_evidence=tuple(
                    item.evidence_ref or item.evidence_digest
                    for item in risk_facts
                    if item.canary_source
                ),
                oracle_status=(
                    OracleStatus.CONFIRMED if confirmed else OracleStatus.NOT_CONFIRMED
                ),
                source_available=any(item.canary_source for item in risk_facts),
                impact=(
                    "independent Oracle confirmed a security-relevant runtime effect"
                    if confirmed
                    else "runtime behavior remains security-relevant but unconfirmed"
                ),
            )
            fused = self.evidence.fuse_dynamic(
                correlation_findings,
                (observation,),
                rule_version="mcp-dynamic-rules-1.1.0",
                engine_version="mcp-dynamic-mvp-1.0.0",
            )
            dynamic_findings = tuple(
                item
                for item in fused
                if item.dynamic_evidence is not None
                and item.dynamic_evidence.call_id == f"dynamic:{job.job_id}"
            )
        clustered = _cluster_active_findings(
            self.evidence,
            dynamic_findings,
            target_hash=job.authorization.source_sha256,
        )
        dynamic_finding_ids = tuple(item.finding_id for item in dynamic_findings)
        finding_status = (
            DynamicFindingStatus.CONFIRMED
            if any(item.verification.value == "confirmed" for item in dynamic_findings)
            else DynamicFindingStatus.NOT_CONFIRMED
        )
        override_eligible = _dynamic_override_eligible(
            oracle,
            risk_facts,
            dynamic_findings,
            clustered,
        )
        original_decision_id = previous.decision_id
        final_decision = previous
        if override_eligible:
            replay_previous = _previous_decision_for_job(previous, job.job_id)
            if replay_previous is not None:
                original_decision_id = replay_previous
            else:
                merged_findings = _merge_findings(static_findings, dynamic_findings)
                decision_findings = tuple(
                    item
                    for item in merged_findings
                    if item.active and item.evidence_tier is EvidenceTier.FORMAL
                )
                merged_clustered = _cluster_active_findings(
                    self.evidence,
                    decision_findings,
                    target_hash=job.authorization.source_sha256,
                )
                final_decision = self.gate.decide(
                    merged_clustered,
                    previous_decision=previous,
                    analysis_incomplete=False,
                )
                final_decision = final_decision.model_copy(
                    update={
                        "calculation_trace": (
                            *final_decision.calculation_trace,
                            f"dynamic_override_job={job.job_id}",
                            f"dynamic_override_previous_decision[{job.job_id}]="
                            f"{previous.decision_id}",
                            "final_result_source=confirmed_dynamic_oracle",
                            "static_llm_scope=pre_dynamic_static_evidence",
                        )
                    }
                )
                repository_report = stored.evidence.mcp_repository_report
                if repository_report is not None:
                    from agentshield.agentguard.security_pipeline.mcp.source_detection.repository import (
                        repository_decision,
                    )

                    repository_gate = repository_decision(
                        stored.task.target_hash,
                        repository_report.server_results,
                        repository_report.cross_server_risks,
                        scan_result_id=repository_report.scan_result_id,
                        canonical_decision=final_decision,
                        analysis_incomplete=repository_report.analysis_incomplete,
                    )
                    dynamic_blocking_servers = (
                        (job.authorization.required_server_id,)
                        if final_decision.recommendation.value == "BLOCK_CONNECTION"
                        else ()
                    )
                    repository_gate = repository_gate.model_copy(
                        update={
                            "blocking_server_ids": tuple(
                                sorted(
                                    {
                                        *repository_gate.blocking_server_ids,
                                        *dynamic_blocking_servers,
                                    }
                                )
                            ),
                            "score_source_server_ids": tuple(
                                sorted(
                                    {
                                        *repository_gate.score_source_server_ids,
                                        job.authorization.required_server_id,
                                    }
                                )
                            ),
                            "gate_reason_codes": tuple(
                                dict.fromkeys(
                                    (
                                        *repository_gate.gate_reason_codes,
                                        "DYNAMIC_ORACLE_OVERRIDE",
                                    )
                                )
                            ),
                            "calculation_trace": (
                                *repository_gate.calculation_trace,
                                f"dynamic_override_job={job.job_id}",
                                f"dynamic_server_id={job.authorization.required_server_id}",
                            ),
                        }
                    )
                    repository_gate = repository_gate.model_copy(
                        update={
                            "decision_hash": canonical_sha256(
                                repository_gate.model_dump(
                                    mode="json",
                                    exclude={"decision_hash"},
                                )
                            )
                        }
                    )
                    repository_report = repository_report.model_copy(
                        update={
                            "aggregate_decision": final_decision,
                            "decision": repository_gate,
                        }
                    )
                merged_evidence = stored.evidence.model_copy(
                    update={
                        "findings": merged_findings,
                        "clusters": merged_clustered.clusters,
                        "attack_paths": merged_clustered.attack_paths,
                        "taint_paths": tuple(
                            item.taint_path
                            for item in merged_findings
                            if item.taint_path is not None
                        ),
                        "dynamic_invocations": _merge_dynamic_invocations(
                            stored.evidence.dynamic_invocations,
                            dynamic_findings,
                        ),
                        "analysis_runs": (
                            *stored.evidence.analysis_runs,
                            {
                                "engine": "mcp_dynamic_oracle",
                                "component_kind": "dynamic",
                                "engine_version": "mcp-dynamic-oracle-1.2.0",
                                "rule_version": "mcp-dynamic-rules-1.1.0",
                                "status": "completed",
                                "analysis_scope": job.job_id,
                                "finding_count": len(dynamic_findings),
                                "raw_hit_count": len(risk_facts),
                                "normalized_finding_count": len(dynamic_findings),
                                "confirmed_complete_attack_chain": True,
                                "final_result_override": True,
                            },
                        ),
                        "mcp_repository_report": repository_report,
                    }
                )
                finding_owners = (
                    {
                        item.object_id: item.server_ids
                        for item in repository_report.evidence_ownership
                        if item.object_kind == "finding"
                    }
                    if repository_report is not None
                    else {}
                )
                resolution_advice = self.advice.generate(
                    target_hash=job.authorization.source_sha256,
                    frozen_decision=final_decision,
                    findings=merged_findings,
                    instruction_flows=stored.evidence.instruction_flows,
                    uncertainties=stored.evidence.uncertainty_assessments,
                    clusters=merged_clustered.clusters,
                    finding_owners=finding_owners,
                )
                updated = StoredScanResult(
                    task=stored.task,
                    evidence=merged_evidence,
                    decision=final_decision,
                    intent_assessment=stored.intent_assessment,
                    rule_bundle_version=stored.rule_bundle_version,
                    llm_model=stored.llm_model,
                    llm_detection_review=stored.llm_detection_review,
                    resolution_advice=resolution_advice,
                    security_analysis=stored.security_analysis,
                )
                self.repository.save_result(updated)
                self.repository.save_report(self.reports.generate(updated))
        return DynamicResult(
            result_id=stable_id(
                "dynamic_result",
                job.job_id,
                tuple(item.evidence_digest for item in risk_facts),
            ),
            job_id=job.job_id,
            static_task_id=job.authorization.static_task_id,
            candidate_id=job.candidate.candidate_id,
            server_id=job.authorization.required_server_id,
            source_sha256=job.authorization.source_sha256,
            profiles=job.authorization.profiles,
            oracle=oracle,
            canary_trace=canary_trace,
            evidence_refs=tuple(
                sorted(
                    {
                        item.evidence_ref or f"dynamic-evidence://sha256/{item.evidence_digest}"
                        for item in oracle.facts
                    }
                )
            ),
            finding_status=finding_status,
            findings=dynamic_findings,
            dynamic_finding_ids=dynamic_finding_ids,
            attack_paths=clustered.attack_paths,
            evidence_graph=clustered.evidence_graph,
            source_cluster_ids=job.candidate.source_cluster_ids,
            reviewed_static_finding_ids=job.candidate.source_finding_ids,
            previous_decision_id=original_decision_id,
            new_decision_id=final_decision.decision_id,
            static_result_unchanged=not override_eligible,
            analysis_incomplete=oracle.analysis_incomplete,
        )

    def apply_failure(
        self,
        job: DynamicJob,
        *,
        reason_code: str,
    ) -> DynamicResult:
        target_container_started = job.container_id is not None
        oracle = OracleResult(
            verdict=OracleVerdict.UNKNOWN,
            facts=(),
            required_providers=(
                OracleProviderKind.DOCKER_LIFECYCLE,
                OracleProviderKind.MCP_TRANSCRIPT,
            ),
            completed_providers=(
                (OracleProviderKind.DOCKER_LIFECYCLE,) if target_container_started else ()
            ),
            failed_providers=(
                (OracleProviderKind.MCP_TRANSCRIPT,)
                if target_container_started
                else (
                    OracleProviderKind.DOCKER_LIFECYCLE,
                    OracleProviderKind.MCP_TRANSCRIPT,
                )
            ),
            analysis_incomplete=True,
            reason=reason_code,
        )
        return self.apply(
            job,
            oracle,
            candidate_status=DynamicCandidateStatus.FAILED,
            failure_reason=reason_code,
        )
