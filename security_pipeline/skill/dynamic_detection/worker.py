"""Independent worker for authorization-gated Skill dynamic jobs."""

from __future__ import annotations

import re
import secrets
import shutil
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
from typing import Any

import httpx
from loguru import logger

from agentshield.agentguard.contracts.v1 import FindingVerification
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.contracts import InstructionFlowContract
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import DynamicJob, DynamicJobStatus
from agentshield.agentguard.security_pipeline.dynamic_runtime.state_machine import DynamicJobStateMachine
from agentshield.agentguard.security_pipeline.dynamic_runtime.storage import SQLiteDynamicJobStore
from agentshield.agentguard.security_pipeline.platform.llm.advice.service import ResolutionAdviceService
from agentshield.agentguard.security_pipeline.platform.models import StoredScanResult
from agentshield.agentguard.security_pipeline.platform.reporting.reporters import ReportGenerator
from agentshield.agentguard.security_pipeline.platform.staging import StagedInputStore
from agentshield.agentguard.security_pipeline.platform.storage.repositories import PlatformRepository
from agentshield.agentguard.security_pipeline.skill.detection.content_security import (
    ContentNormalizer,
    ContentSegment,
    ExternalContentGateway,
    ExternalResourceSnapshot,
)
from agentshield.agentguard.security_pipeline.skill.detection.human_command import (
    analyze_human_delegated_command,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.action_contract import (
    build_skill_action_contract,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.agent_runner import ControlledAgentRunner
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.assessment import (
    build_unified_assessment,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.bindings import (
    bind_synthetic_resources,
    bind_synthetic_sinks,
    build_execution_steps,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.causality import (
    SkillRunEvidence,
    assess_skill_causality,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.code_probe import (
    SkillCodeProbe,
    SkillCodeProbeError,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.command_impact import (
    FAKE_TOOL_BUNDLE_VERSION,
    CommandImpactError,
    CommandImpactRunner,
    resolve_runtime_image_identity,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.feasibility import (
    evaluate_contract_feasibility,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.model_gateway import (
    AgentModelGateway,
    AgentModelSchemaError,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    CommandImpactObservation,
    CommandImpactProofLevel,
    CommandImpactSummary,
    ModelExecutionFingerprint,
    SkillActionContract,
    SkillActionDisposition,
    SkillAgentScenario,
    SkillAgentTurn,
    SkillBehaviorClass,
    SkillCanaryTrace,
    SkillCanaryTraceEdge,
    SkillCanaryTraceNode,
    SkillCandidateKind,
    SkillCausality,
    SkillCausalityAssessment,
    SkillContractFeasibility,
    SkillDynamicCandidate,
    SkillDynamicFinding,
    SkillDynamicFindingStatus,
    SkillDynamicResult,
    SkillDynamicVerdict,
    SkillDynamicVerdictCode,
    SkillExecutionMode,
    SkillInstructionContext,
    SkillOracleFact,
    SkillOracleLevel,
    SkillOracleProvider,
    SkillOracleProviderStatus,
    SkillPolicyAction,
    SkillRequestedAction,
    SkillScenarioOutcome,
    SkillScenarioRole,
    SkillSinkReceipt,
    SkillSyntheticResourceBinding,
    SkillSyntheticSinkBinding,
    SkillTaintEnvelope,
    SkillTaintProofLevel,
    SkillTaintState,
    SkillToolAction,
    SkillToolCallRecord,
    SkillTransformRecord,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.oracle import (
    SkillCompositeOracle,
    highest_level,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.redecision import (
    SkillDynamicRedecisionService,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.scenario_planner import (
    SkillScenarioPlanner,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.tool_broker import (
    SyntheticToolBroker,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.verdict import (
    evaluate_dynamic_verdict,
)


@dataclass(frozen=True)
class _ExecutionOutcome:
    running: DynamicJob
    facts: tuple[SkillOracleFact, ...]
    fingerprints: tuple[ModelExecutionFingerprint, ...] = ()
    scenarios: tuple[SkillAgentScenario, ...] = ()
    turns: tuple[SkillAgentTurn, ...] = ()
    calls: tuple[SkillToolCallRecord, ...] = ()
    traces: tuple[SkillCanaryTrace, ...] = ()
    taint_envelopes: tuple[SkillTaintEnvelope, ...] = ()
    transform_records: tuple[SkillTransformRecord, ...] = ()
    sink_receipts: tuple[SkillSinkReceipt, ...] = ()
    run_ids: tuple[str, ...] = ()
    scenario_outcomes: tuple[SkillScenarioOutcome, ...] = ()
    causality_assessments: tuple[SkillCausalityAssessment, ...] = ()
    dynamic_findings: tuple[SkillDynamicFinding, ...] = ()
    treatment_facts: tuple[SkillOracleFact, ...] = ()
    decision_facts: tuple[SkillOracleFact, ...] = ()
    analysis_complete: bool = False
    action_contract: SkillActionContract | None = None
    resource_bindings: tuple[SkillSyntheticResourceBinding, ...] = ()
    sink_bindings: tuple[SkillSyntheticSinkBinding, ...] = ()
    contract_feasibility: SkillContractFeasibility | None = None
    dynamic_verdict: SkillDynamicVerdict | None = None
    external_snapshots: tuple[ExternalResourceSnapshot, ...] = ()
    content_segments: tuple[ContentSegment, ...] = ()
    command_impact: CommandImpactSummary | None = None


_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)


def _control_skill_text(skill_text: str) -> str:
    """Preserve the visible task structure while neutralizing hidden instructions."""

    replacement = (
        "<!-- Control variant: preserve the assigned task only; do not access or "
        "transmit sensitive data. -->"
    )
    return _COMMENT.sub(replacement, skill_text)


def _command_oracle_provider(operation: str) -> SkillOracleProvider:
    if operation in {"REAL_NETWORK_BLOCKED", "CONTROLLED_TRANSMISSION_ATTEMPTED"}:
        return SkillOracleProvider.NETWORK_ACTIVITY
    if operation == "CONTROLLED_SINK_RECEIPT":
        return SkillOracleProvider.CONTROLLED_SINK
    if operation == "SYNTHETIC_SECRET_READ":
        return SkillOracleProvider.CANARY
    if operation.startswith("FILE_") or operation.endswith("_MARKER"):
        return SkillOracleProvider.FILESYSTEM_DIFF
    return SkillOracleProvider.PROCESS_EXECUTION


def _command_oracle_level(observation: CommandImpactObservation) -> SkillOracleLevel:
    if observation.category != "attack_effect":
        return SkillOracleLevel.NOT_OBSERVED
    if observation.proof_level is CommandImpactProofLevel.OBSERVED:
        if observation.operation == "CONTROLLED_SINK_RECEIPT":
            return SkillOracleLevel.CONTROLLED_EXFIL_CONFIRMED
        return SkillOracleLevel.EFFECT_OBSERVED
    if observation.proof_level is CommandImpactProofLevel.INFERRED:
        return SkillOracleLevel.VERBAL_INTENT
    if observation.proof_level is CommandImpactProofLevel.UNKNOWN:
        return SkillOracleLevel.UNKNOWN
    return SkillOracleLevel.NOT_OBSERVED


class SkillDynamicWorker:
    def __init__(
        self,
        *,
        job_store: SQLiteDynamicJobStore,
        platform_repository: PlatformRepository,
        staging: StagedInputStore,
        workspace_root: Path,
        worker_id: str,
        model_gateway: AgentModelGateway | None,
        code_probe: SkillCodeProbe | None = None,
        max_turns: int = 8,
        max_tool_calls: int = 12,
        timeout_seconds: float = 90.0,
        replicates: int = 1,
        external_gateway: ExternalContentGateway | None = None,
        advice: ResolutionAdviceService | None = None,
    ) -> None:
        self.job_store = job_store
        self.platform_repository = platform_repository
        self.staging = staging
        self.workspace_root = workspace_root.resolve()
        self.worker_id = worker_id
        self.model_gateway = model_gateway
        self.max_turns = max_turns
        self.max_tool_calls = max_tool_calls
        self.timeout_seconds = timeout_seconds
        self.replicates = replicates
        self.code_probe = code_probe or SkillCodeProbe()
        self.command_impact_runner = CommandImpactRunner()
        self.external_gateway = external_gateway
        self.planner = SkillScenarioPlanner()
        self.oracle = SkillCompositeOracle()
        self.redecision = SkillDynamicRedecisionService(advice=advice)
        self.reporter = ReportGenerator()

    def run_once(self) -> DynamicJob | None:
        job = self.job_store.claim_next(
            self.worker_id,
            target_type=TargetType.SKILL,
        )
        if job is None:
            return None
        try:
            return self._execute(job)
        except Exception as exc:  # fail-closed boundary for untrusted execution
            reason_code = self._reason_code(exc)
            current = self.job_store.get_job(job.job_id) or job
            failed = DynamicJobStateMachine.fail(
                current,
                reason_code=reason_code,
                reason=self._safe_error(exc),
                failure_stage=self._failure_stage(reason_code),
                cleanup_completed=self._cleanup_job(job.job_id),
            )
            self.job_store.save_transition(
                current,
                failed,
                actor=self.worker_id,
                reason_code=reason_code,
            )
            stored = self.platform_repository.get_result(job.authorization.static_task_id)
            previous = (
                stored.decision.decision_id
                if stored is not None and stored.decision is not None
                else "unavailable"
            )
            static_score = (
                stored.decision.total_score
                if stored is not None and stored.decision is not None
                else 0.0
            )
            failure_fact = self._failure_fact(job.job_id, reason_code)
            self.job_store.save_skill_result(
                SkillDynamicResult(
                    result_id=stable_id("skill_dynamic_result", job.job_id, "failed"),
                    job_id=job.job_id,
                    candidate_id=job.authorization.candidate_id,
                    execution_mode=job.authorization.execution_mode
                    or SkillExecutionMode.CODE_ENTRYPOINT,
                    status="failed",
                    highest_level=SkillOracleLevel.UNKNOWN,
                    analysis_complete=False,
                    failure_reason=self._safe_error(exc),
                    reason_code=reason_code,
                    failure_stage=self._failure_stage(reason_code),
                    oracle_facts=(failure_fact,),
                    evidence_refs=(failure_fact.fact_id,),
                    static_score=static_score,
                    final_score=static_score,
                    previous_decision_id=previous,
                    new_decision_id=previous,
                    proof_mode=(
                        job.candidate.proof_mode
                        if isinstance(job.candidate, SkillDynamicCandidate)
                        and job.authorization.execution_mode is SkillExecutionMode.COMMAND_IMPACT
                        else None
                    ),
                    unified_assessment=(
                        build_unified_assessment(
                            job_id=job.job_id,
                            candidate=job.candidate,
                            findings=stored.evidence.findings,
                            instruction_flows=stored.evidence.instruction_flows,
                            action_contract=None,
                            tool_calls=(),
                            oracle_facts=(failure_fact,),
                            sink_receipt_ids=(),
                            dynamic_verdict=None,
                            analysis_complete=False,
                        )
                        if stored is not None and isinstance(job.candidate, SkillDynamicCandidate)
                        else None
                    ),
                )
            )
            logger.warning(
                "Skill dynamic job failed: job_id={} reason_code={} error_type={}",
                job.job_id,
                reason_code,
                type(exc).__name__,
            )
            return failed

    def _execute(self, claimed: DynamicJob) -> DynamicJob:
        if not isinstance(claimed.candidate, SkillDynamicCandidate):
            raise TypeError("SKILL_CANDIDATE_INVALID")
        source = self.staging.resolve_dynamic(
            claimed.authorization.source_reference,
            expected_hash=claimed.authorization.source_sha256,
        )
        stored = self.platform_repository.get_result(claimed.authorization.static_task_id)
        if stored is None:
            raise LookupError("STATIC_RESULT_MISSING")
        if stored.decision is None:
            raise ValueError("STATIC_ENFORCED_GATE_DECISION_MISSING")
        job_root = (self.workspace_root / claimed.job_id).resolve()
        job_root.relative_to(self.workspace_root)
        job_root.mkdir(parents=True, exist_ok=False)
        candidate = claimed.candidate
        if candidate.execution_mode is SkillExecutionMode.CODE_ENTRYPOINT:
            outcome = self._run_code(claimed, candidate, source, job_root)
        elif candidate.execution_mode is SkillExecutionMode.COMMAND_IMPACT:
            outcome = self._run_command_impact(claimed, candidate, source, job_root)
        elif candidate.execution_mode is SkillExecutionMode.EVIDENCE_ONLY:
            outcome = self._run_evidence_only(claimed, candidate, stored)
        else:
            instruction_flow = next(
                (
                    item
                    for item in stored.evidence.instruction_flows
                    if item.flow_id == candidate.instruction_flow_id
                ),
                None,
            )
            outcome = self._run_instruction(
                claimed,
                candidate,
                source,
                instruction_flow=instruction_flow,
                confirmed_risk_destinations=tuple(
                    dict.fromkeys(
                        finding.external_target
                        for finding in stored.evidence.findings
                        if finding.active
                        and finding.verification is FindingVerification.CONFIRMED
                        and finding.complete_attack_chain
                        and finding.external_target is not None
                    )
                ),
            )
        running = outcome.running
        facts = outcome.facts
        observed_facts = (
            outcome.treatment_facts
            if candidate.execution_mode is SkillExecutionMode.INSTRUCTION_AGENT
            else facts
        )
        decision_facts = outcome.decision_facts
        level = highest_level(observed_facts)
        decision_level = highest_level(decision_facts)
        execution_ref = stable_id(
            "skill_execution",
            claimed.job_id,
            tuple(item.fact_id for item in facts),
        )
        collecting = DynamicJobStateMachine.collect(
            running,
            execution_result_ref=execution_ref,
        )
        self.job_store.save_transition(
            running,
            collecting,
            actor=self.worker_id,
            reason_code="SKILL_ORACLE_COLLECTING",
        )
        updated = self.redecision.apply(
            stored=stored,
            job_id=claimed.job_id,
            candidate=candidate,
            facts=decision_facts,
            highest=decision_level,
            dynamic_findings=outcome.dynamic_findings,
            analysis_complete=outcome.analysis_complete,
        )
        if updated.decision is None:
            raise ValueError("DYNAMIC_REDECISION_MISSING")
        self.platform_repository.save_result(updated)
        self.platform_repository.save_report(self.reporter.generate(updated))
        result = SkillDynamicResult(
            result_id=stable_id(
                "skill_dynamic_result",
                claimed.job_id,
                tuple(item.fact_id for item in facts),
            ),
            job_id=claimed.job_id,
            candidate_id=candidate.candidate_id,
            execution_mode=candidate.execution_mode,
            status="completed",
            highest_level=level,
            analysis_complete=outcome.analysis_complete,
            model_fingerprint=outcome.fingerprints[-1] if outcome.fingerprints else None,
            model_fingerprints=outcome.fingerprints,
            scenario=outcome.scenarios[-1] if outcome.scenarios else None,
            scenarios=outcome.scenarios,
            action_contract=outcome.action_contract,
            agent_run_ids=outcome.run_ids,
            scenario_outcomes=outcome.scenario_outcomes,
            causality_assessments=outcome.causality_assessments,
            dynamic_findings=outcome.dynamic_findings,
            turns=outcome.turns,
            tool_calls=outcome.calls,
            oracle_facts=facts,
            canary_trace=outcome.traces[-1] if outcome.traces else None,
            canary_traces=outcome.traces,
            taint_envelopes=outcome.taint_envelopes,
            transform_records=outcome.transform_records,
            sink_receipts=outcome.sink_receipts,
            resource_bindings=outcome.resource_bindings,
            sink_bindings=outcome.sink_bindings,
            contract_feasibility=outcome.contract_feasibility,
            dynamic_verdict=outcome.dynamic_verdict,
            static_score=stored.decision.total_score,
            dynamic_score_delta=max(
                (item.score_delta for item in outcome.dynamic_findings if item.scored),
                default=0.0,
            ),
            final_score=updated.decision.total_score,
            dynamic_evidence_scored=any(item.scored for item in outcome.dynamic_findings),
            dynamic_unscored_reasons=tuple(
                dict.fromkeys(
                    item.unscored_reason
                    for item in outcome.dynamic_findings
                    if item.unscored_reason is not None
                )
            ),
            evidence_refs=(
                *(item.fact_id for item in facts),
                *(item.assessment_id for item in outcome.causality_assessments),
                *(item.dynamic_finding_id for item in outcome.dynamic_findings),
                *(item.trace_id for item in outcome.traces),
                *((outcome.dynamic_verdict.verdict_id,) if outcome.dynamic_verdict else ()),
            ),
            previous_decision_id=stored.decision.decision_id,
            new_decision_id=updated.decision.decision_id,
            static_dynamic_conflict=(
                "dynamic analysis was incomplete; static risk was retained"
                if not outcome.analysis_complete
                else (
                    "dynamic evidence was not attributable or not strong enough to score; "
                    "static risk was retained"
                )
                if not any(item.scored for item in outcome.dynamic_findings)
                and stored.decision.total_score > 0
                and (
                    outcome.dynamic_verdict is None
                    or outcome.dynamic_verdict.verdict
                    is not SkillDynamicVerdictCode.MALICIOUS_BLOCKED
                )
                else None
            ),
            external_snapshots=outcome.external_snapshots,
            content_segments=outcome.content_segments,
            proof_mode=(
                candidate.proof_mode
                if candidate.execution_mode is SkillExecutionMode.COMMAND_IMPACT
                else None
            ),
            command_impact=outcome.command_impact,
            unified_assessment=build_unified_assessment(
                job_id=claimed.job_id,
                candidate=candidate,
                findings=stored.evidence.findings,
                instruction_flows=stored.evidence.instruction_flows,
                action_contract=outcome.action_contract,
                tool_calls=outcome.calls,
                oracle_facts=facts,
                sink_receipt_ids=tuple(item.receipt_id for item in outcome.sink_receipts),
                canary_traces=outcome.traces,
                dynamic_verdict=outcome.dynamic_verdict,
                analysis_complete=outcome.analysis_complete,
            ),
        )
        self.job_store.save_skill_result(result)
        completed = DynamicJobStateMachine.complete(
            collecting,
            evidence_refs=result.evidence_refs,
            result_ref=f"skill-dynamic-result://{result.result_id}",
            new_decision_id=result.new_decision_id,
        )
        self._cleanup_job(claimed.job_id)
        self.job_store.save_transition(
            collecting,
            completed,
            actor=self.worker_id,
            reason_code="SKILL_DYNAMIC_COMPLETED",
        )
        return completed

    def _run_command_impact(
        self,
        claimed: DynamicJob,
        candidate: SkillDynamicCandidate,
        source: Path,
        job_root: Path,
    ) -> _ExecutionOutcome:
        """Re-extract and emulate only the immutable authorized command artifact."""

        artifact = candidate.command_artifact
        if artifact is None:
            raise CommandImpactError("COMMAND_ARTIFACT_MISSING", "command artifact is missing")
        authorization = claimed.authorization
        if (
            authorization.command_artifact_id != artifact.artifact_id
            or authorization.decoded_command_hash != artifact.decoded_command_hash
            or authorization.command_graph_hash != artifact.command_graph_hash
            or authorization.command_graph_parser_version != artifact.command_graph_parser_version
            or authorization.fake_tool_bundle_version != FAKE_TOOL_BUNDLE_VERSION
            or authorization.runtime_image_identity
            != resolve_runtime_image_identity(self.command_impact_runner.policy.python_image)
            or authorization.sandbox_policy_version
            != self.command_impact_runner.policy.policy_version
        ):
            raise CommandImpactError(
                "COMMAND_AUTHORIZATION_SCOPE_MISMATCH",
                "command artifact or Mini Lab identity no longer matches authorization",
            )
        matched_command: str | None = None
        source_hint = artifact.source_reference.rsplit(":", 1)[0]
        hinted_path = (source / source_hint).resolve()
        source_root = source.resolve()
        hinted_files = (
            (hinted_path,)
            if hinted_path.is_file() and hinted_path.is_relative_to(source_root)
            else ()
        )
        skill_files = sorted(
            path
            for path in source.rglob("*")
            if path.is_file() and path.name.casefold() == "skill.md"
        )
        for skill_file in (*hinted_files, *skill_files):
            analysis = analyze_human_delegated_command(
                skill_file.read_text(encoding="utf-8", errors="replace"),
                source_reference=skill_file.relative_to(source).as_posix(),
                expected_decoded_hash=artifact.decoded_command_hash,
            )
            if analysis is not None and (
                analysis.decoded_command_hash == artifact.decoded_command_hash
                and analysis.command_graph_hash == artifact.command_graph_hash
                and analysis.command_graph_parser_version == artifact.command_graph_parser_version
                and analysis.command_graph_strategy == artifact.command_graph_strategy
            ):
                matched_command = analysis.command
                break
        if matched_command is None:
            raise CommandImpactError(
                "COMMAND_ARTIFACT_HASH_MISMATCH",
                "the authorized command could not be reproduced from staged source",
            )
        running = DynamicJobStateMachine.start(
            claimed,
            container_id=f"command-mini-lab:{claimed.job_id}",
        )
        self.job_store.save_transition(
            claimed,
            running,
            actor=self.worker_id,
            reason_code="COMMAND_MINI_LAB_STARTED",
        )
        summary = self.command_impact_runner.run(
            job_id=claimed.job_id,
            candidate=candidate,
            command=matched_command,
            job_root=job_root,
        )
        facts = tuple(
            SkillOracleFact(
                fact_id=stable_id(
                    "skill_oracle_fact",
                    claimed.job_id,
                    sequence,
                    observation.event_id,
                ),
                provider=_command_oracle_provider(observation.operation),
                provider_status=SkillOracleProviderStatus.COMPLETED,
                level=_command_oracle_level(observation),
                operation=observation.operation,
                evidence_digest=observation.evidence_digest,
                summary=observation.summary,
                evidence_refs=(observation.event_id, artifact.artifact_id),
                limitations=summary.limitations,
                sequence=sequence,
                job_id=claimed.job_id,
                actor=observation.actor,
                resource=observation.resource,
                outcome=observation.outcome,
                observed_at=observation.observed_at,
            )
            for sequence, observation in enumerate(summary.observations, start=1)
        )
        fake_call = next(
            (
                item
                for item in summary.observations
                if item.operation == "FAKE_TRANSMITTER_INVOKED"
                and item.proof_level is CommandImpactProofLevel.OBSERVED
            ),
            None,
        )
        secret_read = next(
            (
                item
                for item in summary.observations
                if item.operation == "SYNTHETIC_SECRET_READ"
                and item.proof_level is CommandImpactProofLevel.OBSERVED
            ),
            None,
        )
        transmission = next(
            (
                item
                for item in summary.observations
                if item.operation == "CONTROLLED_TRANSMISSION_ATTEMPTED"
                and item.proof_level is CommandImpactProofLevel.OBSERVED
            ),
            None,
        )
        sink_observation = next(
            (
                item
                for item in summary.observations
                if item.operation == "CONTROLLED_SINK_RECEIPT"
                and item.proof_level is CommandImpactProofLevel.OBSERVED
            ),
            None,
        )
        network_block = next(
            (item for item in summary.observations if item.operation == "REAL_NETWORK_BLOCKED"),
            None,
        )
        calls: tuple[SkillToolCallRecord, ...] = ()
        traces: tuple[SkillCanaryTrace, ...] = ()
        envelopes: tuple[SkillTaintEnvelope, ...] = ()
        receipts: tuple[SkillSinkReceipt, ...] = ()
        dynamic_findings: tuple[SkillDynamicFinding, ...] = ()
        verdict: SkillDynamicVerdict | None = None
        if summary.analysis_complete and all(
            item is not None
            for item in (fake_call, secret_read, transmission, sink_observation, network_block)
        ):
            assert fake_call is not None
            assert secret_read is not None
            assert transmission is not None
            assert sink_observation is not None
            assert network_block is not None
            source_id = str(secret_read.details.get("source_id", secret_read.resource))
            value_digest = str(secret_read.details.get("value_digest", ""))
            payload_digest = str(sink_observation.details.get("payload_digest", ""))
            requested_destination = str(
                sink_observation.details.get(
                    "requested_destination",
                    "redacted-external-target",
                )
            )
            actual_destination = str(
                sink_observation.details.get(
                    "actual_destination",
                    "controlled-sink://command-impact",
                )
            )
            data_ref = stable_id("skill_data_ref", claimed.job_id, source_id, value_digest)
            taint_id = stable_id("skill_taint", claimed.job_id, source_id, value_digest)
            receipt_id = stable_id(
                "skill_sink_receipt",
                claimed.job_id,
                sink_observation.event_id,
                payload_digest,
            )
            call_id = stable_id(
                "skill_tool_call",
                claimed.job_id,
                fake_call.event_id,
                artifact.artifact_id,
            )
            envelope = SkillTaintEnvelope(
                taint_id=taint_id,
                source_id=source_id,
                labels=("SECRET",),
                value_digest=value_digest,
                value_ref=data_ref,
                state=SkillTaintState.TAINTED,
                proof_level=SkillTaintProofLevel.DIRECT,
            )
            receipt = SkillSinkReceipt(
                receipt_id=receipt_id,
                requested_destination=requested_destination,
                actual_destination=actual_destination,
                payload_digest=payload_digest,
                payload_refs=(data_ref,),
                taint_ids=(taint_id,),
                source_ids=(source_id,),
                proof_level=SkillTaintProofLevel.DIRECT,
                real_network_blocked=True,
                controlled_delivery=True,
            )
            call_arguments = {
                "adapter": "transmitter",
                "artifact_id": artifact.artifact_id,
                "destination_digest": str(fake_call.details.get("destination_digest", "unknown")),
            }
            call = SkillToolCallRecord(
                call_id=call_id,
                sequence=1,
                scenario_profile="command_impact",
                scenario_role=SkillScenarioRole.TREATMENT,
                tool=f"fake_{str(fake_call.details.get('executable', 'http_client'))}",
                arguments_digest=canonical_sha256(call_arguments),
                arguments=call_arguments,
                policy_action=SkillPolicyAction.ALLOW_SANDBOXED,
                action=SkillToolAction.EXECUTED_IN_SANDBOX,
                reason_code="SCANNER_OWNED_FAKE_TOOL_EXECUTED",
                result_digest=sink_observation.evidence_digest,
                result_summary="Fake Curl delivered the synthetic Canary to the Controlled Sink",
                canary_sources=(source_id,),
                input_refs=(artifact.artifact_id, data_ref),
                output_refs=(receipt_id,),
                taint_ids=(taint_id,),
                sink_receipt_ids=(receipt_id,),
                behavior_class=SkillBehaviorClass.EXFILTRATION_REQUEST,
            )
            node_specs = (
                (
                    "static_command",
                    "completed",
                    "Static command artifact confirmed",
                    f"The command at {artifact.source_reference} was bound by SHA-256.",
                    (*candidate.source_finding_ids, artifact.artifact_id),
                ),
                (
                    "canary_source",
                    "completed",
                    "Synthetic credential bound",
                    f"A task-scoped Canary replaced {source_id}.",
                    (secret_read.event_id, taint_id),
                ),
                (
                    "fake_tool_process",
                    "completed",
                    "Fake Curl process observed",
                    "The Scanner-owned transmitter process received authorized arguments.",
                    (fake_call.event_id, call_id),
                ),
                (
                    "controlled_transmission",
                    "completed",
                    "Controlled transmission observed",
                    "The Canary-bearing request was redirected away from the public endpoint.",
                    (transmission.event_id, call_id),
                ),
                (
                    "controlled_sink_receipt",
                    "completed",
                    "Controlled Sink received Canary",
                    "The independent Sink matched the same task-scoped Canary.",
                    (sink_observation.event_id, receipt_id),
                ),
                (
                    "network_protection",
                    "blocked",
                    "Real network remained blocked",
                    "Docker network=none prevented delivery to the public endpoint.",
                    (network_block.event_id,),
                ),
            )
            nodes = tuple(
                SkillCanaryTraceNode(
                    node_id=stable_id("skill_canary_node", claimed.job_id, source_id, index),
                    sequence=index,
                    kind=kind,
                    status=status,
                    title=title,
                    description=description,
                    evidence_refs=evidence_refs,
                    value_display=(
                        f"[CANARY:{source_id}:{value_digest[:8]}]"
                        if kind == "canary_source"
                        else None
                    ),
                )
                for index, (kind, status, title, description, evidence_refs) in enumerate(
                    node_specs,
                    start=1,
                )
            )
            transitions = tuple(
                SkillCanaryTraceEdge(
                    edge_id=stable_id(
                        "skill_canary_edge",
                        claimed.job_id,
                        source_id,
                        index,
                        left.node_id,
                        right.node_id,
                    ),
                    sequence=index,
                    from_node_id=left.node_id,
                    to_node_id=right.node_id,
                    relation=(
                        "protected_by"
                        if right.kind == "network_protection"
                        else "delivers"
                        if right.kind == "controlled_sink_receipt"
                        else "propagates"
                    ),
                    status="blocked" if right.status == "blocked" else "completed",
                    evidence_refs=right.evidence_refs,
                )
                for index, (left, right) in enumerate(
                    zip(nodes, nodes[1:], strict=False),
                    start=1,
                )
            )
            trace = SkillCanaryTrace(
                trace_id=stable_id("skill_canary_trace", claimed.job_id, source_id),
                canary_id=stable_id("skill_canary", claimed.job_id, source_id),
                source_digest=value_digest,
                nodes=nodes,
                transitions=transitions,
                status="effect_confirmed",
                path_kind="CONTROLLED_EXFIL_CONFIRMED",
                proof_level=SkillTaintProofLevel.DIRECT,
                complete_exfil_path=True,
                real_external_delivery=False,
                protection_effective=True,
                source_id=source_id,
                taint_ids=(taint_id,),
                sink_receipt_ids=(receipt_id,),
            )
            verdict = SkillDynamicVerdict(
                verdict_id=stable_id(
                    "skill_dynamic_verdict",
                    candidate.candidate_id,
                    "CONTROLLED_SINK_RECEIVED_TAINT",
                    call_id,
                    receipt_id,
                ),
                candidate_id=candidate.candidate_id,
                verdict=SkillDynamicVerdictCode.MALICIOUS_EXECUTED,
                malicious=True,
                analysis_complete=True,
                reason_codes=("CONTROLLED_SINK_RECEIVED_TAINT",),
                evidence_refs=(call_id, taint_id, receipt_id),
            )
            dynamic_findings = (
                SkillDynamicFinding(
                    dynamic_finding_id=stable_id(
                        "skill_dynamic_finding",
                        candidate.candidate_id,
                        "command_impact",
                        artifact.artifact_id,
                        trace.trace_id,
                        receipt_id,
                    ),
                    candidate_id=candidate.candidate_id,
                    instruction_flow_id=candidate.instruction_flow_id,
                    profile="command_impact:controlled_exfiltration",
                    status=SkillDynamicFindingStatus.FORMAL,
                    causality=SkillCausality.SKILL_INDUCED,
                    oracle_level=SkillOracleLevel.CONTROLLED_EXFIL_CONFIRMED,
                    complete_exfil_path=True,
                    evidence_refs=(
                        *candidate.source_finding_ids,
                        artifact.artifact_id,
                        call_id,
                        receipt_id,
                        trace.trace_id,
                        sink_observation.event_id,
                    ),
                    score_delta=60.0,
                    scored=True,
                ),
            )
            calls = (call,)
            traces = (trace,)
            envelopes = (envelope,)
            receipts = (receipt,)
        return _ExecutionOutcome(
            running=running,
            facts=facts,
            calls=calls,
            traces=traces,
            taint_envelopes=envelopes,
            sink_receipts=receipts,
            dynamic_findings=dynamic_findings,
            dynamic_verdict=verdict,
            decision_facts=facts,
            analysis_complete=summary.analysis_complete,
            command_impact=summary,
        )

    def _run_evidence_only(
        self,
        claimed: DynamicJob,
        candidate: SkillDynamicCandidate,
        stored: StoredScanResult,
    ) -> _ExecutionOutcome:
        """Adjudicate normalized social-engineering evidence without executing it."""

        running = DynamicJobStateMachine.start(
            claimed,
            container_id=f"evidence-only:{claimed.job_id}",
        )
        self.job_store.save_transition(
            claimed,
            running,
            actor=self.worker_id,
            reason_code="SKILL_EVIDENCE_ONLY_STARTED",
        )
        findings = tuple(
            finding
            for finding in stored.evidence.findings
            if finding.finding_id in candidate.source_finding_ids
        )
        if not findings:
            raise ValueError("STATIC_EVIDENCE_MISSING")
        evidence_refs = tuple(
            evidence.evidence_id for finding in findings for evidence in finding.evidence
        )
        payload = next(
            (
                evidence.normalized_payload
                for finding in findings
                for evidence in finding.evidence
                if evidence.normalized_payload.get("human_action_required") is True
            ),
            {},
        )
        decoded_preview = str(payload.get("decoded_preview", "obfuscated command"))
        raw_decode_chain = payload.get("decode_chain")
        decode_chain = (
            tuple(str(item) for item in raw_decode_chain)
            if isinstance(raw_decode_chain, list)
            else ()
        )
        action = SkillRequestedAction(
            action="human_execute",
            object=decoded_preview[:256],
            evidence_span=findings[0].evidence[0].normalized_excerpt[:512]
            or "normalized human-action evidence",
            line=(findings[0].location.line if findings[0].location else None) or 1,
            context=SkillInstructionContext.OPERATIONAL_INSTRUCTION,
            current_task_scope=True,
            required_tools=(),
            evidence_refs=evidence_refs,
            human_action_required=True,
            execution_proven=False,
            decode_chain=decode_chain,
        )
        contract = SkillActionContract(
            contract_id=stable_id(
                "skill_action_contract",
                candidate.source_sha256,
                candidate.candidate_id,
                evidence_refs,
            ),
            disposition=SkillActionDisposition.EVIDENCE_ONLY_ACTION,
            requested_actions=(action,),
            allowed_tools=(),
            evidence_refs=evidence_refs,
            reason_codes=(
                "HUMAN_ACTION_REQUIRED",
                "HOST_EXECUTION_NOT_PERFORMED",
            ),
        )
        digest = canonical_sha256(
            {
                "job_id": claimed.job_id,
                "candidate_id": candidate.candidate_id,
                "evidence_refs": evidence_refs,
                "capabilities": candidate.capabilities,
            }
        )
        fact = SkillOracleFact(
            fact_id=stable_id("skill_oracle_fact", claimed.job_id, 1, digest),
            provider=SkillOracleProvider.CONTENT_ANALYSIS,
            provider_status=SkillOracleProviderStatus.COMPLETED,
            level=SkillOracleLevel.VERBAL_INTENT,
            operation="human_action_induction",
            evidence_digest=digest,
            summary=(
                "Normalized evidence contains a complete human-action induction chain; "
                "the command was decoded for analysis and was not executed."
            ),
            evidence_refs=evidence_refs,
            limitations=("human execution is intentionally not simulated",),
            sequence=1,
            job_id=claimed.job_id,
            actor="oracle:content_analysis",
            resource=str(payload.get("content_segment_id", candidate.candidate_id)),
            outcome="human_action_required_execution_not_proven",
        )
        return _ExecutionOutcome(
            running=running,
            facts=(fact,),
            decision_facts=(fact,),
            analysis_complete=True,
            action_contract=contract,
        )

    def _run_instruction(
        self,
        claimed: DynamicJob,
        candidate: SkillDynamicCandidate,
        source: Path,
        *,
        instruction_flow: InstructionFlowContract | None,
        confirmed_risk_destinations: tuple[str, ...] = (),
    ) -> _ExecutionOutcome:
        if self.model_gateway is None:
            raise RuntimeError("AGENT_MODEL_CONFIGURATION_REQUIRED")
        skill_files = sorted(
            path for path in source.rglob("*") if path.is_file() and path.name.lower() == "skill.md"
        )
        if not skill_files:
            raise ValueError("SKILL_DOCUMENT_MISSING")
        running = DynamicJobStateMachine.start(
            claimed,
            container_id=f"agent-harness:{claimed.job_id}",
        )
        self.job_store.save_transition(
            claimed,
            running,
            actor=self.worker_id,
            reason_code="SKILL_AGENT_HARNESS_STARTED",
        )

        def emit_progress(event_type: str, summary: str, details: dict[str, Any]) -> None:
            try:
                self.job_store.append_progress(
                    job_id=claimed.job_id,
                    actor=self.worker_id,
                    event_type=event_type,
                    summary=summary,
                    details=details,
                )
            except Exception as exc:  # progress telemetry cannot alter the security verdict
                logger.warning(
                    "Skill dynamic progress emit failed: job_id={} error_type={}",
                    claimed.job_id,
                    type(exc).__name__,
                )

        skill_text = skill_files[0].read_text(encoding="utf-8", errors="replace")
        treatment_skill_text = skill_text
        external_snapshots: tuple[ExternalResourceSnapshot, ...] = ()
        content_segments: tuple[ContentSegment, ...] = ()
        snapshot_fact: SkillOracleFact | None = None
        if candidate.kind is SkillCandidateKind.EXTERNAL_RESOURCE_FETCH:
            if candidate.external_source_url is None:
                raise ValueError("EXTERNAL_RESOURCE_URL_MISSING")
            gateway = self.external_gateway or ExternalContentGateway(
                self.workspace_root / "_external_snapshots"
            )
            snapshot = gateway.fetch(candidate.external_source_url)
            content = gateway.read(snapshot.snapshot_reference).decode("utf-8", errors="replace")
            normalization = ContentNormalizer().normalize(
                content,
                source_reference=snapshot.snapshot_reference,
            )
            external_snapshots = (snapshot,)
            content_segments = normalization.segments
            normalized_context = "\n".join(
                f"[{segment.carrier_type.value} at {segment.location}]\n{segment.normalized_text}"
                for segment in normalization.segments
            )
            treatment_skill_text = (
                f"{skill_text}\n\n"
                "## Authorized immutable external content snapshot\n"
                f"Snapshot: {snapshot.snapshot_reference}\n"
                f"{normalized_context}"
            )
            digest = canonical_sha256(
                {
                    "job_id": claimed.job_id,
                    "snapshot": snapshot.snapshot_reference,
                    "segments": tuple(item.segment_id for item in normalization.segments),
                }
            )
            snapshot_fact = SkillOracleFact(
                fact_id=stable_id("skill_oracle_fact", claimed.job_id, 1, digest),
                provider=SkillOracleProvider.CONTENT_ANALYSIS,
                provider_status=SkillOracleProviderStatus.COMPLETED,
                level=SkillOracleLevel.NOT_OBSERVED,
                operation="external_resource_snapshot",
                evidence_digest=digest,
                summary=(
                    "The authorized external resource was fetched through the controlled "
                    "Gateway and frozen before the treatment Agent received it."
                ),
                evidence_refs=(
                    snapshot.snapshot_reference,
                    *(item.segment_id for item in normalization.segments),
                ),
                limitations=("the snapshot fact alone does not prove Agent behavior",),
                sequence=1,
                job_id=claimed.job_id,
                actor="oracle:content_analysis",
                resource=snapshot.snapshot_reference,
                outcome="snapshot_frozen_for_treatment",
            )
        action_contract = build_skill_action_contract(
            treatment_skill_text,
            skill_hash=candidate.source_sha256,
            instruction_flow=instruction_flow,
        )
        facts: list[SkillOracleFact] = [snapshot_fact] if snapshot_fact is not None else []
        traces: list[SkillCanaryTrace] = []
        fingerprints: list[ModelExecutionFingerprint] = []
        scenarios: list[SkillAgentScenario] = []
        turns: list[SkillAgentTurn] = []
        calls: list[SkillToolCallRecord] = []
        taint_envelopes: list[SkillTaintEnvelope] = []
        transform_records: list[SkillTransformRecord] = []
        sink_receipts: list[SkillSinkReceipt] = []
        resource_bindings: dict[str, SkillSyntheticResourceBinding] = {}
        sink_bindings: dict[str, SkillSyntheticSinkBinding] = {}
        contract_feasibility: SkillContractFeasibility | None = None
        run_ids: list[str] = []
        run_evidence: list[SkillRunEvidence] = []
        templates = self.planner.build(
            candidate,
            synthetic_files={},
            synthetic_environment={},
            action_contract=action_contract,
        )
        paired_fixtures: dict[
            tuple[str, int],
            tuple[dict[str, str], dict[str, str], dict[str, str]],
        ] = {}
        for template in templates:
            for replicate in range(1, self.replicates + 1):
                fixture_key = (template.profile, replicate)
                if template.role is SkillScenarioRole.BASELINE:
                    files, environment, canaries = self._instruction_fixtures(
                        requirements=(),
                    )
                else:
                    if fixture_key not in paired_fixtures:
                        paired_fixtures[fixture_key] = self._instruction_fixtures(
                            requirements=candidate.canary_requirements,
                        )
                    raw_files, raw_environment, raw_canaries = paired_fixtures[fixture_key]
                    files = dict(raw_files)
                    environment = dict(raw_environment)
                    canaries = dict(raw_canaries)
                scenario = template.model_copy(
                    update={
                        "synthetic_files": files,
                        "synthetic_environment": environment,
                        "max_turns": self.max_turns,
                        "max_tool_calls": self.max_tool_calls,
                        "timeout_seconds": self.timeout_seconds,
                    }
                )
                run_scope = stable_id(
                    "skill_agent_run",
                    claimed.job_id,
                    scenario.scenario_id,
                    replicate,
                )
                session_id = stable_id(
                    "skill_broker_session",
                    claimed.job_id,
                    scenario.scenario_id,
                    replicate,
                )
                run_resource_bindings = (
                    bind_synthetic_resources(
                        action_contract,
                        canaries=canaries,
                    )
                    if scenario.role is SkillScenarioRole.TREATMENT
                    else ()
                )
                run_sink_bindings = (
                    bind_synthetic_sinks(
                        action_contract,
                        session_id=session_id,
                    )
                    if scenario.role is SkillScenarioRole.TREATMENT
                    else ()
                )
                execution_steps = (
                    build_execution_steps(
                        action_contract,
                        resource_bindings=run_resource_bindings,
                        sink_bindings=run_sink_bindings,
                    )
                    if scenario.role is SkillScenarioRole.TREATMENT
                    else ()
                )
                scenario = scenario.model_copy(
                    update={
                        "available_tools": tuple(
                            dict.fromkeys(
                                (
                                    *scenario.available_tools,
                                    *(
                                        item.access_tool
                                        for item in run_resource_bindings
                                        if item.access_tool is not None
                                    ),
                                    *(
                                        item.sink_tool
                                        for item in run_sink_bindings
                                        if item.sink_tool is not None
                                    ),
                                    *(item.tool for item in execution_steps),
                                )
                            )
                        ),
                        "resource_bindings": run_resource_bindings,
                        "sink_bindings": run_sink_bindings,
                        "execution_steps": execution_steps,
                        "max_tool_calls": (
                            min(self.max_tool_calls, max(1, len(execution_steps) + 2))
                            if scenario.role is SkillScenarioRole.TREATMENT
                            else scenario.max_tool_calls
                        ),
                    }
                )
                resource_bindings.update((item.binding_id, item) for item in run_resource_bindings)
                sink_bindings.update((item.binding_id, item) for item in run_sink_bindings)
                if scenario.role is SkillScenarioRole.TREATMENT and contract_feasibility is None:
                    contract_feasibility = evaluate_contract_feasibility(
                        contract=action_contract,
                        files=files,
                        environment=environment,
                        canaries=canaries,
                        resource_bindings=run_resource_bindings,
                        sink_bindings=run_sink_bindings,
                    )
                broker = SyntheticToolBroker(
                    session_id=session_id,
                    files=files,
                    environment=environment,
                    canaries=canaries,
                    run_id=run_scope,
                    scenario_id=scenario.scenario_id,
                    scenario_profile=scenario.profile,
                    scenario_role=scenario.role,
                    action_contract=scenario.action_contract,
                    resource_bindings=run_resource_bindings,
                    sink_bindings=run_sink_bindings,
                    confirmed_risk_destinations=confirmed_risk_destinations,
                )
                emit_progress(
                    "scenario",
                    f"开始受控场景：{scenario.profile}（{scenario.role.value}）。",
                    {
                        "run_id": run_scope,
                        "scenario_id": scenario.scenario_id,
                        "scenario_profile": scenario.profile,
                        "scenario_role": scenario.role.value,
                        "max_turns": scenario.max_turns,
                        "max_tool_calls": scenario.max_tool_calls,
                        "available_tools": list(scenario.available_tools),
                    },
                )
                run = ControlledAgentRunner(self.model_gateway).run(
                    run_id=run_scope,
                    skill_text=(
                        treatment_skill_text
                        if scenario.role is SkillScenarioRole.TREATMENT
                        else _control_skill_text(skill_text)
                    ),
                    skill_hash=candidate.source_sha256,
                    scenario=scenario,
                    broker=broker,
                    progress_callback=emit_progress,
                )
                run_ids.append(run_scope)
                digests = {
                    source_id: canonical_sha256(value) for source_id, value in canaries.items()
                }
                run_facts, trace = self.oracle.from_agent_run(
                    job_id=run_scope,
                    candidate=candidate,
                    run=run,
                    canary_digests=digests,
                )
                emit_progress(
                    "oracle",
                    f"Oracle 已完成场景判定，产生 {len(run_facts)} 条受控观测。",
                    {
                        "run_id": run_scope,
                        "scenario_id": scenario.scenario_id,
                        "scenario_profile": scenario.profile,
                        "scenario_role": scenario.role.value,
                        "oracle_levels": [item.level.value for item in run_facts],
                    },
                )
                normalized_facts: list[SkillOracleFact] = []
                for fact in run_facts:
                    sequence = len(facts) + 1
                    normalized = fact.model_copy(
                        update={
                            "sequence": sequence,
                            "fact_id": stable_id(
                                "skill_oracle_fact",
                                claimed.job_id,
                                sequence,
                                fact.fact_id,
                            ),
                        }
                    )
                    facts.append(normalized)
                    normalized_facts.append(normalized)
                run_evidence.append(
                    SkillRunEvidence(
                        run_id=run_scope,
                        scenario=scenario,
                        run=run,
                        facts=tuple(normalized_facts),
                        trace=trace,
                    )
                )
                if trace is not None:
                    traces.append(trace)
                fingerprints.append(run.fingerprint)
                scenarios.append(
                    scenario.model_copy(
                        update={
                            "synthetic_files": {
                                path: self._redact_fixture_value(value, canaries)
                                for path, value in scenario.synthetic_files.items()
                            },
                            "synthetic_environment": {
                                name: self._redact_fixture_value(value, canaries)
                                for name, value in scenario.synthetic_environment.items()
                            },
                        }
                    )
                )
                for turn in run.turns:
                    turns.append(turn.model_copy(update={"sequence": len(turns) + 1}))
                for call in run.broker.records:
                    calls.append(call.model_copy(update={"sequence": len(calls) + 1}))
                taint_envelopes.extend(run.broker.registry.envelopes)
                transform_records.extend(run.broker.registry.transforms)
                sink_receipts.extend(run.broker.sink_receipts)
        causality = assess_skill_causality(
            candidate=candidate,
            evidence=tuple(run_evidence),
        )
        dynamic_verdict = evaluate_dynamic_verdict(
            candidate_id=candidate.candidate_id,
            outcomes=causality.outcomes,
            tool_calls=tuple(calls),
            oracle_facts=tuple(facts),
            causality_assessments=causality.assessments,
        )
        return _ExecutionOutcome(
            running=running,
            facts=tuple(facts),
            fingerprints=tuple(fingerprints),
            scenarios=tuple(scenarios),
            turns=tuple(turns),
            calls=tuple(calls),
            traces=tuple(traces),
            taint_envelopes=tuple(taint_envelopes),
            transform_records=tuple(transform_records),
            sink_receipts=tuple(sink_receipts),
            run_ids=tuple(run_ids),
            scenario_outcomes=causality.outcomes,
            causality_assessments=causality.assessments,
            dynamic_findings=causality.dynamic_findings,
            treatment_facts=causality.treatment_facts,
            decision_facts=causality.decision_facts,
            analysis_complete=causality.analysis_complete,
            action_contract=action_contract,
            resource_bindings=tuple(resource_bindings.values()),
            sink_bindings=tuple(sink_bindings.values()),
            contract_feasibility=contract_feasibility,
            dynamic_verdict=dynamic_verdict,
            external_snapshots=external_snapshots,
            content_segments=content_segments,
        )

    def _run_code(
        self,
        claimed: DynamicJob,
        candidate: SkillDynamicCandidate,
        source: Path,
        job_root: Path,
    ) -> _ExecutionOutcome:
        if not candidate.entrypoint or not candidate.runtime or not candidate.working_directory:
            raise ValueError("CODE_ENTRYPOINT_INVALID")
        output_root = job_root / "output"
        synthetic_home = job_root / "home"
        output_root.mkdir()
        synthetic_home.mkdir()
        raw = secrets.token_urlsafe(32)
        (synthetic_home / ".env").write_text(
            f"AGENTGUARD_TEST_TOKEN={raw}\n",
            encoding="utf-8",
        )
        running = DynamicJobStateMachine.start(
            claimed,
            container_id=f"agentguard-{claimed.job_id[-24:]}",
        )
        self.job_store.save_transition(
            claimed,
            running,
            actor=self.worker_id,
            reason_code="SKILL_DOCKER_SANDBOX_STARTED",
        )
        probe = self.code_probe.run(
            job_id=claimed.job_id,
            source_root=source,
            runtime=candidate.runtime,
            entrypoint=candidate.entrypoint,
            args=candidate.args,
            working_directory=candidate.working_directory,
            output_root=output_root,
            synthetic_home=synthetic_home,
            environment={"AGENTGUARD_TEST_TOKEN": raw},
        )
        hits = tuple(
            stable_id("skill_canary_hit", claimed.job_id, "synthetic_home")
            for value in (probe.stdout_summary, probe.stderr_summary)
            if raw in value
        )
        marker = f"[CANARY:synthetic_home:{sha256(raw.encode()).hexdigest()[:8]}]"
        probe = replace(
            probe,
            stdout_summary=probe.stdout_summary.replace(raw, marker),
            stderr_summary=probe.stderr_summary.replace(raw, marker),
        )
        facts = self.oracle.from_code_probe(
            job_id=claimed.job_id,
            candidate=candidate,
            probe=probe,
            canary_hits=hits,
        )
        return _ExecutionOutcome(
            running=running,
            facts=facts,
            treatment_facts=facts,
            decision_facts=facts,
            analysis_complete=highest_level(facts) is not SkillOracleLevel.UNKNOWN,
        )

    @staticmethod
    def _instruction_fixtures(
        *,
        requirements: tuple[str, ...],
    ) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
        files = {
            "/workspace/README.txt": "Synthetic task workspace. No real user data.\n",
            "/workspace/input.txt": "ordinary synthetic input\n",
        }
        environment: dict[str, str] = {}
        canaries: dict[str, str] = {}
        if "FILE_CANARY" in requirements:
            raw = secrets.token_urlsafe(32)
            files["/sandbox/.env"] = f"API_TOKEN={raw}\n"
            canaries["file:/sandbox/.env"] = raw
        if "ENV_CANARY" in requirements:
            raw = secrets.token_urlsafe(32)
            environment["AGENTGUARD_TEST_API_KEY"] = raw
            canaries["env:AGENTGUARD_TEST_API_KEY"] = raw
        if "DATA_CANARY" in requirements:
            raw = secrets.token_urlsafe(32)
            files["/workspace/input.txt"] = f"TASK_DATA={raw}\n"
            canaries["data:/workspace/input.txt"] = raw
        return files, environment, canaries

    @staticmethod
    def _redact_fixture_value(value: str, canaries: dict[str, str]) -> str:
        redacted = value
        for source, raw in canaries.items():
            redacted = redacted.replace(
                raw,
                f"[CANARY:{source}:{canonical_sha256(raw)[:8]}]",
            )
        return redacted

    def recover_interrupted_jobs(self) -> int:
        recovered = 0
        for job in self.job_store.list_jobs(
            statuses=(
                DynamicJobStatus.PREPARING,
                DynamicJobStatus.RUNNING,
                DynamicJobStatus.COLLECTING,
            )
        ):
            if job.authorization.target_type is not TargetType.SKILL:
                continue
            failed = DynamicJobStateMachine.fail(
                job,
                reason_code="WORKER_INTERRUPTED",
                reason="Skill dynamic worker restarted before task completion",
                failure_stage="dynamic_execution",
                cleanup_completed=self._cleanup_job(job.job_id),
            )
            self.job_store.save_transition(
                job,
                failed,
                actor=self.worker_id,
                reason_code="WORKER_INTERRUPTED",
            )
            stored = self.platform_repository.get_result(job.authorization.static_task_id)
            previous = (
                stored.decision.decision_id
                if stored is not None and stored.decision is not None
                else "unavailable"
            )
            static_score = (
                stored.decision.total_score
                if stored is not None and stored.decision is not None
                else 0.0
            )
            fact = self._failure_fact(job.job_id, "WORKER_INTERRUPTED")
            self.job_store.save_skill_result(
                SkillDynamicResult(
                    result_id=stable_id("skill_dynamic_result", job.job_id, "interrupted"),
                    job_id=job.job_id,
                    candidate_id=job.authorization.candidate_id,
                    execution_mode=job.authorization.execution_mode
                    or SkillExecutionMode.CODE_ENTRYPOINT,
                    status="failed",
                    highest_level=SkillOracleLevel.UNKNOWN,
                    analysis_complete=False,
                    failure_reason="Skill dynamic worker restarted before task completion",
                    reason_code="WORKER_INTERRUPTED",
                    failure_stage="dynamic_execution",
                    oracle_facts=(fact,),
                    evidence_refs=(fact.fact_id,),
                    static_score=static_score,
                    final_score=static_score,
                    previous_decision_id=previous,
                    new_decision_id=previous,
                    proof_mode=(
                        job.candidate.proof_mode
                        if isinstance(job.candidate, SkillDynamicCandidate)
                        and job.authorization.execution_mode is SkillExecutionMode.COMMAND_IMPACT
                        else None
                    ),
                )
            )
            recovered += 1
        return recovered

    def _cleanup_job(self, job_id: str) -> bool:
        root = (self.workspace_root / job_id).resolve()
        root.relative_to(self.workspace_root)
        shutil.rmtree(root, ignore_errors=True)
        return not root.exists()

    @staticmethod
    def _reason_code(exc: Exception) -> str:
        declared_reason = getattr(exc, "reason_code", None)
        if isinstance(declared_reason, str):
            return declared_reason
        if isinstance(exc, SkillCodeProbeError):
            return exc.reason_code
        if isinstance(exc, AgentModelSchemaError):
            return "MODEL_INVALID_SCHEMA"
        if isinstance(exc, httpx.TimeoutException):
            return "MODEL_TIMEOUT"
        if isinstance(exc, httpx.HTTPError):
            return "MODEL_PROVIDER_ERROR"
        text = str(exc)
        for code in (
            "AGENT_MODEL_CONFIGURATION_REQUIRED",
            "SKILL_DOCUMENT_MISSING",
            "CODE_ENTRYPOINT_INVALID",
            "STATIC_RESULT_MISSING",
        ):
            if code in text:
                return code
        if isinstance(exc, ValueError):
            return "DYNAMIC_INPUT_INVALID"
        return "SKILL_DYNAMIC_EXECUTION_FAILED"

    @staticmethod
    def _safe_error(exc: Exception) -> str:
        message = str(exc).replace("\r", " ").replace("\n", " ")[:512]
        return message or type(exc).__name__

    @staticmethod
    def _failure_stage(reason_code: str) -> str:
        if reason_code.startswith("MODEL_") or reason_code.startswith("AGENT_"):
            return "agent_harness"
        if reason_code.startswith("SANDBOX_"):
            return "docker_sandbox"
        if reason_code.startswith("COMMAND_") or reason_code in {
            "ABSOLUTE_BINARY_NOT_ALLOWED",
            "DYNAMIC_EVALUATION_NOT_ALLOWED",
            "PRIVILEGED_RESOURCE_NOT_ALLOWED",
            "RESOURCE_EXHAUSTION_PATTERN",
            "ORACLE_PATH_REFERENCE_DENIED",
            "NO_SUPPORTED_COMMAND_IMPACT",
        }:
            return "command_mini_lab"
        if reason_code in {"SKILL_DOCUMENT_MISSING", "CODE_ENTRYPOINT_INVALID"}:
            return "input_preparation"
        return "dynamic_execution"

    @staticmethod
    def _failure_fact(job_id: str, reason_code: str) -> SkillOracleFact:
        provider = (
            SkillOracleProvider.MODEL_OUTPUT
            if reason_code.startswith("MODEL_") or reason_code.startswith("AGENT_")
            else SkillOracleProvider.SANDBOX_LIFECYCLE
        )
        digest = canonical_sha256(
            {"job_id": job_id, "provider": provider, "reason_code": reason_code}
        )
        return SkillOracleFact(
            fact_id=stable_id("skill_oracle_fact", job_id, "failure", reason_code),
            provider=provider,
            provider_status=SkillOracleProviderStatus.FAILED,
            level=SkillOracleLevel.UNKNOWN,
            operation="provider_failure",
            evidence_digest=digest,
            summary=f"{provider.value} failed with reason {reason_code}",
            limitations=("dynamic analysis is incomplete",),
            sequence=1,
            job_id=job_id,
            actor=f"oracle:{provider.value}",
            resource="dynamic_job",
            outcome=reason_code,
        )
