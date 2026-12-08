"""Production executors connecting staged inputs to the plans-v2 detector pipeline."""

from __future__ import annotations

import shutil
from datetime import timedelta
from pathlib import Path
from secrets import token_hex
from urllib.parse import urlsplit

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.common.enums import DetectionMode, TargetType
from agentshield.agentguard.security_pipeline.evidence.fusion_plus import PlusEvidenceFusionService
from agentshield.agentguard.security_pipeline.evidence.models import ClusterResult, EvidenceGraph
from agentshield.agentguard.security_pipeline.input_context import InputContextService
from agentshield.agentguard.security_pipeline.input_context.models import (
    RemoteAuthorization,
    RemoteTargetRequest,
    UnifiedInputContext,
)
from agentshield.agentguard.security_pipeline.intent import IntentAssessmentService
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection import (
    DynamicMcpDetectionService,
    DynamicScanBudget,
    ExecutionAuthorization,
    ScanTermination,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.http_transport import (
    HttpDynamicMcpTransport,
)
from agentshield.agentguard.security_pipeline.mcp.risk_gate import McpRiskGateService
from agentshield.agentguard.security_pipeline.mcp.source_detection import McpSourceDetectionService
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import DynamicTestCandidate
from agentshield.agentguard.security_pipeline.mcp.source_detection.repository import (
    McpRepositoryScanReport,
    repository_decision,
)
from agentshield.agentguard.security_pipeline.platform.application.queues import WorkerProfile
from agentshield.agentguard.security_pipeline.platform.llm.advice.schemas import LlmResolutionAdvice
from agentshield.agentguard.security_pipeline.platform.llm.advice.service import ResolutionAdviceService
from agentshield.agentguard.security_pipeline.platform.llm.review.schemas import LlmDetectionReviewBatch
from agentshield.agentguard.security_pipeline.platform.llm.review.service import DetectionReviewService
from agentshield.agentguard.security_pipeline.platform.llm.review.supply_context import (
    build_supply_chain_review_context,
)
from agentshield.agentguard.security_pipeline.platform.llm.security_analysis.schemas import (
    SecurityKeyPointsAnalysis,
)
from agentshield.agentguard.security_pipeline.platform.llm.security_analysis.service import (
    SecurityKeyPointsAnalysisService,
)
from agentshield.agentguard.security_pipeline.platform.models import (
    ScanEvidenceBundle,
    ScanTask,
    StoredScanResult,
)
from agentshield.agentguard.security_pipeline.platform.security import AuthorizationRegistry
from agentshield.agentguard.security_pipeline.platform.staging import StagedInputStore
from agentshield.agentguard.security_pipeline.skill.detection import SkillDetectionService
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.candidates import (
    build_skill_dynamic_candidates,
)
from agentshield.agentguard.security_pipeline.skill.risk_gate import SkillRiskGateService


def _empty_cluster(target_hash: str) -> ClusterResult:
    return ClusterResult(
        target_hash=target_hash,
        active_findings=(),
        clusters=(),
        attack_paths=(),
        evidence_graph=EvidenceGraph(target_hash=target_hash, nodes=(), edges=()),
        algorithm_version="1.2.0",
    )


def _independent_counts(clustered: ClusterResult) -> dict[str, int]:
    return {
        finding_id: cluster.independent_engine_count
        for cluster in clustered.clusters
        for finding_id in cluster.member_finding_ids
    }


def _post_analysis_runs(
    review: LlmDetectionReviewBatch | None,
    advice: LlmResolutionAdvice | None,
    security_analysis: SecurityKeyPointsAnalysis | None = None,
    dynamic_candidates: tuple[DynamicTestCandidate, ...] | None = None,
) -> tuple[dict[str, JsonValue], ...]:
    runs: list[dict[str, JsonValue]] = [
        ({
            "engine": "llm_detection_review",
            "component_kind": "llm",
            "engine_version": review.prompt_version,
            "rule_version": review.prompt_version,
            "status": review.status.value.casefold(),
            "analysis_scope": "root_cause_clusters",
            "finding_count": len(review.reviews),
            "raw_hit_count": 0,
            "normalized_finding_count": len(review.reviews),
            "eligible_subject_count": review.eligible_subject_count,
            "reviewed_subject_count": review.reviewed_subject_count,
            "failed_subject_count": review.failed_subject_count,
            "skipped_subject_count": review.skipped_subject_count,
            "coverage_ratio": review.coverage_ratio,
            "error_type": review.degradation_reason,
        } if review is not None else {
            "engine": "llm_detection_review",
            "component_kind": "llm",
            "engine_version": "not-run",
            "rule_version": "not-run",
            "status": "skipped",
            "analysis_scope": "classification_only",
            "finding_count": 0,
            "raw_hit_count": 0,
            "normalized_finding_count": 0,
            "error_type": "CLASSIFICATION_ONLY",
        }),
    ]
    runs.append(
        {
            "engine": "llm_resolution_advice",
            "component_kind": "llm",
            "engine_version": advice.prompt_version if advice is not None else "not-run",
            "rule_version": advice.prompt_version if advice is not None else "not-run",
            "status": advice.advice_status.value.casefold() if advice is not None else "skipped",
            "analysis_scope": "frozen_decision",
            "finding_count": 0,
            "raw_hit_count": 0,
            "normalized_finding_count": 0,
            "action_count": len(advice.recommended_actions) if advice is not None else 0,
            "error_type": (
                advice.audit.get("error_type")
                if advice is not None
                else "DETECTION_REVIEW_UNAVAILABLE"
            ),
        }
    )
    runs.append(
        {
            "engine": "llm_security_key_points",
            "component_kind": "llm",
            "engine_version": (
                security_analysis.prompt_version if security_analysis is not None else "not-run"
            ),
            "rule_version": (
                security_analysis.prompt_version if security_analysis is not None else "not-run"
            ),
            "status": (
                security_analysis.status.value.casefold()
                if security_analysis is not None
                else "skipped"
            ),
            "analysis_scope": "scanner_evidence_summary",
            "finding_count": 0,
            "raw_hit_count": 0,
            "normalized_finding_count": 0,
            "evidence_ref_count": (
                len(security_analysis.evidence_refs) if security_analysis is not None else 0
            ),
            "error_type": (
                security_analysis.audit.get("error_type")
                if security_analysis is not None
                else "NOT_RUN"
            ),
        }
    )
    if dynamic_candidates is not None:
        runs.append(
            {
                "engine": "dynamic_validation",
                "component_kind": "dynamic",
                "engine_version": "mcp-dynamic-candidate-lifecycle-1.0.0",
                "rule_version": "mcp-dynamic-rules-1.1.0",
                "status": "planned" if dynamic_candidates else "skipped",
                "analysis_scope": "automatic_post_static_candidates",
                "finding_count": 0,
                "raw_hit_count": 0,
                "normalized_finding_count": 0,
                "candidate_count": len(dynamic_candidates),
                "executable_candidate_count": sum(
                    item.owner_scope == "server" and item.server_id is not None
                    for item in dynamic_candidates
                ),
            }
        )
    return tuple(runs)


def _classification_only_runs() -> tuple[dict[str, JsonValue], ...]:
    return (
        {
            "engine": "gate_pipeline",
            "component_kind": "policy",
            "engine_version": "detection-mode-1.0.0",
            "rule_version": "detection-mode-1.0.0",
            "status": "skipped",
            "analysis_scope": "classification_only",
            "finding_count": 0,
            "raw_hit_count": 0,
            "normalized_finding_count": 0,
            "error_type": None,
        },
    )


class StaticScanExecutor:
    """Run M01/M03-or-M05/M02/M04-or-M07 without target-code execution."""

    def __init__(
        self,
        staging: StagedInputStore,
        workspace_root: Path,
        *,
        contexts: InputContextService | None = None,
        skill_detector: SkillDetectionService | None = None,
        skill_gate: SkillRiskGateService | None = None,
        mcp_detector: McpSourceDetectionService | None = None,
        mcp_gate: McpRiskGateService | None = None,
        reviewer: DetectionReviewService | None = None,
        advice: ResolutionAdviceService | None = None,
        security_analysis: SecurityKeyPointsAnalysisService | None = None,
        plus_fusion: PlusEvidenceFusionService | None = None,
        retain_mcp_source_for_compatibility: bool = False,
    ) -> None:
        self.staging = staging
        self.workspace_root = workspace_root.resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.contexts = contexts or InputContextService()
        self.skill_detector = skill_detector or SkillDetectionService()
        self.skill_gate = skill_gate or SkillRiskGateService()
        self.mcp_detector = mcp_detector or McpSourceDetectionService()
        self.mcp_gate = mcp_gate or McpRiskGateService()
        self.reviewer = reviewer or DetectionReviewService()
        self.advice = advice or ResolutionAdviceService()
        self.security_analysis = security_analysis or SecurityKeyPointsAnalysisService()
        self.plus_fusion = plus_fusion or PlusEvidenceFusionService()
        self.retain_mcp_source_for_compatibility = retain_mcp_source_for_compatibility

    def execute(self, task: ScanTask, profile: WorkerProfile) -> StoredScanResult:
        if profile.network_access or profile.dynamic_execution:
            raise PermissionError("static plans-v2 executor received a privileged worker profile")
        if task.target_type not in {TargetType.SKILL, TargetType.MCP_SOURCE}:
            raise ValueError("static executor accepts Skill or MCP source tasks only")
        if task.input_reference is None:
            raise ValueError("static task is missing its staged input reference")

        source = self.staging.resolve(task.input_reference)
        workspace = self.workspace_root / f"{task.task_id}-{token_hex(6)}"
        try:
            context = self.contexts.prepare_local(
                source,
                workspace,
                target_type=task.target_type,
                rule_config_version=task.rule_version,
            )
            if context.resolved_input.target_hash != task.target_hash:
                raise ValueError("staged content hash changed after task creation")
            if task.target_type is TargetType.SKILL:
                result = self._scan_skill(task, context)
                if result.evidence.skill_dynamic_candidates:
                    isolated_root = context.resolved_input.isolated_root
                    if isolated_root is None:
                        raise ValueError("Skill context omitted its isolated source root")
                    self.staging.pin_dynamic_source(Path(isolated_root), task.target_hash)
                return result
            result = self._scan_mcp_source(task, context)
            if result.evidence.dynamic_candidates or self.retain_mcp_source_for_compatibility:
                isolated_root = context.resolved_input.isolated_root
                if isolated_root is None:
                    raise ValueError("MCP source context omitted its isolated source root")
                self.staging.pin_dynamic_source(Path(isolated_root), task.target_hash)
            return result
        finally:
            shutil.rmtree(workspace, ignore_errors=True)
            self.staging.cleanup(task.input_reference)

    def _scan_skill(
        self,
        task: ScanTask,
        context: UnifiedInputContext,
    ) -> StoredScanResult:
        scan = self.skill_detector.scan(context)
        clustered = scan.cluster_result or _empty_cluster(scan.target_hash)
        fusion = self.plus_fusion.fuse(
            target_hash=scan.target_hash,
            instruction_flows=scan.instruction_flows,
            findings=scan.findings,
            uncertainty_assessments=scan.uncertainty_assessments,
        )
        dynamic_candidates = build_skill_dynamic_candidates(
            static_task_id=task.task_id,
            plan=scan.plan,
            findings=scan.findings,
            instruction_flows=scan.instruction_flows,
            clusters=clustered.clusters,
        )
        review = None
        decision = None
        advice = None
        post_runs = _classification_only_runs()
        if task.detection_mode is not DetectionMode.CLASSIFICATION_ONLY:
            supply_chain_context = (
                build_supply_chain_review_context(
                    context.skill,
                    scan.plan,
                    scan.findings,
                    source_root=(
                        Path(context.resolved_input.isolated_root)
                        if context.resolved_input.isolated_root is not None
                        else None
                    ),
                )
                if context.skill is not None
                else None
            )
            review = self.reviewer.review(
                scan.findings,
                _independent_counts(clustered),
                scan.instruction_flows,
                clustered.clusters,
                supply_chain_context,
            )
            decision = self.skill_gate.decide(
                clustered,
                llm_reviews=self.reviewer.to_gate_reviews(
                    review, frozenset(item.finding_id for item in scan.findings)
                ),
                disposition=scan.semantic_disposition,
                uncertainties=scan.uncertainty_assessments,
            )
            advice = self.advice.generate(
                target_hash=scan.target_hash,
                frozen_decision=decision,
                findings=scan.findings,
                instruction_flows=scan.instruction_flows,
                uncertainties=scan.uncertainty_assessments,
                clusters=clustered.clusters,
            )
        security_analysis = self.security_analysis.analyze(
            target_hash=scan.target_hash,
            target_type=task.target_type.value,
            findings=scan.findings,
            recommendation=decision.recommendation if decision is not None else "CLASSIFICATION_ONLY",
            score=decision.total_score if decision is not None else None,
            review=review,
        )
        post_runs = _post_analysis_runs(review, advice, security_analysis)
        return StoredScanResult(
            task=task,
            evidence=ScanEvidenceBundle(
                findings=scan.findings,
                clusters=clustered.clusters,
                attack_paths=clustered.attack_paths,
                taint_paths=tuple(
                    finding.taint_path
                    for finding in scan.findings
                    if finding.taint_path is not None
                ),
                instruction_flows=scan.instruction_flows,
                hybrid_attack_paths=fusion.hybrid_attack_paths,
                uncertainty_assessments=scan.uncertainty_assessments,
                evidence_conflicts=fusion.conflicts,
                fusion_audit=fusion.fusion_audit,
                analysis_runs=(
                    *(item.model_dump(mode="json") for item in scan.engine_runs),
                    *post_runs,
                    {
                        "engine": "skill_dynamic_validation",
                        "component_kind": "dynamic",
                        "engine_version": "skill-dynamic-candidates-1.0.0",
                        "rule_version": "skill-dynamic-candidates-1.0.0",
                        "status": "planned" if dynamic_candidates else "skipped",
                        "analysis_scope": "authorized_skill_candidates",
                        "finding_count": 0,
                        "raw_hit_count": 0,
                        "normalized_finding_count": 0,
                        "candidate_count": len(dynamic_candidates),
                    },
                ),
                skill_dynamic_candidates=dynamic_candidates,
            ),
            decision=decision,
            intent_assessment=scan.intent_assessment,
            rule_bundle_version=task.rule_version,
            llm_model=(
                (review.model if review is not None else None)
                or (advice.model if advice is not None else None)
                or security_analysis.model
            ),
            llm_detection_review=review,
            resolution_advice=advice,
            security_analysis=security_analysis,
        )

    def _scan_mcp_source(
        self,
        task: ScanTask,
        context: UnifiedInputContext,
    ) -> StoredScanResult:
        repository = self.mcp_detector.scan_repository(
            context,
            detection_mode=task.detection_mode,
        )
        if not isinstance(repository, McpRepositoryScanReport):
            raise TypeError("MCP repository scan returned an invalid report")
        scan = repository.aggregate_scan
        clustered = scan.cluster_result or _empty_cluster(scan.target_hash)
        fusion = self.plus_fusion.fuse(
            target_hash=scan.target_hash,
            instruction_flows=scan.instruction_flows,
            findings=scan.findings,
            uncertainty_assessments=scan.uncertainty_assessments,
        )
        review = None
        decision = None
        advice = None
        post_runs = _classification_only_runs()
        if task.detection_mode is not DetectionMode.CLASSIFICATION_ONLY:
            from agentshield.agentguard.security_pipeline.platform.llm.review.mcp_supply_context import (
                build_mcp_supply_chain_review_context,
            )

            supply_context = build_mcp_supply_chain_review_context(
                scan.plan,
                scan.findings,
            )
            review = self.reviewer.review(
                scan.findings,
                _independent_counts(clustered),
                scan.instruction_flows,
                clustered.clusters,
                supply_context,
                include_candidate_findings=True,
            )
            decision = self.mcp_gate.decide(
                clustered,
                llm_reviews=self.reviewer.to_gate_reviews(
                    review,
                    frozenset(item.finding_id for item in scan.formal_findings),
                ),
                analysis_incomplete=repository.analysis_incomplete,
            )
            repository = repository.model_copy(
                update={
                    "aggregate_decision": decision,
                    "decision": repository_decision(
                        scan.target_hash,
                        repository.server_results,
                        repository.cross_server_risks,
                        scan_result_id=repository.scan_result_id,
                        canonical_decision=decision,
                        analysis_incomplete=repository.analysis_incomplete,
                    ),
                }
            )
            # Advice is independent of semantic-review coverage. A review outage must
            # be reported as a failed/not-configured advice call, not as a missing
            # advice section, so the UI can distinguish an outage from a disabled feature.
            advice = self.advice.generate(
                target_hash=scan.target_hash,
                frozen_decision=decision,
                findings=scan.formal_findings,
                instruction_flows=scan.instruction_flows,
                uncertainties=scan.uncertainty_assessments,
                clusters=clustered.clusters,
                finding_owners={
                    item.object_id: item.server_ids
                    for item in repository.evidence_ownership
                    if item.object_kind == "finding"
                },
            )
        security_analysis = self.security_analysis.analyze(
            target_hash=scan.target_hash,
            target_type=task.target_type.value,
            findings=scan.findings,
            recommendation=decision.recommendation if decision is not None else "CLASSIFICATION_ONLY",
            score=decision.total_score if decision is not None else None,
            review=review,
        )
        post_runs = _post_analysis_runs(
            review,
            advice,
            security_analysis,
            scan.dynamic_candidates,
        )
        return StoredScanResult(
            task=task,
            evidence=ScanEvidenceBundle(
                findings=scan.findings,
                clusters=clustered.clusters,
                attack_paths=clustered.attack_paths,
                taint_paths=tuple(
                    finding.taint_path
                    for finding in scan.findings
                    if finding.taint_path is not None
                ),
                analysis_runs=(
                    *(item.model_dump(mode="json") for item in scan.engine_runs),
                    *post_runs,
                ),
                instruction_flows=scan.instruction_flows,
                uncertainty_assessments=scan.uncertainty_assessments,
                hybrid_attack_paths=fusion.hybrid_attack_paths,
                dynamic_candidates=scan.dynamic_candidates,
                mcp_repository_report=repository,
            ),
            decision=decision,
            intent_assessment=scan.intent_assessment,
            rule_bundle_version=task.rule_version,
            llm_model=(
                (review.model if review is not None else None)
                or (advice.model if advice is not None else None)
                or security_analysis.model
            ),
            llm_detection_review=review,
            resolution_advice=advice,
            security_analysis=security_analysis,
        )


class DynamicScanExecutor:
    """Run a real authorization-gated M06 HTTP scan and aggregate it through M07."""

    def __init__(
        self,
        authorizations: AuthorizationRegistry,
        *,
        contexts: InputContextService | None = None,
        transport: HttpDynamicMcpTransport | None = None,
        gate: McpRiskGateService | None = None,
        reviewer: DetectionReviewService | None = None,
        advice: ResolutionAdviceService | None = None,
        security_analysis: SecurityKeyPointsAnalysisService | None = None,
        intent: IntentAssessmentService | None = None,
    ) -> None:
        self.authorizations = authorizations
        self.contexts = contexts or InputContextService()
        self.transport = transport or HttpDynamicMcpTransport()
        self.detector = DynamicMcpDetectionService(self.transport)
        self.gate = gate or McpRiskGateService()
        self.reviewer = reviewer or DetectionReviewService()
        self.advice = advice or ResolutionAdviceService()
        self.security_analysis = security_analysis or SecurityKeyPointsAnalysisService()
        self.intent = intent or IntentAssessmentService()

    def close(self) -> None:
        self.transport.close()

    def execute(self, task: ScanTask, profile: WorkerProfile) -> StoredScanResult:
        if not (profile.network_access and profile.dynamic_execution):
            raise PermissionError("dynamic plans-v2 executor requires its isolated worker profile")
        if task.target_type is not TargetType.MCP_REMOTE:
            raise ValueError("dynamic executor accepts MCP remote tasks only")
        if not (
            task.target_url and task.transport and task.threat_profile and task.authorization_id
        ):
            raise ValueError("remote task is missing its authorized connection context")
        if task.transport != "streamable-http" or task.header_references:
            raise PermissionError(
                "built-in dynamic executor accepts credential-free Streamable HTTP only"
            )
        authorization = self.authorizations.require(
            task.authorization_id,
            target_hash=task.target_hash,
            target_url=task.target_url,
            threat_profile=task.threat_profile,
            header_references=task.header_references,
        )
        parsed = urlsplit(task.target_url)
        if parsed.hostname is None:
            raise ValueError("remote task URL has no host")
        policy_reference = f"policy://m06/{task.threat_profile}"
        remote_authorization = RemoteAuthorization(
            authorization_id=authorization.authorization_id,
            credential_reference=f"secret://plans-v2/{authorization.authorization_id}",
            header_references={
                item.name: f"secret://reference/{canonical_sha256(item.reference)[:16]}"
                for item in task.header_references
            },
            allowed_hosts=(parsed.hostname,),
            allowed_path_prefixes=(parsed.path or "/",),
            valid_from=task.created_at - timedelta(seconds=1),
            valid_until=authorization.expires_at,
        )
        request = RemoteTargetRequest(
            url=task.target_url,
            transport=task.transport.replace("-", "_"),
            authorization=remote_authorization,
            threat_profile=task.threat_profile,
            call_budget=max(1, task.budget.max_calls),
            safe_mode=True,
            execution_policy_reference=policy_reference,
        )
        context, _ = self.contexts.prepare_remote(
            request,
            rule_config_version=task.rule_version,
        )
        if context.resolved_input.target_hash != task.target_hash:
            raise ValueError("remote target hash does not match its normalized URL and transport")
        dynamic = self.detector.scan(
            context,
            ExecutionAuthorization(
                authorization_id=authorization.authorization_id,
                execution_policy_reference=policy_reference,
            ),
            budget=DynamicScanBudget(total_calls=max(1, task.budget.max_calls)),
        )
        if dynamic.summary.termination is not ScanTermination.COMPLETED:
            raise RuntimeError(
                f"dynamic scan terminated without a conclusive report: "
                f"{dynamic.summary.termination}"
            )
        clustered = (
            self.detector.evidence_service.cluster(dynamic.findings)
            if dynamic.findings
            else _empty_cluster(task.target_hash)
        )
        review = self.reviewer.review(
            dynamic.findings,
            _independent_counts(clustered),
            review_domain="mcp",
        )
        decision = self.gate.decide(
            clustered,
            snapshots=dynamic.snapshots,
            llm_reviews=self.reviewer.to_gate_reviews(review),
        )
        advice = self.advice.generate(
            target_hash=task.target_hash,
            frozen_decision=decision,
            findings=dynamic.findings,
        )
        intent_assessment = self.intent.assess(
            target_hash=task.target_hash,
            findings=dynamic.findings,
        )
        security_analysis = self.security_analysis.analyze(
            target_hash=task.target_hash,
            target_type=task.target_type.value,
            findings=dynamic.findings,
            recommendation=decision.recommendation,
            score=decision.total_score,
            review=review,
        )
        return StoredScanResult(
            task=task,
            evidence=ScanEvidenceBundle(
                findings=dynamic.findings,
                clusters=clustered.clusters,
                attack_paths=clustered.attack_paths,
                taint_paths=tuple(
                    finding.taint_path
                    for finding in dynamic.findings
                    if finding.taint_path is not None
                ),
                dynamic_invocations=dynamic.invocations,
                tool_snapshots=dynamic.snapshots,
                analysis_runs=(
                    dynamic.summary.model_dump(mode="json"),
                    {
                        "engine": "llm_security_key_points",
                        "component_kind": "llm",
                        "engine_version": security_analysis.prompt_version,
                        "rule_version": security_analysis.prompt_version,
                        "status": security_analysis.status.value.casefold(),
                        "analysis_scope": "scanner_evidence_summary",
                        "finding_count": 0,
                        "raw_hit_count": 0,
                        "normalized_finding_count": 0,
                        "evidence_ref_count": len(security_analysis.evidence_refs),
                        "error_type": security_analysis.audit.get("error_type"),
                    },
                ),
            ),
            decision=decision,
            intent_assessment=intent_assessment,
            rule_bundle_version=task.rule_version,
            llm_model=review.model or advice.model,
            llm_detection_review=review,
            resolution_advice=advice,
            security_analysis=security_analysis,
        )
