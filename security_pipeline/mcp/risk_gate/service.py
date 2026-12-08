"""M07 orchestration from M02 MCP clusters to connection and monitoring policy."""

from __future__ import annotations

from datetime import UTC, datetime

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.evidence.enums import EvidenceTier
from agentshield.agentguard.security_pipeline.evidence.models import ClusterResult, Finding
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import ToolSnapshotSet
from agentshield.agentguard.security_pipeline.mcp.risk_gate.aggregation import aggregation_records
from agentshield.agentguard.security_pipeline.mcp.risk_gate.confidence import McpConfidenceCalculator
from agentshield.agentguard.security_pipeline.mcp.risk_gate.hardblock import McpHardBlockChecker
from agentshield.agentguard.security_pipeline.mcp.risk_gate.models import (
    AuditAction,
    ConnectionRecommendation,
    GateAuditRecord,
    McpRiskDecision,
    McpScoringConfig,
    RecoveryApproval,
)
from agentshield.agentguard.security_pipeline.mcp.risk_gate.policy import (
    connection_recommendation,
    monitoring_policy,
    runtime_policy,
)
from agentshield.agentguard.security_pipeline.mcp.risk_gate.scoring import (
    McpAttackChainScorer,
    aggregate_chain_scores,
)
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import LlmReview


class McpRiskGateService:
    def __init__(self, config: McpScoringConfig | None = None) -> None:
        self.config = config or McpScoringConfig()
        self.confidence = McpConfidenceCalculator(self.config)
        self.scorer = McpAttackChainScorer(self.config)
        self.hard_blocks = McpHardBlockChecker()

    def decide(
        self,
        result: ClusterResult,
        *,
        snapshots: tuple[ToolSnapshotSet, ...] = (),
        previous_decision: McpRiskDecision | None = None,
        recovery_approval: RecoveryApproval | None = None,
        now: datetime | None = None,
        llm_reviews: tuple[LlmReview, ...] = (),
        analysis_incomplete: bool = False,
        semantic_review_reason_codes: tuple[str, ...] = (),
    ) -> McpRiskDecision:
        checked_at = (now or datetime.now(UTC)).astimezone(UTC)
        findings = tuple(result.active_findings)
        if any(
            finding.evidence_tier is not EvidenceTier.FORMAL or not finding.active
            for finding in findings
        ):
            raise ValueError("M07 scoring and hard blocks accept only active Formal findings")
        if any(
            finding.target_type not in {TargetType.MCP_SOURCE, TargetType.MCP_REMOTE}
            for finding in findings
        ):
            raise ValueError("M07 accepts MCP source or remote findings only")
        if previous_decision and previous_decision.target_hash != result.target_hash:
            raise ValueError("previous MCP decision must reference the same target")
        aggregations = aggregation_records(result)
        finding_ids = {item.finding_id for item in findings}
        review_ids = [item.finding_id for item in llm_reviews]
        if len(review_ids) != len(set(review_ids)) or not set(review_ids).issubset(finding_ids):
            raise ValueError("LLM reviews must uniquely reference MCP findings")
        if any(not item for item in semantic_review_reason_codes):
            raise ValueError("semantic review reason codes must be non-empty")
        semantic_review_reason_codes = tuple(dict.fromkeys(semantic_review_reason_codes))
        independent_counts = {
            finding_id: cluster.independent_engine_count
            for cluster in result.clusters
            for finding_id in cluster.member_finding_ids
        }
        confidence_records = self.confidence.calculate_all(
            findings, llm_reviews, independent_counts
        )
        confidence_by_id = {record.finding_id: record for record in confidence_records}
        calibrated_findings = tuple(
            finding.model_copy(
                update={
                    "calibrated_confidence": confidence_by_id[finding.finding_id].final_confidence
                }
            )
            for finding in findings
        )
        findings_by_id: dict[str, Finding] = {
            finding.finding_id: finding for finding in calibrated_findings
        }
        cluster_scores = tuple(
            self.scorer.score(cluster, findings_by_id, confidence_by_id)
            for cluster in result.clusters
        )
        hard_block_reasons = self.hard_blocks.check(
            cluster_scores,
            result.clusters,
            findings_by_id,
        )
        hard_block = bool(hard_block_reasons)
        total = aggregate_chain_scores(tuple(score.final_score for score in cluster_scores))
        recommendation = connection_recommendation(total, hard_block=hard_block)
        zero_static_score = total <= 0.0 and not hard_block
        if not zero_static_score and analysis_incomplete and recommendation in {
            ConnectionRecommendation.ALLOW_MONITORED,
            ConnectionRecommendation.CONNECT_WITH_GUARDRAILS,
        }:
            recommendation = ConnectionRecommendation.MANUAL_REVIEW
        semantic_review_requires_manual = bool(semantic_review_reason_codes)
        if semantic_review_requires_manual and recommendation in {
            ConnectionRecommendation.ALLOW_MONITORED,
            ConnectionRecommendation.CONNECT_WITH_GUARDRAILS,
        }:
            recommendation = ConnectionRecommendation.MANUAL_REVIEW
        recovering = bool(
            previous_decision
            and previous_decision.recommendation is ConnectionRecommendation.BLOCK_CONNECTION
            and recommendation is not ConnectionRecommendation.BLOCK_CONNECTION
        )
        approval_valid = bool(recovery_approval and checked_at <= recovery_approval.valid_until)
        recovery_blocked = recovering and not approval_valid
        if recovery_blocked:
            recommendation = ConnectionRecommendation.BLOCK_CONNECTION
        policy = runtime_policy(recommendation, calibrated_findings)
        monitor = monitoring_policy(recommendation, snapshots)
        evidence_refs = tuple(
            sorted(
                {
                    evidence.evidence_id
                    for finding in calibrated_findings
                    for evidence in finding.evidence
                }
            )
        ) or (f"target:{result.target_hash}",)
        if recovery_blocked:
            audit_action = AuditAction.RECOVERY_REQUESTED
            audit_reason = "connection recovery denied until explicit approval is supplied"
            actor = "m07-gate"
            approval_id = None
        elif recovering and recovery_approval:
            audit_action = AuditAction.RECOVER
            audit_reason = recovery_approval.reason
            actor = recovery_approval.approver
            approval_id = recovery_approval.approval_id
        elif recommendation is ConnectionRecommendation.BLOCK_CONNECTION:
            audit_action = AuditAction.BLOCK
            audit_reason = "MHB or score threshold requires connection block"
            actor = "m07-gate"
            approval_id = None
        elif recommendation is ConnectionRecommendation.MANUAL_REVIEW:
            audit_action = AuditAction.RESTRICT
            if semantic_review_requires_manual:
                audit_reason = (
                    "LLM semantic candidate requires manual or dynamic verification; "
                    "no static score or Hard Block was created"
                )
            elif analysis_incomplete:
                audit_reason = "analysis coverage is incomplete; test-only access pending review"
            else:
                audit_reason = "test-only access pending manual security review"
            actor = "m07-gate"
            approval_id = None
        else:
            audit_action = AuditAction.ALLOW
            audit_reason = "connection allowed only under emitted runtime and monitoring policy"
            actor = "m07-gate"
            approval_id = None
        audit = GateAuditRecord(
            action=audit_action,
            recorded_at=checked_at,
            actor=actor,
            reason=audit_reason,
            evidence_refs=evidence_refs,
            approval_id=approval_id,
        )
        trace = (
            "Step1 consume M02 root-cause clusters; one cluster equals one scoring unit",
            *(
                entry
                for aggregation in aggregations
                for entry in (
                    f"aggregation={aggregation.cluster_id}",
                    *aggregation.calculation_trace,
                )
            ),
            f"scoring_config={self.config.version}",
            "C_i=clamp(c_i*k_i); no independent analyzer reliability coefficient",
            *(
                entry
                for confidence in confidence_records
                for entry in (
                    f"finding={confidence.finding_id}",
                    *confidence.calculation_trace,
                )
            ),
            *(
                entry
                for score in cluster_scores
                for entry in (
                    f"cluster={score.cluster_id}",
                    *score.calculation_trace,
                )
            ),
            "aggregate=min(100,S1+0.50*S2+0.25*S3+0.125*sum(S4...Sm))",
            f"total_score={total:.6f}",
            f"zero_static_score_normal={str(zero_static_score).lower()}",
            f"hard_block={str(hard_block).lower()}",
            f"analysis_incomplete={str(analysis_incomplete).lower()}",
            f"semantic_review_requires_manual={str(semantic_review_requires_manual).lower()}",
            f"semantic_review_reasons={','.join(semantic_review_reason_codes) or 'none'}",
            f"MHB={','.join(reason.code for reason in hard_block_reasons) or 'none'}",
            f"recovery_blocked={str(recovery_blocked).lower()}",
            f"recommendation={recommendation}",
            f"runtime_policy={policy.model_dump_json()}",
            f"monitoring_enabled={str(monitor.enabled).lower()}",
        )
        decision_id = stable_id(
            "mcp_risk_decision",
            result.target_hash,
            self.config.version,
            tuple(
                (
                    score.cluster_id,
                    round(score.final_score, 9),
                    score.mitigation_level,
                )
                for score in cluster_scores
            ),
            tuple(reason.code for reason in hard_block_reasons),
            round(total, 9),
            recommendation,
            analysis_incomplete,
            semantic_review_reason_codes,
            recovery_blocked,
            recovery_approval.approval_id if recovery_approval else None,
        )
        return McpRiskDecision(
            decision_id=decision_id,
            target_hash=result.target_hash,
            scoring_config_version=self.config.version,
            aggregations=aggregations,
            finding_confidences=confidence_records,
            cluster_scores=cluster_scores,
            total_score=total,
            hard_block=hard_block,
            hard_block_reasons=hard_block_reasons,
            recovery_blocked=recovery_blocked,
            recommendation=recommendation,
            runtime_policy=policy,
            monitoring_policy=monitor,
            audit_trail=(
                *(previous_decision.audit_trail if previous_decision else ()),
                audit,
            ),
            calculation_trace=trace,
        )
