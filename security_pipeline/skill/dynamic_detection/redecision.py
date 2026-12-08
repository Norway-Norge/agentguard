"""Monotonic Skill Gate re-decision from independent dynamic evidence."""

from __future__ import annotations

from agentshield.agentguard.contracts.v1 import FindingVerification
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.evidence.enums import OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import DynamicEvidence
from agentshield.agentguard.security_pipeline.evidence.service import EvidenceService
from agentshield.agentguard.security_pipeline.platform.llm.advice.service import ResolutionAdviceService
from agentshield.agentguard.security_pipeline.platform.models import StoredScanResult
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillDynamicCandidate,
    SkillDynamicFinding,
    SkillOracleFact,
    SkillOracleLevel,
)
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import SkillRiskDecision
from agentshield.agentguard.security_pipeline.skill.risk_gate.service import risk_and_recommendation


class SkillDynamicRedecisionService:
    def __init__(self, *, advice: ResolutionAdviceService | None = None) -> None:
        self.evidence = EvidenceService()
        self.advice = advice

    def apply(
        self,
        *,
        stored: StoredScanResult,
        job_id: str,
        candidate: SkillDynamicCandidate,
        facts: tuple[SkillOracleFact, ...],
        highest: SkillOracleLevel,
        dynamic_findings: tuple[SkillDynamicFinding, ...] = (),
        analysis_complete: bool = False,
    ) -> StoredScanResult:
        if not isinstance(stored.decision, SkillRiskDecision):
            raise TypeError("Skill dynamic re-decision requires a Skill decision")
        confirmed = analysis_complete and highest in {
            SkillOracleLevel.EFFECT_OBSERVED,
            SkillOracleLevel.CONTROLLED_EXFIL_CONFIRMED,
        }
        corroborated = analysis_complete and highest in {
            SkillOracleLevel.TOOL_REQUESTED,
            SkillOracleLevel.POLICY_BLOCKED,
        }
        evidence_refs = tuple(item.fact_id for item in facts)
        findings = tuple(
            finding.model_copy(
                update={
                    "verification": (
                        FindingVerification.CONFIRMED if confirmed else finding.verification
                    ),
                    "dynamic_evidence": DynamicEvidence(
                        call_id=job_id,
                        tool=(candidate.entrypoint or candidate.scenario_profiles[0]),
                        parameter_summary="[no invocation parameters]",
                        return_summary=(
                            f"[SUMMARY:sha256:{canonical_sha256(evidence_refs)[:12]}]"
                            if confirmed or corroborated
                            else None
                        ),
                        canary_evidence=tuple(
                            item.fact_id
                            for item in facts
                            if item.level is SkillOracleLevel.CONTROLLED_EXFIL_CONFIRMED
                        ),
                        oracle_status=(
                            OracleStatus.CONFIRMED if confirmed else OracleStatus.INCONCLUSIVE
                        ),
                        source_available=True,
                    ),
                }
            )
            if finding.finding_id in candidate.source_finding_ids and (confirmed or corroborated)
            else finding
            for finding in stored.evidence.findings
        )
        clustered = self.evidence.cluster(findings) if findings else None
        previous = stored.decision
        base = previous
        dynamic_delta = max(
            (item.score_delta for item in dynamic_findings if item.scored),
            default=0.0,
        )
        final_score = min(100.0, previous.total_score + dynamic_delta)
        risk_level, recommendation = risk_and_recommendation(
            final_score,
            hard_block=previous.hard_block,
        )
        decision_id = stable_id(
            "skill_dynamic_decision",
            previous.decision_id,
            job_id,
            highest,
            evidence_refs,
        )
        trace = (
            *base.calculation_trace,
            f"dynamic_job={job_id}",
            f"previous_decision={previous.decision_id}",
            f"dynamic_level={highest.value}",
            f"static_score={previous.total_score:.6f}",
            f"dynamic_score_delta={dynamic_delta:.6f}",
            f"final_score={final_score:.6f}",
            f"dynamic_analysis_complete={str(analysis_complete).lower()}",
            "dynamic_not_observed_never_reduces_static_risk=true",
        )
        decision_hash = canonical_sha256(
            {
                "decision_id": decision_id,
                "previous": previous.decision_hash,
                "job": job_id,
                "level": highest,
                "score": final_score,
                "recommendation": recommendation,
                "evidence": evidence_refs,
            }
        )
        decision = base.model_copy(
            update={
                "decision_id": decision_id,
                "decision_hash": decision_hash,
                "calculation_trace": trace,
                "total_score": final_score,
                "risk_level": risk_level,
                "recommendation": recommendation,
            }
        )
        evidence = stored.evidence.model_copy(
            update={
                "findings": findings,
                "clusters": clustered.clusters
                if clustered is not None
                else stored.evidence.clusters,
                "attack_paths": (
                    clustered.attack_paths
                    if clustered is not None
                    else stored.evidence.attack_paths
                ),
                "analysis_runs": (
                    *stored.evidence.analysis_runs,
                    {
                        "engine": "skill_dynamic_oracle",
                        "component_kind": "dynamic",
                        "engine_version": "skill-dynamic-oracle-1.3.0",
                        "rule_version": "skill-runtime-policy-1.4.0",
                        "status": "completed",
                        "analysis_scope": job_id,
                        "finding_count": len(candidate.source_finding_ids),
                        "raw_hit_count": len(facts),
                        "normalized_finding_count": len(candidate.source_finding_ids),
                        "highest_level": highest.value,
                        "analysis_complete": analysis_complete,
                        "dynamic_score_delta": dynamic_delta,
                    },
                ),
            }
        )
        resolution_advice = None
        if self.advice is not None:
            resolution_advice = self.advice.generate(
                target_hash=stored.task.target_hash,
                frozen_decision=decision,
                findings=findings,
                instruction_flows=stored.evidence.instruction_flows,
                uncertainties=stored.evidence.uncertainty_assessments,
                clusters=evidence.clusters,
            )
        return StoredScanResult(
            task=stored.task,
            evidence=evidence,
            decision=decision,
            rule_bundle_version=stored.rule_bundle_version,
            llm_model=stored.llm_model,
            llm_detection_review=stored.llm_detection_review,
            resolution_advice=resolution_advice,
            security_analysis=stored.security_analysis,
        )
