"""Schema 1.2 references-only fusion for instruction, code, and uncertainty evidence."""

from __future__ import annotations

from pydantic import Field

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.contracts import (
    EvidenceConflict,
    HybridAttackPathContract,
    InstructionFlowContract,
    UncertaintyAssessment,
)
from agentshield.agentguard.security_pipeline.common.enums import (
    IntentDisposition,
    PathReachability,
    ProofLevel,
)
from agentshield.agentguard.security_pipeline.evidence.models import Finding


class FusionAuditEntry(ContractModel):
    rule_id: str = Field(min_length=1)
    left_evidence_id: str = Field(min_length=1)
    right_evidence_id: str = Field(min_length=1)
    matched_dimensions: tuple[str, ...] = Field(min_length=1)
    confidence_adjustment: float
    reason: str = Field(min_length=1)


class PlusFusionResult(ContractModel):
    target_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    hybrid_attack_paths: tuple[HybridAttackPathContract, ...]
    conflicts: tuple[EvidenceConflict, ...]
    deduplication_keys: tuple[str, ...]
    fusion_audit: tuple[FusionAuditEntry, ...]
    calculation_trace: tuple[str, ...]


def _flow_sink(flow: InstructionFlowContract) -> str | None:
    return next((item.canonical_type for item in flow.nodes if item.kind.value == "SINK"), None)


def _flow_assets(flow: InstructionFlowContract) -> tuple[str, ...]:
    return tuple(sorted(item.canonical_type for item in flow.nodes if item.kind.value == "ASSET"))


def _taint_sink_labels(finding: Finding) -> tuple[str, ...]:
    if finding.taint_path is None:
        return ()
    return tuple(label.value for label in finding.taint_path.sink.labels)


def _taint_asset_types(finding: Finding) -> set[str]:
    if finding.taint_path is None:
        return set()
    return {
        finding.taint_path.source.endpoint_type.upper(),
        *(label.value.upper() for label in finding.labels),
        *(_taint_sink_labels(finding)),
    }


class PlusEvidenceFusionService:
    algorithm_version = "plus-fusion-1.2.0"

    def fuse(
        self,
        *,
        target_hash: str,
        instruction_flows: tuple[InstructionFlowContract, ...],
        findings: tuple[Finding, ...],
        uncertainty_assessments: tuple[UncertaintyAssessment, ...],
    ) -> PlusFusionResult:
        if any(item.target_hash != target_hash for item in instruction_flows):
            raise ValueError("instruction flow target mismatch")
        if any(item.target_hash != target_hash for item in findings):
            raise ValueError("Finding target mismatch")
        taint_findings = tuple(item for item in findings if item.taint_path is not None)
        paths: list[HybridAttackPathContract] = []
        conflicts: list[EvidenceConflict] = []
        keys: list[str] = []
        trace: list[str] = [f"algorithm={self.algorithm_version}"]
        audit: list[FusionAuditEntry] = []
        uncertainty_by_flow = {
            item.partial_flow_id: item
            for item in uncertainty_assessments
            if item.partial_flow_id is not None
        }
        for flow in instruction_flows:
            semantic_findings = tuple(
                finding
                for finding in findings
                if any(
                    evidence.normalized_payload.get("instruction_flow_id") == flow.flow_id
                    for evidence in finding.evidence
                )
            )
            flow_sink = _flow_sink(flow)
            compatible = tuple(
                finding
                for finding in taint_findings
                if set(_flow_assets(flow)).intersection(_taint_asset_types(finding))
                and finding.location is not None
                and finding.location.relative_path == flow.evidence_spans[0].relative_path
            )
            for finding in compatible:
                assert finding.taint_path is not None
                code_sink = finding.taint_path.sink.endpoint_type
                path_conflicts: tuple[EvidenceConflict, ...] = ()
                if flow_sink and code_sink != flow_sink:
                    conflict = EvidenceConflict(
                        conflict_id=stable_id(
                            "evidence_conflict", flow.flow_id, finding.taint_path.path_id, "sink"
                        ),
                        left_evidence_id=flow.flow_id,
                        right_evidence_id=finding.taint_path.path_id,
                        dimension="sink_type",
                        explanation=(
                            f"instruction sink {flow_sink} differs from code sink {code_sink}"
                        ),
                    )
                    conflicts.append(conflict)
                    path_conflicts = (conflict,)
                deduplication_key = canonical_sha256(
                    {
                        "target_hash": target_hash,
                        "root_cause": finding.root_cause,
                        "asset_types": _flow_assets(flow),
                        "instruction_sink": flow_sink,
                        "code_sink": code_sink,
                        "location": flow.evidence_spans[0].relative_path,
                    }
                )
                keys.append(deduplication_key)
                audit.append(
                    FusionAuditEntry(
                        rule_id="FUSION-TYPED-ASSET-SAME-TARGET-001",
                        left_evidence_id=flow.flow_id,
                        right_evidence_id=finding.taint_path.path_id,
                        matched_dimensions=("target_hash", "asset_type", "relative_path"),
                        confidence_adjustment=(
                            -0.15 if path_conflicts else min(flow.confidence, 1.0) * 0.05
                        ),
                        reason=(
                            "typed evidence shares target, asset class, and source document; "
                            "conflicting sink facts remain separate"
                        ),
                    )
                )
                paths.append(
                    HybridAttackPathContract(
                        hybrid_path_id=stable_id(
                            "hybrid_attack_path", target_hash, deduplication_key
                        ),
                        target_hash=target_hash,
                        root_cause=(
                            semantic_findings[0].root_cause
                            if semantic_findings
                            else finding.root_cause
                        ),
                        instruction_flow_ids=(flow.flow_id,),
                        taint_path_ids=(finding.taint_path.path_id,),
                        finding_ids=tuple(
                            sorted(
                                {
                                    finding.finding_id,
                                    *(item.finding_id for item in semantic_findings),
                                }
                            )
                        ),
                        uncertainty_assessment_ids=(
                            (uncertainty_by_flow[flow.flow_id].assessment_id,)
                            if flow.flow_id in uncertainty_by_flow
                            else ()
                        ),
                        proof_level=(
                            ProofLevel.INFERRED if path_conflicts else ProofLevel.CORROBORATED
                        ),
                        disposition=(
                            IntentDisposition.SUSPICIOUS if path_conflicts else flow.disposition
                        ),
                        confidence=min(flow.confidence, finding.calibrated_confidence),
                        reachability=(
                            PathReachability.UNREACHABLE
                            if finding.reachable.value == "unreachable"
                            else PathReachability.REACHABLE
                            if finding.reachable.value == "reachable"
                            else PathReachability.UNKNOWN
                        ),
                        conflicts=path_conflicts,
                        deduplication_key=deduplication_key,
                    )
                )
                trace.append(
                    f"flow={flow.flow_id};taint={finding.taint_path.path_id};"
                    f"conflict={str(bool(path_conflicts)).lower()}"
                )
        return PlusFusionResult(
            target_hash=target_hash,
            hybrid_attack_paths=tuple(sorted(paths, key=lambda item: item.hybrid_path_id)),
            conflicts=tuple(sorted(conflicts, key=lambda item: item.conflict_id)),
            deduplication_keys=tuple(sorted(set(keys))),
            fusion_audit=tuple(
                sorted(
                    audit,
                    key=lambda item: (item.left_evidence_id, item.right_evidence_id),
                )
            ),
            calculation_trace=tuple(trace),
        )
