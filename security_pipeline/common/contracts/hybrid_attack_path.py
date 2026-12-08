"""References-only hybrid paths for corroboration and conflict reporting."""

from __future__ import annotations

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import Confidence, ContractModel
from agentshield.agentguard.security_pipeline.common.enums import (
    IntentDisposition,
    PathKind,
    PathReachability,
    ProofLevel,
)
from agentshield.agentguard.security_pipeline.input_context.models import Sha256


class EvidenceConflict(ContractModel):
    conflict_id: str = Field(min_length=1)
    left_evidence_id: str = Field(min_length=1)
    right_evidence_id: str = Field(min_length=1)
    dimension: str = Field(min_length=1)
    explanation: str = Field(min_length=1)


class HybridAttackPathContract(ContractModel):
    schema_version: str = "1.2.0"
    hybrid_path_id: str = Field(min_length=1)
    target_hash: Sha256
    path_kind: PathKind = PathKind.HYBRID_ATTACK_PATH
    root_cause: str = Field(min_length=1)
    instruction_flow_ids: tuple[str, ...]
    taint_path_ids: tuple[str, ...]
    finding_ids: tuple[str, ...]
    dynamic_observation_ids: tuple[str, ...] = ()
    uncertainty_assessment_ids: tuple[str, ...] = ()
    proof_level: ProofLevel
    disposition: IntentDisposition
    confidence: Confidence
    reachability: PathReachability
    conflicts: tuple[EvidenceConflict, ...] = ()
    deduplication_key: str = Field(min_length=1)

    @model_validator(mode="after")
    def validate_references_only(self) -> HybridAttackPathContract:
        if self.path_kind is not PathKind.HYBRID_ATTACK_PATH:
            raise ValueError("hybrid paths must use HYBRID_ATTACK_PATH")
        if not any(
            (
                self.instruction_flow_ids,
                self.taint_path_ids,
                self.finding_ids,
                self.dynamic_observation_ids,
                self.uncertainty_assessment_ids,
            )
        ):
            raise ValueError("hybrid path requires at least one real evidence reference")
        if len(self.instruction_flow_ids) + len(self.taint_path_ids) < 2 and not self.conflicts:
            raise ValueError("hybrid path requires multiple path types or an explicit conflict")
        return self
