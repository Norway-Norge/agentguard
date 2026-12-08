"""Explicit uncertainty is evidence, never an implicit safe result."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import Confidence, ContractModel
from agentshield.agentguard.security_pipeline.common.enums import (
    AnalysisStatus,
    ExecutionProof,
    IntentDisposition,
    PathReachability,
    UncertaintyImpact,
)
from agentshield.agentguard.security_pipeline.input_context.models import Sha256


class UncertaintyReason(StrEnum):
    AMBIGUOUS_CONTEXT = "AMBIGUOUS_CONTEXT"
    NEGATION_SCOPE_UNRESOLVED = "NEGATION_SCOPE_UNRESOLVED"
    UNRESOLVED_REFERENCE = "UNRESOLVED_REFERENCE"
    UNRESOLVED_TARGET = "UNRESOLVED_TARGET"
    UNCLASSIFIED_ASSET = "UNCLASSIFIED_ASSET"
    UNKNOWN_CALL_SEMANTICS = "UNKNOWN_CALL_SEMANTICS"
    UNSUPPORTED_LANGUAGE = "UNSUPPORTED_LANGUAGE"
    UNSUPPORTED_FRAMEWORK = "UNSUPPORTED_FRAMEWORK"
    MISSING_CFG_PROVIDER = "MISSING_CFG_PROVIDER"
    PATH_FEASIBILITY_UNKNOWN = "PATH_FEASIBILITY_UNKNOWN"
    ANALYSIS_TRUNCATED = "ANALYSIS_TRUNCATED"
    ENGINE_FAILED = "ENGINE_FAILED"
    ENGINE_CONFLICT = "ENGINE_CONFLICT"
    LLM_REVIEW_UNAVAILABLE = "LLM_REVIEW_UNAVAILABLE"
    DYNAMIC_VERIFICATION_REQUIRED = "DYNAMIC_VERIFICATION_REQUIRED"


class UncertaintyAssessment(ContractModel):
    schema_version: str = "1.2.0"
    assessment_id: str = Field(min_length=1)
    target_hash: Sha256
    disposition: IntentDisposition
    confidence: Confidence
    reason_codes: tuple[UncertaintyReason, ...] = Field(min_length=1)
    supported_scope: tuple[str, ...]
    unsupported_scope: tuple[str, ...]
    known_node_ids: tuple[str, ...]
    known_edge_ids: tuple[str, ...]
    missing_required_roles: tuple[str, ...]
    conflicting_evidence_ids: tuple[str, ...] = ()
    partial_flow_id: str | None = None
    analysis_status: AnalysisStatus
    reachability: PathReachability
    execution_proof: ExecutionProof
    resolution_advice_ref: str | None = None
    impact: UncertaintyImpact = UncertaintyImpact.LOCAL

    @model_validator(mode="after")
    def validate_uncertainty(self) -> UncertaintyAssessment:
        if self.disposition not in {IntentDisposition.UNKNOWN, IntentDisposition.SUSPICIOUS}:
            raise ValueError("uncertainty assessment requires UNKNOWN or SUSPICIOUS")
        if self.disposition is IntentDisposition.SUSPICIOUS and not (
            len(self.known_node_ids) >= 2 or self.known_edge_ids
        ):
            raise ValueError("SUSPICIOUS requires related risk evidence")
        if self.partial_flow_id is None and (self.known_node_ids or self.known_edge_ids):
            raise ValueError("known partial graph evidence requires a partial flow reference")
        if not (
            self.known_node_ids
            or self.known_edge_ids
            or self.conflicting_evidence_ids
            or self.unsupported_scope
        ):
            raise ValueError("uncertainty requires risk evidence, conflict, or unsupported scope")
        return self
