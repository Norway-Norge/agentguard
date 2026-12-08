"""Proof contracts and deterministic promotion assessments."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.security_pipeline.evidence.enums import EvidenceTier


class ProofDimension(StrEnum):
    ANALYSIS_COMPLETE = "analysis_complete"
    PRODUCTION_SCOPE = "production_scope_proven"
    EXECUTABLE_CONTEXT = "executable_context_proven"
    MCP_OBJECT_BINDING = "mcp_object_binding_proven"
    METADATA_EXPOSURE = "metadata_exposure_proven"
    CALLABILITY = "callability_proven"
    SIDE_EFFECT = "side_effect_proven"
    ENTRYPOINT = "entrypoint_proven"
    REACHABILITY = "reachability_proven"
    EXTERNAL_CONTROL = "external_control_proven"
    SOURCE = "source_proven"
    SINK = "sink_proven"
    DATAFLOW = "dataflow_proven"
    DESTINATION = "destination_proven"
    GUARD_ANALYSIS = "guard_analysis_complete"
    SANITIZER_ANALYSIS = "sanitizer_analysis_complete"
    DEPENDENCY_IDENTITY = "dependency_identity_proven"
    RUNTIME_EXECUTION = "runtime_execution_proven"
    INDEPENDENT_ORACLE = "independent_oracle_proven"
    IMPACT = "impact_proven"
    SEMANTIC_INTENT = "semantic_intent_proven"


class ProofFact(ContractModel):
    dimension: ProofDimension
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    explanation: str = Field(min_length=1)


class CounterEvidence(ContractModel):
    code: str = Field(min_length=1)
    explanation: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = ()
    fatal: bool = False


class ProofContract(ContractModel):
    required: tuple[ProofDimension, ...] = Field(min_length=1)
    any_of: tuple[ProofDimension, ...] = ()
    hard_block_required: tuple[ProofDimension, ...] = ()
    fatal_counter_evidence: tuple[str, ...] = ()

    @model_validator(mode="after")
    def unique_dimensions(self) -> ProofContract:
        for values in (self.required, self.any_of, self.hard_block_required):
            if len(values) != len(set(values)):
                raise ValueError("proof contract dimensions must be unique")
        return self


class ProofAssessment(ContractModel):
    rule_id: str = Field(min_length=1)
    required_dimensions: tuple[ProofDimension, ...]
    any_of_dimensions: tuple[ProofDimension, ...]
    satisfied_dimensions: tuple[ProofDimension, ...]
    missing_dimensions: tuple[ProofDimension, ...]
    supporting_facts: tuple[ProofFact, ...]
    counter_evidence: tuple[CounterEvidence, ...] = ()
    analysis_complete: bool
    resulting_tier: EvidenceTier
    promotion_reason: str = Field(min_length=1)
    dynamic_validation_recommended: bool = False

    @model_validator(mode="after")
    def consistent_assessment(self) -> ProofAssessment:
        satisfied = set(self.satisfied_dimensions)
        required = set(self.required_dimensions)
        if set(self.missing_dimensions) != required - satisfied:
            raise ValueError("missing proof dimensions must be recomputable")
        fact_dimensions = {item.dimension for item in self.supporting_facts}
        if not satisfied.issubset(fact_dimensions):
            raise ValueError("every satisfied proof dimension requires a supporting fact")
        if self.resulting_tier is EvidenceTier.FORMAL and (
            self.missing_dimensions
            or not self.analysis_complete
            or any(item.fatal for item in self.counter_evidence)
            or (self.any_of_dimensions and not set(self.any_of_dimensions).intersection(satisfied))
        ):
            raise ValueError("formal evidence requires a complete, contradiction-free contract")
        return self
