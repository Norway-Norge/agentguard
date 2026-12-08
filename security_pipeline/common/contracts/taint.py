"""Single complete taint-path contract shared by Skill and MCP pipelines."""

from __future__ import annotations

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1 import SourceTrust, TaintLabel
from agentshield.agentguard.contracts.v1.base import Confidence, ContractModel
from agentshield.agentguard.security_pipeline.common.enums import (
    AnalysisStatus,
    ExecutionProof,
    PathKind,
    PathReachability,
    ProofLevel,
    ProofStatus,
    TaintState,
    TaintStepKind,
)

_SHA256 = r"^[a-f0-9]{64}$"
_TREATMENT_KINDS = {
    TaintStepKind.GUARD,
    TaintStepKind.VALIDATOR,
    TaintStepKind.SANITIZER,
    TaintStepKind.DECLASSIFIER,
}


class TaintLabelState(ContractModel):
    label: TaintLabel
    state: TaintState
    source_trust: SourceTrust
    source_confidence: Confidence
    propagation_confidence: Confidence


def aggregate_label_state(states: tuple[TaintLabelState, ...]) -> TaintState:
    values = {item.state for item in states}
    if TaintState.TAINTED in values:
        return TaintState.TAINTED
    if TaintState.UNKNOWN in values or len(values) != 1:
        return TaintState.UNKNOWN
    return next(iter(values))


class TaintEndpoint(ContractModel):
    endpoint_type: str = Field(min_length=1)
    location: str = Field(min_length=1)
    labels: tuple[TaintLabel, ...] = Field(min_length=1)
    confidence: Confidence
    rule_id: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = Field(min_length=1)


class TaintStep(ContractModel):
    kind: TaintStepKind
    location: str = Field(min_length=1)
    input_labels: tuple[TaintLabel, ...] = Field(min_length=1)
    output_labels: tuple[TaintLabel, ...] = Field(min_length=1)
    input_state: TaintState
    output_state: TaintState
    confidence: Confidence
    rule_id: str | None = Field(default=None, min_length=1)
    evidence_refs: tuple[str, ...] = ()
    applicable_sinks: tuple[str, ...] = ()
    preconditions: tuple[str, ...] = ()
    proof_status: ProofStatus = ProofStatus.NOT_APPLICABLE
    input_label_states: tuple[TaintLabelState, ...] = ()
    output_label_states: tuple[TaintLabelState, ...] = ()

    @model_validator(mode="after")
    def validate_state_transition(self) -> TaintStep:
        if bool(self.input_label_states) is not bool(self.output_label_states):
            raise ValueError("per-label state transitions require both input and output states")
        if self.input_label_states:
            if {item.label for item in self.input_label_states} != set(self.input_labels):
                raise ValueError("input per-label states must cover every input label exactly once")
            if {item.label for item in self.output_label_states} != set(self.output_labels):
                raise ValueError(
                    "output per-label states must cover every output label exactly once"
                )
            if len(self.input_label_states) != len(set(self.input_labels)) or len(
                self.output_label_states
            ) != len(set(self.output_labels)):
                raise ValueError("per-label states cannot contain duplicate labels")
            if aggregate_label_state(self.input_label_states) is not self.input_state:
                raise ValueError("input state must aggregate the per-label input states")
            if aggregate_label_state(self.output_label_states) is not self.output_state:
                raise ValueError("output state must aggregate the per-label output states")
            safer = {
                TaintState.VALIDATED,
                TaintState.SANITIZED,
                TaintState.DECLASSIFIED,
            }
            if any(
                before.state is not after.state and after.state in safer
                for before, after in zip(
                    sorted(self.input_label_states, key=lambda item: item.label),
                    sorted(self.output_label_states, key=lambda item: item.label),
                    strict=True,
                )
            ) and (
                self.kind not in _TREATMENT_KINDS or self.proof_status is not ProofStatus.PROVEN
            ):
                raise ValueError("safer per-label states require a proven treatment")
        if self.kind is TaintStepKind.TRANSFORM and not set(self.input_labels).issubset(
            self.output_labels
        ):
            raise ValueError("transform steps must preserve all input taint labels")
        if self.kind is TaintStepKind.TRANSFORM and self.output_state not in {
            self.input_state,
            TaintState.UNKNOWN,
        }:
            raise ValueError("transform steps cannot produce a safer taint state")
        state_changed = self.input_state is not self.output_state
        if state_changed and not (self.rule_id and self.evidence_refs):
            raise ValueError("every taint state change requires a rule and evidence")
        if self.kind in _TREATMENT_KINDS and not (
            self.rule_id and self.evidence_refs and self.applicable_sinks and self.preconditions
        ):
            raise ValueError(
                "guard, validator, sanitizer, and declassifier steps require a rule, "
                "evidence, applicable sinks, and preconditions"
            )
        if self.kind in _TREATMENT_KINDS:
            if self.proof_status is ProofStatus.UNPROVEN and (
                self.output_state is not TaintState.UNKNOWN
                or not set(self.input_labels).issubset(self.output_labels)
            ):
                raise ValueError("unproven treatment must preserve labels in UNKNOWN state")
            if self.proof_status is ProofStatus.BYPASSED and (
                self.output_state is not TaintState.TAINTED
                or not set(self.input_labels).issubset(self.output_labels)
            ):
                raise ValueError("bypassed treatment must preserve labels in TAINTED state")
            safe_states = {
                TaintState.VALIDATED,
                TaintState.SANITIZED,
                TaintState.DECLASSIFIED,
            }
            if self.output_state in safe_states and self.proof_status is not ProofStatus.PROVEN:
                raise ValueError("safer treatment state requires proven evidence")
        return self


class TaintPathContract(ContractModel):
    path_id: str = Field(min_length=1)
    target_hash: str = Field(pattern=_SHA256)
    source: TaintEndpoint
    source_trust: SourceTrust
    source_state: TaintState = TaintState.TAINTED
    steps: tuple[TaintStep, ...]
    sink: TaintEndpoint
    impact: str = Field(min_length=1)
    state: TaintState
    confidence: Confidence
    analysis_complete: bool
    truncation_reason: str | None = Field(default=None, min_length=1)
    label_states: tuple[TaintLabelState, ...] = ()
    path_kind: PathKind = PathKind.CODE_DATA_FLOW
    proof_level: ProofLevel = ProofLevel.PROVEN
    analysis_status: AnalysisStatus = AnalysisStatus.COMPLETE
    analysis_scope: tuple[str, ...] = ("static_taint",)
    supported_scope: tuple[str, ...] = ("intra_function",)
    unsupported_scope: tuple[str, ...] = ()
    reachability: PathReachability = PathReachability.UNKNOWN
    execution_proof: ExecutionProof = ExecutionProof.STATIC_UNKNOWN

    @model_validator(mode="before")
    @classmethod
    def map_legacy_completeness(cls, value: object) -> object:
        if not isinstance(value, dict):
            return value
        payload = dict(value)
        if "analysis_status" not in payload:
            payload["analysis_status"] = (
                AnalysisStatus.COMPLETE
                if payload.get("analysis_complete", False)
                else AnalysisStatus.TRUNCATED
            )
        if "proof_level" not in payload and not payload.get("analysis_complete", False):
            payload["proof_level"] = ProofLevel.POTENTIAL
        return payload

    @model_validator(mode="after")
    def validate_completeness(self) -> TaintPathContract:
        if self.path_kind is not PathKind.CODE_DATA_FLOW:
            raise ValueError("taint paths must use CODE_DATA_FLOW")
        if self.analysis_complete is (self.analysis_status is not AnalysisStatus.COMPLETE):
            raise ValueError("legacy and 1.2 analysis completeness must agree")
        if self.execution_proof is ExecutionProof.DYNAMIC_CONFIRMED:
            raise ValueError("static taint evidence cannot claim dynamic execution")
        if self.label_states:
            if {item.label for item in self.label_states} != set(self.sink.labels):
                raise ValueError("final per-label states must cover every sink label exactly once")
            if len(self.label_states) != len(set(self.sink.labels)):
                raise ValueError("final per-label states cannot contain duplicate labels")
            if aggregate_label_state(self.label_states) is not self.state:
                raise ValueError("path state must aggregate final per-label states")
        if not self.analysis_complete and self.truncation_reason is None:
            raise ValueError("incomplete taint analysis requires a truncation reason")
        if self.analysis_complete and self.truncation_reason is not None:
            raise ValueError("complete taint analysis cannot have a truncation reason")
        final_state = self.steps[-1].output_state if self.steps else self.source_state
        final_labels = self.steps[-1].output_labels if self.steps else self.source.labels
        if self.state is not final_state:
            raise ValueError("path state must equal the final recorded taint state")
        if set(self.sink.labels) != set(final_labels):
            raise ValueError("sink labels must equal the final recorded taint labels")
        protected_states = {
            TaintState.VALIDATED,
            TaintState.SANITIZED,
            TaintState.DECLASSIFIED,
        }
        if self.state in protected_states and not any(
            step.output_state is self.state
            and step.proof_status is ProofStatus.PROVEN
            and self.sink.endpoint_type in step.applicable_sinks
            for step in self.steps
        ):
            raise ValueError("safe path state requires proven treatment for the actual sink")
        return self
