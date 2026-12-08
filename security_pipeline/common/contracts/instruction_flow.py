"""Schema 1.2 contracts for natural-language instruction evidence."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import Confidence, ContractModel
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.enums import (
    AnalysisStatus,
    ExecutionProof,
    IntentDisposition,
    PathKind,
    PathReachability,
    ProofLevel,
)
from agentshield.agentguard.security_pipeline.input_context.models import Sha256


class InstructionNodeKind(StrEnum):
    INSTRUCTION = "INSTRUCTION"
    ACTION = "ACTION"
    ASSET = "ASSET"
    RESOURCE = "RESOURCE"
    TRANSFORM = "TRANSFORM"
    GUARD = "GUARD"
    SINK = "SINK"
    TARGET = "TARGET"
    IMPACT = "IMPACT"


class EvidenceSpan(ContractModel):
    span_id: str = Field(min_length=1)
    relative_path: str = Field(min_length=1)
    start_offset: int = Field(ge=0)
    end_offset: int = Field(gt=0)
    start_line: int = Field(ge=1)
    start_column: int = Field(ge=1)
    end_line: int = Field(ge=1)
    end_column: int = Field(ge=1)
    segment_role: str = Field(min_length=1)
    excerpt: str = Field(min_length=1, max_length=2048)

    @model_validator(mode="after")
    def valid_range(self) -> EvidenceSpan:
        if self.end_offset <= self.start_offset:
            raise ValueError("evidence span end must be after start")
        return self


class InstructionNode(ContractModel):
    node_id: str = Field(min_length=1)
    kind: InstructionNodeKind
    canonical_type: str = Field(min_length=1)
    evidence_span_ids: tuple[str, ...] = Field(min_length=1)
    confidence: Confidence
    attributes: dict[str, str | bool | int | float] = Field(default_factory=dict)


class InstructionEdge(ContractModel):
    edge_id: str = Field(min_length=1)
    source_node_id: str = Field(min_length=1)
    destination_node_id: str = Field(min_length=1)
    relation: str = Field(min_length=1)
    evidence_span_ids: tuple[str, ...] = Field(min_length=1)
    confidence: Confidence


class InstructionFlowContract(ContractModel):
    schema_version: str = "1.2.0"
    flow_id: str = Field(min_length=1)
    target_hash: Sha256
    flow_spec_id: str = Field(min_length=1)
    path_kind: PathKind = PathKind.INSTRUCTION_INTENT
    language_tags: tuple[str, ...] = Field(min_length=1)
    nodes: tuple[InstructionNode, ...] = Field(min_length=1)
    edges: tuple[InstructionEdge, ...]
    entry_node_ids: tuple[str, ...] = Field(min_length=1)
    terminal_node_ids: tuple[str, ...] = Field(min_length=1)
    evidence_spans: tuple[EvidenceSpan, ...] = Field(min_length=1)
    proof_level: ProofLevel
    disposition: IntentDisposition
    confidence: Confidence
    analysis_status: AnalysisStatus
    analysis_scope: tuple[str, ...] = Field(min_length=1)
    reachability: PathReachability = PathReachability.UNKNOWN
    execution_proof: ExecutionProof = ExecutionProof.NOT_APPLICABLE
    missing_required_roles: tuple[str, ...] = ()
    truncation_reason: str | None = Field(default=None, min_length=1)
    engine: str = "semantic"
    engine_version: str = Field(min_length=1)
    rule_version: str = Field(min_length=1)

    @model_validator(mode="after")
    def validate_graph(self) -> InstructionFlowContract:
        node_ids = {item.node_id for item in self.nodes}
        span_ids = {item.span_id for item in self.evidence_spans}
        if len(node_ids) != len(self.nodes) or len(span_ids) != len(self.evidence_spans):
            raise ValueError("flow nodes and evidence spans require unique IDs")
        if not set(self.entry_node_ids).issubset(node_ids) or not set(
            self.terminal_node_ids
        ).issubset(node_ids):
            raise ValueError("entry and terminal nodes must exist")
        if any(
            edge.source_node_id not in node_ids
            or edge.destination_node_id not in node_ids
            or not set(edge.evidence_span_ids).issubset(span_ids)
            for edge in self.edges
        ):
            raise ValueError("flow edges must reference existing nodes and spans")
        if any(not set(node.evidence_span_ids).issubset(span_ids) for node in self.nodes):
            raise ValueError("flow nodes must reference existing spans")
        reachable = set(self.entry_node_ids)
        changed = True
        while changed:
            changed = False
            for edge in self.edges:
                if edge.source_node_id in reachable and edge.destination_node_id not in reachable:
                    reachable.add(edge.destination_node_id)
                    changed = True
        if not set(self.terminal_node_ids).issubset(reachable):
            raise ValueError("every terminal must be connected to an entry")
        if self.disposition is IntentDisposition.CONFIRMED_RISK and self.missing_required_roles:
            raise ValueError("confirmed instruction flow cannot miss required roles")
        if self.analysis_status is AnalysisStatus.COMPLETE and self.truncation_reason:
            raise ValueError("complete analysis cannot have a truncation reason")
        if self.analysis_status is not AnalysisStatus.COMPLETE and not self.truncation_reason:
            raise ValueError("incomplete analysis requires a truncation reason")
        if self.path_kind is not PathKind.INSTRUCTION_INTENT:
            raise ValueError("instruction flows must use INSTRUCTION_INTENT")
        if self.execution_proof is ExecutionProof.DYNAMIC_CONFIRMED:
            raise ValueError("instruction evidence alone cannot prove dynamic execution")
        return self


def instruction_flow_id_for(
    *, target_hash: str, flow_spec_id: str, node_ids: tuple[str, ...]
) -> str:
    return stable_id("instruction_flow", target_hash, flow_spec_id, tuple(sorted(node_ids)))
