"""Language-neutral CFG contracts; core consumers do not inspect AST nodes."""

from __future__ import annotations

from enum import StrEnum
from typing import Protocol

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.security_pipeline.common.enums import CapabilityStatus, PathReachability


class TerminatorKind(StrEnum):
    NONE = "NONE"
    RETURN = "RETURN"
    RAISE = "RAISE"
    BREAK = "BREAK"
    CONTINUE = "CONTINUE"


class ControlEdgeKind(StrEnum):
    NEXT = "NEXT"
    TRUE = "TRUE"
    FALSE = "FALSE"
    LOOP = "LOOP"
    EXCEPTION = "EXCEPTION"
    FINALLY = "FINALLY"


class BasicBlock(ContractModel):
    block_id: str = Field(min_length=1)
    start_line: int = Field(ge=0)
    end_line: int = Field(ge=0)
    statement_kind: str = Field(min_length=1)
    terminator: TerminatorKind = TerminatorKind.NONE
    path_condition: str | None = None
    reachability: PathReachability = PathReachability.UNKNOWN


class ControlEdge(ContractModel):
    edge_id: str = Field(min_length=1)
    source_block_id: str = Field(min_length=1)
    destination_block_id: str = Field(min_length=1)
    kind: ControlEdgeKind
    condition_summary: str | None = None


class ControlFlowGraph(ContractModel):
    graph_id: str = Field(min_length=1)
    language: str = Field(min_length=1)
    provider_version: str = Field(min_length=1)
    capability_status: CapabilityStatus
    entry_block_id: str = Field(min_length=1)
    exit_block_ids: tuple[str, ...]
    blocks: tuple[BasicBlock, ...] = Field(min_length=1)
    edges: tuple[ControlEdge, ...]
    unsupported_features: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_graph(self) -> ControlFlowGraph:
        block_ids = {item.block_id for item in self.blocks}
        if len(block_ids) != len(self.blocks) or self.entry_block_id not in block_ids:
            raise ValueError("CFG requires unique blocks and an existing entry")
        if not set(self.exit_block_ids).issubset(block_ids):
            raise ValueError("CFG exits must reference blocks")
        if any(
            edge.source_block_id not in block_ids or edge.destination_block_id not in block_ids
            for edge in self.edges
        ):
            raise ValueError("CFG edges must reference existing blocks")
        return self


class ControlFlowProvider(Protocol):
    language: str
    version: str

    def supports(self, language: str, version: str | None = None) -> bool: ...

    def build(self, source: str, *, unit_id: str = "module") -> ControlFlowGraph: ...
