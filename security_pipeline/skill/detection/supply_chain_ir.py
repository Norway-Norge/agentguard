"""Typed, deterministic security IR for Skill supply-chain evidence.

The IR deliberately contains no package blocklist or campaign indicator.  It
normalizes locally observed identities and relations so registry enrichment,
static analyzers, and the dynamic planner can refer to the same evidence.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel, JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.input_context.models import RelativePath, Sha256
from agentshield.agentguard.security_pipeline.skill.detection.models import SkillScanPlan


class SupplyChainNodeKind(StrEnum):
    FILE = "file"
    INSTRUCTION = "instruction"
    COMMAND = "command"
    DEPENDENCY = "dependency"
    REGISTRY = "registry"
    PACKAGE_RELEASE = "package_release"
    ARTIFACT = "artifact"
    ARCHIVE_MEMBER = "archive_member"
    INSTALL_HOOK = "install_hook"
    FUNCTION = "function"
    SINK = "sink"


class SupplyChainEdgeKind(StrEnum):
    DECLARES = "declares"
    REFERENCES = "references"
    INVOKES = "invokes"
    INSTALLS = "installs"
    RESOLVES_TO = "resolves_to"
    DOWNLOADED_FROM = "downloaded_from"
    CONTAINS = "contains"
    GENERATED_FROM = "generated_from"
    IMPORTS = "imports"
    LOADS = "loads"
    EXECUTES = "executes"
    REDIRECTS_REGISTRY = "redirects_registry"
    DIFFERS_FROM = "differs_from"


class SupplyChainNode(ContractModel):
    node_id: str = Field(min_length=1)
    kind: SupplyChainNodeKind
    identity: str = Field(min_length=1)
    source_file: RelativePath | None = None
    source_line: int | None = Field(default=None, ge=1)
    attributes: dict[str, JsonValue] = Field(default_factory=dict)


class SupplyChainEdge(ContractModel):
    edge_id: str = Field(min_length=1)
    source_node_id: str = Field(min_length=1)
    destination_node_id: str = Field(min_length=1)
    kind: SupplyChainEdgeKind
    evidence_location: str = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)


class SupplyChainGraph(ContractModel):
    target_hash: Sha256
    nodes: tuple[SupplyChainNode, ...]
    edges: tuple[SupplyChainEdge, ...]

    @model_validator(mode="after")
    def validate_edges(self) -> SupplyChainGraph:
        node_ids = {node.node_id for node in self.nodes}
        if any(
            edge.source_node_id not in node_ids or edge.destination_node_id not in node_ids
            for edge in self.edges
        ):
            raise ValueError("supply-chain edges must reference graph nodes")
        return self

    def evidence_payload(
        self,
        *,
        node_ids: tuple[str, ...],
        edge_ids: tuple[str, ...],
    ) -> dict[str, JsonValue]:
        selected_nodes = [
            node.model_dump(mode="json", exclude_none=True)
            for node in self.nodes
            if node.node_id in node_ids
        ]
        selected_edges = [
            edge.model_dump(mode="json") for edge in self.edges if edge.edge_id in edge_ids
        ]
        return {
            "supply_chain_node_ids": list(node_ids),
            "supply_chain_edge_ids": list(edge_ids),
            "supply_chain_nodes": selected_nodes,
            "supply_chain_edges": selected_edges,
        }


class SupplyChainGraphBuilder:
    """Build stable graph fragments without interpreting them as malicious."""

    def __init__(self, plan: SkillScanPlan) -> None:
        self.plan = plan
        self._nodes: dict[str, SupplyChainNode] = {}
        self._edges: dict[str, SupplyChainEdge] = {}
        self.file_nodes: dict[str, str] = {}
        self.dependency_nodes: dict[tuple[str, str, str, str], str] = {}
        for unit in plan.units:
            node_id = self.add_node(
                SupplyChainNodeKind.FILE,
                unit.relative_path,
                source_file=unit.relative_path,
                attributes={
                    "language": unit.language,
                    "role": unit.role.value,
                    "reachability": unit.reachability.value,
                    "auto_triggered": unit.auto_triggered,
                },
            )
            self.file_nodes[str(unit.relative_path)] = node_id
        for dependency in plan.dependencies:
            identity = f"{dependency.ecosystem}:{dependency.name}:{dependency.version_spec or '*'}"
            dependency_id = self.add_node(
                SupplyChainNodeKind.DEPENDENCY,
                identity,
                source_file=dependency.source_file,
                attributes={
                    "ecosystem": dependency.ecosystem,
                    "name": dependency.name,
                    "version_spec": dependency.version_spec or "*",
                    "resolved_version": dependency.resolved_version or "",
                    "scope": dependency.scope,
                    "requested_source": dependency.requested_source or "",
                    "registry_url": dependency.registry_url or "",
                    "integrity": dependency.integrity or "",
                    "direct": dependency.direct,
                },
            )
            self.dependency_nodes[
                (
                    dependency.ecosystem.casefold(),
                    dependency.name.casefold(),
                    dependency.resolved_version or dependency.version_spec or "",
                    str(dependency.source_file),
                )
            ] = dependency_id
            source_id = self.file_nodes.get(str(dependency.source_file))
            if source_id is not None:
                self.add_edge(
                    source_id,
                    dependency_id,
                    SupplyChainEdgeKind.DECLARES,
                    evidence_location=str(dependency.source_file),
                    confidence=0.99,
                )
        for relation in plan.entry_graph:
            source_id = self.file_nodes.get(relation.source)
            destination_id = self.file_nodes.get(relation.destination)
            if source_id is None or destination_id is None:
                continue
            self.add_edge(
                source_id,
                destination_id,
                SupplyChainEdgeKind.REFERENCES,
                evidence_location=relation.source,
                confidence=0.95,
            )

    def add_node(
        self,
        kind: SupplyChainNodeKind,
        identity: str,
        *,
        source_file: str | None = None,
        source_line: int | None = None,
        attributes: dict[str, JsonValue] | None = None,
    ) -> str:
        node_id = stable_id(
            "skill_supply_node",
            self.plan.target_hash,
            kind,
            identity,
            source_file,
            source_line,
        )
        self._nodes[node_id] = SupplyChainNode(
            node_id=node_id,
            kind=kind,
            identity=identity,
            source_file=source_file,
            source_line=source_line,
            attributes=attributes or {},
        )
        return node_id

    def add_edge(
        self,
        source_node_id: str,
        destination_node_id: str,
        kind: SupplyChainEdgeKind,
        *,
        evidence_location: str,
        confidence: float,
    ) -> str:
        edge_id = stable_id(
            "skill_supply_edge",
            self.plan.target_hash,
            source_node_id,
            destination_node_id,
            kind,
            evidence_location,
        )
        self._edges[edge_id] = SupplyChainEdge(
            edge_id=edge_id,
            source_node_id=source_node_id,
            destination_node_id=destination_node_id,
            kind=kind,
            evidence_location=evidence_location,
            confidence=confidence,
        )
        return edge_id

    def build(self) -> SupplyChainGraph:
        return SupplyChainGraph(
            target_hash=self.plan.target_hash,
            nodes=tuple(sorted(self._nodes.values(), key=lambda node: node.node_id)),
            edges=tuple(sorted(self._edges.values(), key=lambda edge: edge.edge_id)),
        )


__all__ = [
    "SupplyChainEdge",
    "SupplyChainEdgeKind",
    "SupplyChainGraph",
    "SupplyChainGraphBuilder",
    "SupplyChainNode",
    "SupplyChainNodeKind",
]
