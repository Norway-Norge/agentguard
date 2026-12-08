"""Evidence graph and explainable attack-path construction."""

from __future__ import annotations

from collections.abc import Iterable

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, SourceTrust, TaintLabel
from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind
from agentshield.agentguard.security_pipeline.evidence.enums import GraphEdgeKind, GraphNodeKind
from agentshield.agentguard.security_pipeline.evidence.models import (
    AttackPath,
    EvidenceEdge,
    EvidenceGraph,
    EvidenceNode,
    Finding,
    RootCauseCluster,
)

_NODE_KIND = {
    TaintStepKind.PROPAGATION: GraphNodeKind.PROPAGATION,
    TaintStepKind.TRANSFORM: GraphNodeKind.TRANSFORM,
    TaintStepKind.GUARD: GraphNodeKind.GUARD,
    TaintStepKind.VALIDATOR: GraphNodeKind.VALIDATOR,
    TaintStepKind.SANITIZER: GraphNodeKind.SANITIZER,
    TaintStepKind.DECLASSIFIER: GraphNodeKind.DECLASSIFIER,
}
_EDGE_KIND = {
    TaintStepKind.PROPAGATION: GraphEdgeKind.CALL,
    TaintStepKind.TRANSFORM: GraphEdgeKind.FORMAT,
    TaintStepKind.GUARD: GraphEdgeKind.STATE_TRANSITION,
    TaintStepKind.VALIDATOR: GraphEdgeKind.STATE_TRANSITION,
    TaintStepKind.SANITIZER: GraphEdgeKind.STATE_TRANSITION,
    TaintStepKind.DECLASSIFIER: GraphEdgeKind.STATE_TRANSITION,
}


def _merged_trust(findings: tuple[Finding, ...]) -> SourceTrust:
    trusts = {finding.source_trust for finding in findings}
    if len(trusts) == 1:
        return next(iter(trusts))
    if SourceTrust.UNTRUSTED in trusts:
        return SourceTrust.UNTRUSTED
    if trusts == {SourceTrust.UNKNOWN}:
        return SourceTrust.UNKNOWN
    return SourceTrust.MIXED


def _primary_finding(findings: tuple[Finding, ...]) -> Finding:
    state_rank = {
        TaintState.TAINTED: 5,
        TaintState.UNKNOWN: 4,
        TaintState.VALIDATED: 3,
        TaintState.SANITIZED: 2,
        TaintState.DECLASSIFIED: 1,
    }
    return max(
        findings,
        key=lambda item: (
            state_rank[
                item.taint_path.state if item.taint_path is not None else TaintState.UNKNOWN
            ],
            item.complete_attack_chain,
            item.calibrated_confidence,
            item.finding_id,
        ),
    )


def _node(
    cluster_id: str,
    index: int,
    kind: GraphNodeKind,
    location: str,
    finding_ids: tuple[str, ...],
    *,
    labels: tuple[TaintLabel, ...] = (),
    state: TaintState | None = None,
    attributes: dict[str, JsonValue] | None = None,
) -> EvidenceNode:
    return EvidenceNode(
        node_id=stable_id("evidence_node", cluster_id, index, kind, location),
        kind=kind,
        location=location,
        labels=labels,
        state=state,
        finding_ids=finding_ids,
        attributes=attributes or {},
    )


def _edge(
    cluster_id: str,
    index: int,
    source: EvidenceNode,
    destination: EvidenceNode,
    kind: GraphEdgeKind,
    confidence: float,
    *,
    rule_id: str | None = None,
    proof_status: ProofStatus | None = None,
) -> EvidenceEdge:
    return EvidenceEdge(
        edge_id=stable_id(
            "evidence_edge",
            cluster_id,
            index,
            source.node_id,
            destination.node_id,
            kind,
        ),
        source_node_id=source.node_id,
        destination_node_id=destination.node_id,
        kind=kind,
        rule_id=rule_id,
        proof_status=proof_status,
        confidence=confidence,
    )


class EvidenceGraphBuilder:
    def build(
        self,
        findings: Iterable[Finding],
        clusters: tuple[RootCauseCluster, ...],
    ) -> tuple[EvidenceGraph, tuple[AttackPath, ...]]:
        all_findings = {item.finding_id: item for item in findings if item.active}
        if clusters:
            target_hash = clusters[0].target_hash
        elif all_findings:
            target_hash = next(iter(all_findings.values())).target_hash
        else:
            raise ValueError("evidence graph requires findings or clusters")
        nodes: list[EvidenceNode] = []
        edges: list[EvidenceEdge] = []
        attack_paths: list[AttackPath] = []
        for cluster in clusters:
            members = tuple(all_findings[item] for item in cluster.member_finding_ids)
            path, path_nodes, path_edges = self._build_cluster_path(cluster, members)
            attack_paths.append(path)
            nodes.extend(path_nodes)
            edges.extend(path_edges)
        return (
            EvidenceGraph(
                target_hash=target_hash,
                nodes=tuple(nodes),
                edges=tuple(edges),
            ),
            tuple(attack_paths),
        )

    def _build_cluster_path(
        self,
        cluster: RootCauseCluster,
        members: tuple[Finding, ...],
    ) -> tuple[AttackPath, tuple[EvidenceNode, ...], tuple[EvidenceEdge, ...]]:
        primary = _primary_finding(members)
        member_ids = tuple(item.finding_id for item in members)
        nodes: list[EvidenceNode] = []
        edges: list[EvidenceEdge] = []
        ordered: list[str] = []
        missing: set[str] = set()
        explanation: list[str] = [
            f"primary finding: {primary.finding_id}",
            f"member findings: {', '.join(member_ids)}",
        ]
        path = primary.taint_path
        if path is None:
            missing.update(
                {
                    "source",
                    "sink",
                    "call_summary",
                    "sanitizer_proof",
                }
            )
            if primary.reachable is ReachabilityStatus.UNKNOWN:
                missing.add("reachability")
            location = (
                primary.location.relative_path
                if primary.location and primary.location.relative_path
                else primary.location.tool
                if primary.location and primary.location.tool
                else "unresolved evidence location"
            )
            evidence_node = _node(
                cluster.cluster_id,
                0,
                GraphNodeKind.PROPAGATION,
                location,
                member_ids,
                state=TaintState.UNKNOWN,
            )
            impact_node = _node(
                cluster.cluster_id,
                1,
                GraphNodeKind.IMPACT,
                primary.impact,
                member_ids,
                state=TaintState.UNKNOWN,
            )
            nodes.extend((evidence_node, impact_node))
            edges.append(
                _edge(
                    cluster.cluster_id,
                    0,
                    evidence_node,
                    impact_node,
                    GraphEdgeKind.AFFECTS,
                    primary.calibrated_confidence,
                )
            )
            ordered.extend((evidence_node.node_id, impact_node.node_id))
            state = TaintState.UNKNOWN
            complete = False
        else:
            source = _node(
                cluster.cluster_id,
                len(nodes),
                GraphNodeKind.SOURCE,
                path.source.location,
                member_ids,
                labels=path.source.labels,
                state=path.source_state,
                attributes={"source_type": path.source.endpoint_type},
            )
            nodes.append(source)
            ordered.append(source.node_id)
            previous = source
            for step in path.steps:
                current = _node(
                    cluster.cluster_id,
                    len(nodes),
                    _NODE_KIND[step.kind],
                    step.location,
                    member_ids,
                    labels=step.output_labels,
                    state=step.output_state,
                    attributes={
                        "applicable_sinks": list(step.applicable_sinks),
                        "preconditions": list(step.preconditions),
                    },
                )
                nodes.append(current)
                edges.append(
                    _edge(
                        cluster.cluster_id,
                        len(edges),
                        previous,
                        current,
                        _EDGE_KIND[step.kind],
                        step.confidence,
                        rule_id=step.rule_id,
                        proof_status=step.proof_status,
                    )
                )
                ordered.append(current.node_id)
                previous = current
            sink = _node(
                cluster.cluster_id,
                len(nodes),
                GraphNodeKind.SINK,
                path.sink.location,
                member_ids,
                labels=path.sink.labels,
                state=path.state,
                attributes={"sink_type": path.sink.endpoint_type},
            )
            nodes.append(sink)
            edges.append(
                _edge(
                    cluster.cluster_id,
                    len(edges),
                    previous,
                    sink,
                    GraphEdgeKind.CALL,
                    path.sink.confidence,
                )
            )
            ordered.append(sink.node_id)
            impact_node = _node(
                cluster.cluster_id,
                len(nodes),
                GraphNodeKind.IMPACT,
                path.impact,
                member_ids,
                state=path.state,
            )
            nodes.append(impact_node)
            edges.append(
                _edge(
                    cluster.cluster_id,
                    len(edges),
                    sink,
                    impact_node,
                    GraphEdgeKind.AFFECTS,
                    path.confidence,
                )
            )
            ordered.append(impact_node.node_id)
            state = path.state
            complete = path.analysis_complete and primary.complete_attack_chain
            if not path.analysis_complete:
                missing.add(path.truncation_reason or "unknown_truncation")
            if not path.steps:
                missing.add("call_summary")
            if primary.reachable is ReachabilityStatus.UNKNOWN:
                missing.add("reachability")
            if state is TaintState.UNKNOWN:
                missing.add("proven_state_transition")
        asset = _node(
            cluster.cluster_id,
            len(nodes),
            GraphNodeKind.ASSET,
            primary.affected_asset,
            member_ids,
        )
        nodes.append(asset)
        ordered.append(asset.node_id)
        edges.append(
            _edge(
                cluster.cluster_id,
                len(edges),
                nodes[-2],
                asset,
                GraphEdgeKind.AFFECTS,
                primary.calibrated_confidence,
            )
        )
        if primary.external_target:
            external = _node(
                cluster.cluster_id,
                len(nodes),
                GraphNodeKind.EXTERNAL_TARGET,
                primary.external_target,
                member_ids,
            )
            nodes.append(external)
            edges.append(
                _edge(
                    cluster.cluster_id,
                    len(edges),
                    nodes[-3],
                    external,
                    GraphEdgeKind.TARGETS,
                    primary.calibrated_confidence,
                )
            )
        if state is TaintState.UNKNOWN:
            explanation.append("UNKNOWN is not a safe conclusion")
        explanation.extend(
            (
                f"state={state}",
                f"missing={','.join(sorted(missing)) or 'none'}",
                f"m_j={cluster.independent_engine_count}",
                f"n_j={cluster.independent_reachable_count}",
            )
        )
        labels = tuple(
            sorted(
                {
                    label
                    for member in members
                    for label in (
                        *member.labels,
                        *(member.taint_path.sink.labels if member.taint_path else ()),
                    )
                },
                key=str,
            )
        )
        attack_path = AttackPath(
            attack_path_id=cluster.attack_path_id,
            cluster_id=cluster.cluster_id,
            target_hash=cluster.target_hash,
            ordered_node_ids=tuple(ordered),
            member_finding_ids=member_ids,
            primary_finding_id=primary.finding_id,
            reachable_locations=cluster.reachable_locations,
            labels=labels,
            source_trust=_merged_trust(members),
            state=state,
            confidence=cluster.max_confidence,
            complete=complete and not missing,
            missing_elements=tuple(sorted(missing)),
            explanation=tuple(explanation),
        )
        return attack_path, tuple(nodes), tuple(edges)
