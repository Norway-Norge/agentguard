"""Build a bounded, evidence-only repository view for Skill supply-chain review."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.security_pipeline.evidence.models import Finding
from agentshield.agentguard.security_pipeline.input_context.models import SkillContext
from agentshield.agentguard.security_pipeline.platform.llm.redaction import (
    redact_llm_payload,
    redact_llm_text,
)
from agentshield.agentguard.security_pipeline.platform.llm.review.schemas import (
    ReviewCapabilityInput,
    ReviewDependencyInput,
    ReviewRepositoryFile,
    ReviewSourceSlice,
    ReviewSupplyChainEdge,
    ReviewSupplyChainNode,
    SupplyChainReviewContext,
)
from agentshield.agentguard.security_pipeline.skill.detection.models import SkillScanPlan
from agentshield.agentguard.security_pipeline.skill.detection.supply_chain_ir import SupplyChainGraphBuilder

_MAX_REPOSITORY_FILES = 512
_MAX_DEPENDENCIES = 256
_MAX_CAPABILITIES = 256
_MAX_GRAPH_NODES = 768
_MAX_GRAPH_EDGES = 1_024
_MAX_INSTRUCTIONS = 64
_MAX_SOURCE_SLICES = 16
_MAX_SOURCE_SLICE_CHARS = 2_000
_MAX_SOURCE_SLICE_TOTAL_CHARS = 18_000
_MAX_SOURCE_FILE_BYTES = 512 * 1024
_SOURCE_SLICE_RADIUS = 12


def _coordinate(ecosystem: str, name: str) -> str:
    return f"{ecosystem.casefold()}:{name.casefold()}"


def _redacted_attributes(attributes: dict[str, JsonValue]) -> dict[str, JsonValue]:
    redacted = redact_llm_payload(attributes)
    return redacted if isinstance(redacted, dict) else {}


def _source_slice_seeds(
    plan: SkillScanPlan,
    findings: tuple[Finding, ...],
) -> tuple[tuple[int, str, int, str], ...]:
    """Select only scanner-owned locations, prioritizing risky sinks and entry points."""

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    seeds: set[tuple[int, str, int, str]] = set()
    for finding in findings:
        priority = severity_rank.get(finding.severity.value, 4)
        if finding.location is not None and finding.location.relative_path:
            seeds.add(
                (
                    priority,
                    str(finding.location.relative_path),
                    max(1, finding.location.line or 1),
                    f"finding:{finding.finding_id}",
                )
            )
        for symbol in finding.source_symbols:
            seeds.add(
                (
                    priority,
                    str(symbol.relative_path),
                    max(1, symbol.start_line),
                    f"finding:{finding.finding_id}",
                )
            )
    for observation in plan.capability_observations:
        seeds.add(
            (
                0,
                str(observation.relative_path),
                max(1, observation.line),
                f"capability:{observation.capability}",
            )
        )
    for entry in plan.entry_points:
        seeds.add(
            (
                0,
                str(entry.relative_path),
                1,
                f"entry:{entry.entry_id}",
            )
        )
    return tuple(sorted(seeds))


def _bounded_source_slices(
    source_root: Path | None,
    plan: SkillScanPlan,
    findings: tuple[Finding, ...],
) -> tuple[ReviewSourceSlice, ...]:
    if source_root is None:
        return ()
    try:
        resolved_root = source_root.resolve(strict=True)
    except OSError:
        return ()
    allowed_paths = {str(unit.relative_path).replace("\\", "/") for unit in plan.units}
    selected: list[ReviewSourceSlice] = []
    selected_windows: set[tuple[str, int]] = set()
    total_chars = 0
    for _, relative_path, line, reason in _source_slice_seeds(plan, findings):
        normalized_path = relative_path.replace("\\", "/")
        if normalized_path not in allowed_paths:
            continue
        window_key = (normalized_path, max(1, line // (_SOURCE_SLICE_RADIUS * 2)))
        if window_key in selected_windows:
            continue
        candidate = (resolved_root / Path(normalized_path)).resolve()
        if not candidate.is_relative_to(resolved_root) or not candidate.is_file():
            continue
        try:
            with candidate.open("rb") as handle:
                raw = handle.read(_MAX_SOURCE_FILE_BYTES + 1)
        except OSError:
            continue
        if len(raw) > _MAX_SOURCE_FILE_BYTES or b"\x00" in raw:
            continue
        lines = raw.decode("utf-8", errors="replace").splitlines()
        if not lines:
            continue
        center = min(max(1, line), len(lines))
        start = max(1, center - _SOURCE_SLICE_RADIUS)
        end = min(len(lines), center + _SOURCE_SLICE_RADIUS)
        numbered = "\n".join(
            f"{line_number}: {lines[line_number - 1]}" for line_number in range(start, end + 1)
        )
        content = redact_llm_text(numbered[:_MAX_SOURCE_SLICE_CHARS]).strip()[
            :_MAX_SOURCE_SLICE_CHARS
        ]
        if not content:
            continue
        if total_chars + len(content) > _MAX_SOURCE_SLICE_TOTAL_CHARS:
            break
        selected.append(
            ReviewSourceSlice(
                relative_path=normalized_path,
                start_line=start,
                end_line=end,
                content=content,
                reason_refs=(reason,),
            )
        )
        selected_windows.add(window_key)
        total_chars += len(content)
        if len(selected) >= _MAX_SOURCE_SLICES:
            break
    return tuple(selected)


def _graph_fragments(
    findings: tuple[Finding, ...],
) -> tuple[dict[str, ReviewSupplyChainNode], dict[str, ReviewSupplyChainEdge]]:
    nodes: dict[str, ReviewSupplyChainNode] = {}
    edges: dict[str, ReviewSupplyChainEdge] = {}
    for finding in findings:
        for evidence in finding.evidence:
            payload = evidence.normalized_payload
            raw_nodes = payload.get("supply_chain_nodes", ())
            raw_edges = payload.get("supply_chain_edges", ())
            if isinstance(raw_nodes, list):
                for raw_node in raw_nodes:
                    if not isinstance(raw_node, dict):
                        continue
                    try:
                        node = ReviewSupplyChainNode.model_validate(
                            {
                                **raw_node,
                                "attributes": _redacted_attributes(
                                    raw_node.get("attributes", {})
                                    if isinstance(raw_node.get("attributes", {}), dict)
                                    else {}
                                ),
                            }
                        )
                    except ValueError:
                        continue
                    nodes.setdefault(node.node_id, node)
            if isinstance(raw_edges, list):
                for raw_edge in raw_edges:
                    if not isinstance(raw_edge, dict):
                        continue
                    try:
                        edge = ReviewSupplyChainEdge.model_validate(raw_edge)
                    except ValueError:
                        continue
                    edges.setdefault(edge.edge_id, edge)
        path = finding.taint_path
        if path is None or not path.analysis_complete:
            continue
        source_id = f"taint:{path.path_id}:source"
        sink_id = f"taint:{path.path_id}:sink"
        edge_id = f"taint:{path.path_id}:flow"
        nodes.setdefault(
            source_id,
            ReviewSupplyChainNode(
                node_id=source_id,
                kind="TAINT_SOURCE",
                identity=path.source.endpoint_type,
                attributes={
                    "location": path.source.location,
                    "labels": sorted(label.value for label in path.source.labels),
                },
            ),
        )
        nodes.setdefault(
            sink_id,
            ReviewSupplyChainNode(
                node_id=sink_id,
                kind="TAINT_SINK",
                identity=path.sink.endpoint_type,
                attributes={
                    "location": path.sink.location,
                    "labels": sorted(label.value for label in path.sink.labels),
                    "execution_proof": path.execution_proof.value,
                },
            ),
        )
        edges.setdefault(
            edge_id,
            ReviewSupplyChainEdge(
                edge_id=edge_id,
                source_node_id=source_id,
                destination_node_id=sink_id,
                kind="TAINT_FLOW",
                evidence_location=(
                    str(finding.location.relative_path)
                    if finding.location is not None and finding.location.relative_path
                    else path.sink.location
                ),
                confidence=path.confidence,
            ),
        )
    return nodes, edges


def build_supply_chain_review_context(
    skill: SkillContext,
    plan: SkillScanPlan,
    findings: tuple[Finding, ...],
    *,
    source_root: Path | None = None,
) -> SupplyChainReviewContext:
    """Project parsed Skill state and scanner IR without exposing arbitrary file reads."""

    rules_by_path: dict[str, set[str]] = defaultdict(set)
    for finding in findings:
        if finding.location and finding.location.relative_path:
            rules_by_path[str(finding.location.relative_path)].add(finding.rule_id)
        for symbol in finding.source_symbols:
            rules_by_path[str(symbol.relative_path)].add(finding.rule_id)

    repository_files = tuple(
        ReviewRepositoryFile(
            relative_path=str(unit.relative_path),
            role=unit.role.value,
            language=unit.language,
            reachability=unit.reachability.value,
            auto_triggered=unit.auto_triggered,
            risk_rule_ids=tuple(sorted(rules_by_path.get(str(unit.relative_path), ()))),
        )
        for unit in sorted(plan.units, key=lambda item: str(item.relative_path))[
            :_MAX_REPOSITORY_FILES
        ]
    )
    dependencies = tuple(
        ReviewDependencyInput(
            coordinate=_coordinate(item.ecosystem, item.name),
            ecosystem=item.ecosystem,
            name=item.name,
            version_spec=item.version_spec,
            resolved_version=item.resolved_version,
            source_file=str(item.source_file),
            source_line=item.source_line,
            requested_source=(
                redact_llm_text(item.requested_source) if item.requested_source else None
            ),
            registry_url=(redact_llm_text(item.registry_url) if item.registry_url else None),
            integrity=item.integrity,
            scope=item.scope,
            direct=item.direct,
        )
        for item in sorted(
            plan.dependencies,
            key=lambda dependency: (
                dependency.ecosystem.casefold(),
                dependency.name.casefold(),
                str(dependency.source_file),
            ),
        )[:_MAX_DEPENDENCIES]
    )
    capabilities = tuple(
        ReviewCapabilityInput(
            capability=item.capability,
            relative_path=str(item.relative_path),
            line=item.line,
            handler_symbol=item.handler_symbol,
        )
        for item in sorted(
            plan.capability_observations,
            key=lambda observation: (
                str(observation.relative_path),
                observation.line,
                observation.capability,
            ),
        )[:_MAX_CAPABILITIES]
    )

    base_graph = SupplyChainGraphBuilder(plan).build()
    nodes = {
        item.node_id: ReviewSupplyChainNode.model_validate(
            {
                **item.model_dump(mode="json"),
                "attributes": _redacted_attributes(item.attributes),
            }
        )
        for item in base_graph.nodes
    }
    edges = {
        item.edge_id: ReviewSupplyChainEdge.model_validate(item.model_dump(mode="json"))
        for item in base_graph.edges
    }
    finding_nodes, finding_edges = _graph_fragments(findings)
    nodes.update(finding_nodes)
    edges.update(finding_edges)

    selected_nodes = tuple(sorted(nodes.values(), key=lambda item: item.node_id))[:_MAX_GRAPH_NODES]
    selected_node_ids = {item.node_id for item in selected_nodes}
    eligible_edges = tuple(
        item
        for item in sorted(edges.values(), key=lambda edge: edge.edge_id)
        if item.source_node_id in selected_node_ids
        and item.destination_node_id in selected_node_ids
    )
    selected_edges = eligible_edges[:_MAX_GRAPH_EDGES]
    graph_truncated = (
        len(plan.units) > _MAX_REPOSITORY_FILES
        or len(plan.dependencies) > _MAX_DEPENDENCIES
        or len(plan.capability_observations) > _MAX_CAPABILITIES
        or len(nodes) > _MAX_GRAPH_NODES
        or len(eligible_edges) > _MAX_GRAPH_EDGES
        or len(skill.instructions) > _MAX_INSTRUCTIONS
    )

    return SupplyChainReviewContext(
        target_hash=plan.target_hash,
        skill_name=redact_llm_text(skill.name[:500]),
        skill_description=redact_llm_text(skill.description[:4_000]),
        skill_instructions=tuple(
            redact_llm_text(item[:1_000]) for item in skill.instructions[:_MAX_INSTRUCTIONS]
        ),
        declared_permissions=tuple(sorted(set(plan.declared_permissions))),
        allowed_tools=tuple(sorted(set(plan.allowed_tools))),
        repository_files=repository_files,
        source_slices=_bounded_source_slices(source_root, plan, findings),
        dependencies=dependencies,
        capability_observations=capabilities,
        supply_chain_nodes=selected_nodes,
        supply_chain_edges=selected_edges,
        graph_truncated=graph_truncated,
    )


__all__ = ["build_supply_chain_review_context"]
