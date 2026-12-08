"""Build a bounded MCP repository view for supply-chain semantic review."""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from pathlib import Path

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.evidence.models import Finding
from agentshield.agentguard.security_pipeline.input_context.safety import host_filesystem_path
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import McpObjectBinding, McpSourceScanPlan
from agentshield.agentguard.security_pipeline.platform.llm.redaction import redact_llm_text
from agentshield.agentguard.security_pipeline.platform.llm.review.schemas import (
    ReviewCapabilityInput,
    ReviewDependencyInput,
    ReviewFindingInput,
    ReviewMcpEntryPointInput,
    ReviewMcpObjectInput,
    ReviewMcpServerConfigurationInput,
    ReviewRepositoryFile,
    ReviewSourceSlice,
    ReviewSupplyChainEdge,
    ReviewSupplyChainNode,
    SupplyChainReviewContext,
)
from agentshield.agentguard.security_pipeline.platform.llm.review.supply_context import _graph_fragments

_MAX_FILES = 512
_MAX_DEPENDENCIES = 256
_MAX_CAPABILITIES = 256
_MAX_NODES = 768
_MAX_EDGES = 1_024
_MAX_SLICES = 16
_SLICE_RADIUS = 12
_MAX_FILE_BYTES = 512 * 1024
_MAX_SLICE_CHARS = 2_000
_MAX_SLICE_TOTAL_CHARS = 18_000
_MAX_MCP_OBJECTS = 256
_MAX_SERVER_CONFIGURATIONS = 128
_MAX_SERVER_SOURCE_EXCERPTS = 16
_MAX_SERVER_SOURCE_CHARS = 20_000


def _bounded_json(value: object, *, depth: int = 0) -> JsonValue:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_llm_text(value[:500])
    if depth >= 4:
        return "<nested-value-truncated>"
    if isinstance(value, dict):
        return {
            str(key)[:200]: _bounded_json(item, depth=depth + 1)
            for key, item in list(value.items())[:32]
        }
    if isinstance(value, (list, tuple)):
        return [_bounded_json(item, depth=depth + 1) for item in value[:32]]
    return redact_llm_text(str(value)[:500])


def _bounded_json_object(value: dict[str, JsonValue] | None) -> dict[str, JsonValue] | None:
    if value is None:
        return None
    bounded = _bounded_json(value)
    return bounded if isinstance(bounded, dict) else {}


def _seed_for_location(
    location: str,
    allowed_paths: set[str],
    *,
    priority: int,
    reason: str,
) -> tuple[int, str, int, str] | None:
    for relative_path in sorted(allowed_paths, key=len, reverse=True):
        if location == relative_path:
            return (priority, relative_path, 1, reason)
        prefix = f"{relative_path}:"
        if not location.startswith(prefix):
            continue
        match = re.match(r"(\d+)", location[len(prefix) :])
        return (
            priority,
            relative_path,
            max(1, int(match.group(1))) if match else 1,
            reason,
        )
    return None


def _coordinate(ecosystem: str, name: str) -> str:
    return f"{ecosystem.casefold()}:{name.casefold()}"


def _source_slices(
    root: Path,
    plan: McpSourceScanPlan,
    findings: tuple[Finding, ...],
) -> tuple[ReviewSourceSlice, ...]:
    allowed = {str(unit.relative_path) for unit in plan.units}
    seeds: set[tuple[int, str, int, str]] = set()
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for finding in findings:
        priority = severity_rank.get(finding.severity.value, 4)
        if finding.location and finding.location.relative_path:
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
            if symbol.end_line and symbol.end_line != symbol.start_line:
                seeds.add(
                    (
                        priority,
                        str(symbol.relative_path),
                        symbol.end_line,
                        f"symbol_end:{finding.finding_id}",
                    )
                )
        if finding.taint_path is not None:
            path_locations = (
                (finding.taint_path.source.location, "taint_source"),
                *((step.location, f"taint_{step.kind.value}") for step in finding.taint_path.steps),
                (finding.taint_path.sink.location, "taint_sink"),
            )
            for location, kind in path_locations:
                seed = _seed_for_location(
                    location,
                    allowed,
                    priority=priority,
                    reason=f"{kind}:{finding.finding_id}",
                )
                if seed is not None:
                    seeds.add(seed)
    for entry in plan.entry_points:
        seeds.add((0, str(entry.relative_path), 1, f"entry:{entry.entry_id}"))

    try:
        resolved_root = host_filesystem_path(root).resolve(strict=True)
    except OSError:
        return ()
    selected: list[ReviewSourceSlice] = []
    windows: set[tuple[str, int]] = set()
    total_chars = 0
    for _, relative_path, line, reason in sorted(seeds):
        if relative_path not in allowed:
            continue
        window = (relative_path, line // (_SLICE_RADIUS * 2))
        if window in windows:
            continue
        candidate = (resolved_root / relative_path).resolve()
        if not candidate.is_relative_to(resolved_root) or not candidate.is_file():
            continue
        try:
            with candidate.open("rb") as handle:
                raw = handle.read(_MAX_FILE_BYTES + 1)
        except OSError:
            continue
        if len(raw) > _MAX_FILE_BYTES or b"\x00" in raw:
            continue
        lines = raw.decode("utf-8", errors="replace").splitlines()
        if not lines:
            continue
        center = min(max(1, line), len(lines))
        start = max(1, center - _SLICE_RADIUS)
        end = min(len(lines), center + _SLICE_RADIUS)
        content = redact_llm_text(
            "\n".join(
                f"{number}: {lines[number - 1]}" for number in range(start, end + 1)
            )[:_MAX_SLICE_CHARS]
        ).strip()[:_MAX_SLICE_CHARS]
        if not content or total_chars + len(content) > _MAX_SLICE_TOTAL_CHARS:
            break
        selected.append(
            ReviewSourceSlice(
                relative_path=relative_path,
                start_line=start,
                end_line=end,
                content=content,
                reason_refs=(reason,),
            )
        )
        windows.add(window)
        total_chars += len(content)
        if len(selected) >= _MAX_SLICES:
            break
    return tuple(selected)


def build_mcp_supply_chain_review_context(
    plan: McpSourceScanPlan,
    findings: tuple[Finding, ...],
) -> SupplyChainReviewContext:
    """Project scanner-owned MCP facts; never grant the model arbitrary file access."""

    rules_by_path: dict[str, set[str]] = defaultdict(set)
    for finding in findings:
        if finding.location and finding.location.relative_path:
            rules_by_path[str(finding.location.relative_path)].add(finding.rule_id)
        for symbol in finding.source_symbols:
            rules_by_path[str(symbol.relative_path)].add(finding.rule_id)
    automatic_paths = {
        str(entry.relative_path) for entry in plan.entry_points if entry.auto_triggered
    }
    repository_files = tuple(
        ReviewRepositoryFile(
            relative_path=str(unit.relative_path),
            role=unit.role.value,
            language=unit.language,
            reachability="REACHABLE" if unit.executable else "UNKNOWN",
            auto_triggered=str(unit.relative_path) in automatic_paths,
            risk_rule_ids=tuple(sorted(rules_by_path.get(str(unit.relative_path), ()))),
        )
        for unit in sorted(plan.units, key=lambda item: str(item.relative_path))[:_MAX_FILES]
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
            capability=capability,
            relative_path=str(binding.source_file),
            line=binding.source_line,
            handler_symbol=binding.handler_symbol,
        )
        for binding in plan.bindings
        for capability in binding.observed_capabilities
    )[:_MAX_CAPABILITIES]
    mcp_objects = tuple(
        ReviewMcpObjectInput(
            kind=binding.kind.value,
            name=redact_llm_text(binding.name),
            description=redact_llm_text(binding.description[:2_000]),
            handler_symbol=binding.handler_symbol,
            server_symbol=binding.server_symbol,
            relative_path=str(binding.source_file),
            line=binding.source_line,
            parameters=binding.parameters,
            input_schema=_bounded_json_object(binding.input_schema) or {},
            output_schema=_bounded_json_object(binding.output_schema),
            annotations=_bounded_json_object(binding.annotations) or {},
            defaults=_bounded_json_object(binding.defaults) or {},
            declared_side_effects=binding.declared_side_effects,
            observed_capabilities=binding.observed_capabilities,
            resolution_status=binding.resolution_status.value,
        )
        for binding in sorted(
            plan.bindings,
            key=lambda item: (str(item.source_file), item.source_line, item.name.casefold()),
        )[:_MAX_MCP_OBJECTS]
    )
    server_configurations = tuple(
        ReviewMcpServerConfigurationInput(
            server_name=redact_llm_text(item.server_name),
            command=redact_llm_text(item.command) if item.command else None,
            args=tuple(redact_llm_text(argument) for argument in item.args),
            url=redact_llm_text(item.url) if item.url else None,
            source_file=str(item.source_file),
            inferred_transport=(
                "remote_http"
                if item.url and item.url.casefold().startswith(("http://", "https://"))
                else "remote"
                if item.url
                else "stdio"
                if item.command
                else "unknown"
            ),
        )
        for item in sorted(
            plan.server_configurations,
            key=lambda config: (str(config.source_file), config.server_name.casefold()),
        )[:_MAX_SERVER_CONFIGURATIONS]
    )
    entry_points = tuple(
        ReviewMcpEntryPointInput(
            entry_id=item.entry_id,
            relative_path=str(item.relative_path),
            kind=item.kind.value,
            command=redact_llm_text(item.command) if item.command else None,
            auto_triggered=item.auto_triggered,
        )
        for item in sorted(plan.entry_points, key=lambda entry: entry.entry_id)
    )

    nodes: dict[str, ReviewSupplyChainNode] = {}
    edges: dict[str, ReviewSupplyChainEdge] = {}
    file_nodes: dict[str, str] = {}
    for unit in plan.units:
        node_id = stable_id("mcp_review_supply_node", plan.target_hash, "file", unit.relative_path)
        file_nodes[str(unit.relative_path)] = node_id
        nodes[node_id] = ReviewSupplyChainNode(
            node_id=node_id,
            kind="FILE",
            identity=str(unit.relative_path),
            source_file=unit.relative_path,
            attributes={"role": unit.role.value, "language": unit.language},
        )
    for entry in plan.entry_points:
        node_id = stable_id(
            "mcp_review_supply_node", plan.target_hash, "entrypoint", entry.entry_id
        )
        nodes[node_id] = ReviewSupplyChainNode(
            node_id=node_id,
            kind="ENTRYPOINT",
            identity=entry.entry_id,
            source_file=entry.relative_path,
            attributes={
                "kind": entry.kind.value,
                "auto_triggered": entry.auto_triggered,
                "command": redact_llm_text(entry.command) if entry.command else "",
            },
        )
        destination_id = file_nodes.get(str(entry.relative_path))
        if destination_id:
            edge_id = stable_id(
                "mcp_review_supply_edge",
                plan.target_hash,
                node_id,
                destination_id,
                "invokes",
            )
            edges[edge_id] = ReviewSupplyChainEdge(
                edge_id=edge_id,
                source_node_id=node_id,
                destination_node_id=destination_id,
                kind="INVOKES",
                evidence_location=str(entry.relative_path),
                confidence=0.99,
            )
    for dependency in plan.dependencies:
        identity = _coordinate(dependency.ecosystem, dependency.name)
        node_id = stable_id(
            "mcp_review_supply_node",
            plan.target_hash,
            "dependency",
            identity,
            dependency.source_file,
        )
        nodes[node_id] = ReviewSupplyChainNode(
            node_id=node_id,
            kind="DEPENDENCY",
            identity=identity,
            source_file=dependency.source_file,
            source_line=dependency.source_line,
            attributes={
                "version_spec": dependency.version_spec or "",
                "resolved_version": dependency.resolved_version or "",
                "scope": dependency.scope,
                "direct": dependency.direct,
                "integrity_present": bool(dependency.integrity),
            },
        )
        source_id = file_nodes.get(str(dependency.source_file))
        if source_id:
            edge_id = stable_id(
                "mcp_review_supply_edge", plan.target_hash, source_id, node_id, "declares"
            )
            edges[edge_id] = ReviewSupplyChainEdge(
                edge_id=edge_id,
                source_node_id=source_id,
                destination_node_id=node_id,
                kind="DECLARES",
                evidence_location=str(dependency.source_file),
                confidence=0.99,
            )
    for asset in plan.external_assets:
        node_id = stable_id(
            "mcp_review_supply_node",
            plan.target_hash,
            "external_asset",
            asset.url,
            asset.source_file,
        )
        nodes[node_id] = ReviewSupplyChainNode(
            node_id=node_id,
            kind="EXTERNAL_ASSET",
            identity=redact_llm_text(asset.url),
            source_file=asset.source_file,
            attributes={},
        )
        source_id = file_nodes.get(str(asset.source_file))
        if source_id:
            edge_id = stable_id(
                "mcp_review_supply_edge", plan.target_hash, source_id, node_id, "references"
            )
            edges[edge_id] = ReviewSupplyChainEdge(
                edge_id=edge_id,
                source_node_id=source_id,
                destination_node_id=node_id,
                kind="REFERENCES",
                evidence_location=str(asset.source_file),
                confidence=0.9,
            )
    finding_nodes, finding_edges = _graph_fragments(findings)
    nodes.update(finding_nodes)
    edges.update(finding_edges)
    selected_nodes = tuple(sorted(nodes.values(), key=lambda item: item.node_id))[:_MAX_NODES]
    selected_ids = {item.node_id for item in selected_nodes}
    eligible_edges = tuple(
        edge
        for edge in sorted(edges.values(), key=lambda item: item.edge_id)
        if edge.source_node_id in selected_ids and edge.destination_node_id in selected_ids
    )
    selected_edges = eligible_edges[:_MAX_EDGES]

    descriptions = tuple(
        redact_llm_text(binding.description[:1_000])
        for binding in sorted(plan.bindings, key=lambda item: (item.source_file, item.source_line))
        if binding.description
    )[:64]
    name = plan.server_id or ", ".join(plan.frameworks) or "MCP source repository"
    return SupplyChainReviewContext(
        target_hash=plan.target_hash,
        target_type="mcp_source",
        skill_name=redact_llm_text(name[:500]),
        skill_description="MCP server source repository and its advertised tool surface",
        skill_instructions=descriptions,
        declared_permissions=tuple(
            sorted({capability.capability for capability in capabilities})
        ),
        allowed_tools=tuple(sorted({binding.name for binding in plan.bindings})),
        frameworks=tuple(sorted(plan.frameworks)),
        unresolved_analysis=tuple(
            redact_llm_text(item[:1_000]) for item in plan.unresolved_summaries[:64]
        ),
        mcp_objects=mcp_objects,
        mcp_server_configurations=server_configurations,
        mcp_entry_points=entry_points,
        repository_files=repository_files,
        source_slices=_source_slices(Path(plan.root), plan, findings),
        dependencies=dependencies,
        capability_observations=capabilities,
        supply_chain_nodes=selected_nodes,
        supply_chain_edges=selected_edges,
        graph_truncated=(
            len(plan.units) > _MAX_FILES
            or len(plan.dependencies) > _MAX_DEPENDENCIES
            or len(capabilities) >= _MAX_CAPABILITIES
            or len(plan.bindings) > _MAX_MCP_OBJECTS
            or len(plan.server_configurations) > _MAX_SERVER_CONFIGURATIONS
            or len(nodes) > _MAX_NODES
            or len(eligible_edges) > _MAX_EDGES
        ),
    )


def build_mcp_server_review_input(
    plan: McpSourceScanPlan,
    findings: tuple[Finding, ...],
) -> ReviewFindingInput | None:
    """Build one bounded semantic subject for a discovered MCP server.

    The projection is scanner-owned and read-only: the model receives registered
    object contracts plus exact handler source, never arbitrary repository access.
    """

    bindings = tuple(
        sorted(
            plan.bindings,
            key=lambda item: (str(item.source_file), item.source_line, item.name.casefold()),
        )
    )
    if not bindings:
        return None
    refs: list[str] = []
    excerpts: list[str] = []
    remaining = _MAX_SERVER_SOURCE_CHARS
    by_path: dict[str, list[McpObjectBinding]] = defaultdict(list)
    for binding in bindings:
        by_path[str(binding.source_file)].append(binding)
    try:
        resolved_root = host_filesystem_path(Path(plan.root)).resolve(strict=True)
    except OSError:
        resolved_root = None
    for relative_path, path_bindings in sorted(by_path.items()):
        if resolved_root is None or remaining <= 0:
            break
        candidate = (resolved_root / relative_path).resolve()
        if not candidate.is_relative_to(resolved_root) or not candidate.is_file():
            continue
        try:
            source = candidate.read_text(encoding="utf-8")
            tree = ast.parse(source)
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        functions = {
            node.name: node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        for binding in path_bindings:
            if len(excerpts) >= _MAX_SERVER_SOURCE_EXCERPTS or remaining <= 0:
                break
            ref = (
                f"mcp_object:{binding.kind.value}:{binding.name}:"
                f"{relative_path}:{binding.source_line}"
            )
            function = functions.get(binding.handler_symbol or "")
            source_segment = ast.get_source_segment(source, function) if function else None
            contract = "\n".join(
                (
                    f"object: {binding.kind.value}:{binding.name}",
                    f"description: {binding.description}",
                    f"parameters: {', '.join(binding.parameters) or '(none)'}",
                    "observed_capabilities: "
                    + (", ".join(binding.observed_capabilities) or "(none)"),
                    "handler_source:",
                    source_segment or "<handler source unresolved>",
                )
            )
            rendered = redact_llm_text(contract[: min(6_000, remaining)]).strip()
            if not rendered:
                continue
            refs.append(ref)
            excerpts.append(rendered)
            remaining -= len(rendered)
    if not excerpts:
        refs = [
            f"mcp_object:{item.kind.value}:{item.name}:{item.source_file}:{item.source_line}"
            for item in bindings[:_MAX_SERVER_SOURCE_EXCERPTS]
        ]
        excerpts = [
            redact_llm_text(
                f"object: {item.kind.value}:{item.name}\n"
                f"description: {item.description}\n"
                f"parameters: {', '.join(item.parameters) or '(none)'}"
            )
            for item in bindings[:_MAX_SERVER_SOURCE_EXCERPTS]
        ]
    return ReviewFindingInput(
        finding_id=stable_id(
            "mcp_server_intent",
            plan.target_hash,
            plan.server_id or "unresolved-server",
        ),
        subject_kind="MCP_SERVER_INTENT",
        severity="HIGH",
        rule_id="M-LLM-MCP-SERVER-INTENT-REVIEW-001",
        root_cause="mcp_server_contract_and_handler_behavior_alignment_review",
        evidence_refs=tuple(refs),
        redacted_evidence=tuple(excerpts),
        path_kind="SERVER_HANDLER_BEHAVIOR",
        proof_level=None,
        reachability="REACHABLE",
        analysis_status="COMPLETE" if not plan.unresolved_summaries else "PARTIAL",
        independent_engine_count=1,
        segment_roles=("MCP_SERVER_INTENT", "TOOL_CONTRACT", "HANDLER_SOURCE"),
        execution_proven=any(item.complete_attack_chain for item in findings),
        evidence_tier="ATTENTION",
        complete_attack_chain=any(item.complete_attack_chain for item in findings),
        affected_asset=f"mcp_server:{plan.server_id or plan.target_hash}",
        impact="server-level MCP contract and implemented behavior may diverge",
        source_symbols=tuple(
            f"{item.source_file}:{item.source_line}:{item.handler_symbol or item.name}"
            for item in bindings[:32]
        ),
        controls=tuple(
            dict.fromkeys(control for item in findings for control in item.mitigations)
        )[:32],
    )


__all__ = ["build_mcp_server_review_input", "build_mcp_supply_chain_review_context"]
