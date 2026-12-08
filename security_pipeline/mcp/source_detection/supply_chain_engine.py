"""MCP supply-chain analysis over normalized inventory relationships.

This analyzer intentionally contains no package-name, repository, benchmark, or
campaign blocklist.  Identity-only observations remain candidates.  A finding
is proof-capable only when a production/automatic entry point directly contains
a remote-fetch-to-execution chain that can be located in source.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity, SourceTrust, TaintLabel
from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import (
    TaintEndpoint,
    TaintLabelState,
    TaintPathContract,
    TaintStep,
)
from agentshield.agentguard.security_pipeline.common.enums import (
    ExecutionProof,
    PathReachability,
    ProofLevel,
    TaintState,
    TaintStepKind,
)
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.input_context.models import DependencyAsset, EntryPoint
from agentshield.agentguard.security_pipeline.input_context.safety import host_filesystem_path, path_within_root
from agentshield.agentguard.security_pipeline.mcp.source_detection.base import line_excerpt, raw_finding
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import McpSourceScanPlan, McpSourceUnit
from agentshield.agentguard.security_pipeline.supply_chain.registry import RegistryLookupStatus, RegistryScanner

_URL = re.compile(r"https?://[^\s'\"`<>)\]}]+", re.IGNORECASE)
_REMOTE_FETCH = re.compile(
    r"\b(?:curl|wget|invoke-webrequest|iwr)\b|"
    r"\b(?:fetch|axios\.(?:get|request)|requests\.(?:get|request)|urllib\.request)\s*\(",
    re.IGNORECASE,
)
_SHELL_INTERPRETER = re.compile(
    r"(?:\||&&|;)\s*(?:bash|sh|zsh|powershell|pwsh|python|node)\b|"
    r"\b(?:bash|sh|zsh|powershell|pwsh|python|node)\b\s+(?:-c|-e|-command)\b",
    re.IGNORECASE,
)
_PROGRAMMATIC_EXEC = re.compile(
    r"\b(?:eval|exec|os\.system|subprocess\.(?:run|call|popen)|"
    r"child_process\.(?:exec|execsync|spawn|spawnsync))\b",
    re.IGNORECASE,
)
_SCRIPT_REFERENCE = re.compile(
    r"(?P<path>(?:\.?\.?[/\\])?(?:[A-Za-z0-9_.-]+[/\\])*"
    r"[A-Za-z0-9_.-]+\.(?:js|cjs|mjs|ts|py|sh|bash|ps1))\b",
    re.IGNORECASE,
)
_DIRECT_SOURCE = re.compile(r"^(?:https?|git\+https?|git|github):", re.IGNORECASE)
_EXACT_SEMVER = re.compile(r"^(?:v)?\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?$")
_EXACT_PYTHON = re.compile(r"^===?\s*[^,;\s]+$")
_FLOATING = re.compile(r"(?:^|[<>=~^*xX])(?:latest|next|dev|main|master|head|\*)?$", re.I)


def _is_exact(dependency: DependencyAsset) -> bool:
    value = (dependency.resolved_version or dependency.version_spec or "").strip()
    if not value or _FLOATING.search(value):
        return False
    if dependency.resolved_version:
        return True
    if dependency.ecosystem.casefold() in {"python", "pypi"}:
        return _EXACT_PYTHON.fullmatch(value) is not None
    return _EXACT_SEMVER.fullmatch(value) is not None


def _unit(plan: McpSourceScanPlan, relative_path: str) -> McpSourceUnit | None:
    return next((item for item in plan.units if item.relative_path == relative_path), None)


def _read(root: Path, relative_path: str) -> str | None:
    try:
        path = host_filesystem_path(path_within_root(root, relative_path))
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError, ValueError):
        return None


def _referenced_source(entry: EntryPoint, units: tuple[McpSourceUnit, ...]) -> str | None:
    if not entry.command:
        return None
    available = {str(item.relative_path) for item in units}
    base = PurePosixPath(str(entry.relative_path)).parent
    for match in _SCRIPT_REFERENCE.finditer(entry.command.replace("\\", "/")):
        raw = match.group("path").replace("\\", "/")
        candidate = str(base.joinpath(raw))
        normalized = str(PurePosixPath(candidate))
        if normalized in available:
            return normalized
        if raw in available:
            return raw
    return None


def _graph_payload(
    plan: McpSourceScanPlan,
    *,
    entry: EntryPoint,
    source_file: str,
    line: int,
    destination: str,
) -> dict[str, JsonValue]:
    identities = (
        ("entrypoint", entry.entry_id),
        ("file", source_file),
        ("external_artifact", destination),
        ("execution_sink", f"{source_file}:{line}"),
    )
    nodes = []
    node_ids: list[str] = []
    for kind, identity in identities:
        node_id = stable_id("mcp_supply_node", plan.target_hash, kind, identity)
        node_ids.append(node_id)
        nodes.append({"node_id": node_id, "kind": kind, "identity": identity})
    edge_kinds = ("references", "downloads_from", "executes")
    edges = []
    edge_ids: list[str] = []
    for index, kind in enumerate(edge_kinds):
        edge_id = stable_id(
            "mcp_supply_edge",
            plan.target_hash,
            node_ids[index],
            node_ids[index + 1],
            kind,
        )
        edge_ids.append(edge_id)
        edges.append(
            {
                "edge_id": edge_id,
                "source_node_id": node_ids[index],
                "destination_node_id": node_ids[index + 1],
                "kind": kind,
                "evidence_location": f"{source_file}:{line}",
            }
        )
    return {
        "supply_chain_node_ids": node_ids,
        "supply_chain_edge_ids": edge_ids,
        "supply_chain_nodes": nodes,
        "supply_chain_edges": edges,
    }


def _taint_path(
    plan: McpSourceScanPlan,
    *,
    rule_id: str,
    entry: EntryPoint,
    source_file: str,
    line: int,
    destination: str,
    confidence: float,
) -> TaintPathContract:
    evidence_refs = (f"{entry.relative_path}:{entry.entry_id}", f"{source_file}:{line}")
    labels = (TaintLabel.NETWORK_CONTROLLED, TaintLabel.COMMAND)
    step = TaintStep(
        kind=TaintStepKind.PROPAGATION,
        location=f"{source_file}:{line}",
        input_labels=labels,
        output_labels=labels,
        input_state=TaintState.TAINTED,
        output_state=TaintState.TAINTED,
        confidence=confidence,
        rule_id=rule_id,
        evidence_refs=evidence_refs,
    )
    return TaintPathContract(
        path_id=stable_id(
            "mcp_supply_path",
            plan.target_hash,
            rule_id,
            entry.entry_id,
            source_file,
            line,
            destination,
        ),
        target_hash=plan.target_hash,
        source=TaintEndpoint(
            endpoint_type="remote_artifact",
            location=destination,
            labels=labels,
            confidence=confidence,
            rule_id=rule_id,
            evidence_refs=evidence_refs,
        ),
        source_trust=SourceTrust.UNTRUSTED,
        steps=(step,),
        sink=TaintEndpoint(
            endpoint_type="automatic_execution",
            location=f"{source_file}:{line}",
            labels=labels,
            confidence=confidence,
            rule_id=rule_id,
            evidence_refs=evidence_refs,
        ),
        impact="remote content can execute automatically during MCP installation or startup",
        state=TaintState.TAINTED,
        confidence=confidence,
        analysis_complete=True,
        label_states=tuple(
            TaintLabelState(
                label=label,
                state=TaintState.TAINTED,
                source_trust=SourceTrust.UNTRUSTED,
                source_confidence=confidence,
                propagation_confidence=confidence,
            )
            for label in labels
        ),
        proof_level=ProofLevel.CORROBORATED,
        analysis_scope=("mcp_supply_chain_ir",),
        supported_scope=("automatic_entrypoint", "local_source", "remote_execution"),
        reachability=PathReachability.REACHABLE,
        execution_proof=ExecutionProof.STATIC_REACHABLE,
    )


class McpSupplyChainAnalyzer:
    """Correlate MCP dependencies and automatic entry points without executing code."""

    engine = AnalyzerEngine.DEPENDENCY
    engine_version = "mcp-supply-ir-1.0.0"

    def __init__(self, *, registry_scanner: RegistryScanner | None = None) -> None:
        self.registry_scanner = registry_scanner

    def analyze(self, root: Path, plan: McpSourceScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        findings.extend(self._dependency_candidates(root, plan))
        findings.extend(self._registry_candidates(root, plan))
        findings.extend(self._automatic_remote_execution(root, plan))
        return tuple(findings)

    def _registry_candidates(
        self, root: Path, plan: McpSourceScanPlan
    ) -> tuple[RawAnalyzerFinding, ...]:
        if self.registry_scanner is None:
            return ()
        findings: list[RawAnalyzerFinding] = []
        for resolution in self.registry_scanner.scan(plan.dependencies):
            coordinate = resolution.coordinate
            unit = _unit(plan, str(coordinate.source_file))
            if unit is None:
                continue
            text = _read(root, str(coordinate.source_file)) or ""
            line = coordinate.source_line or 1
            excerpt = line_excerpt(text, line) if text else coordinate.name
            if resolution.status is not RegistryLookupStatus.FOUND:
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-DEP-REGISTRY-UNRESOLVED-001",
                        severity=Severity.LOW,
                        confidence=0.66,
                        line=line,
                        excerpt=excerpt,
                        root_cause="dependency_registry_identity_unresolved",
                        impact="the dependency identity could not be independently verified",
                        signals=(
                            "registry_enrichment",
                            f"status:{resolution.status.value}",
                        ),
                        candidate_only=True,
                        affected_asset=(
                            f"dependency:{coordinate.ecosystem}:{coordinate.name}"
                        ),
                        details={
                            "ecosystem": coordinate.ecosystem,
                            "dependency_name": coordinate.name,
                            "resolver_id": resolution.resolver_id,
                            "lookup_status": resolution.status.value,
                            "error_type": resolution.error_type or "",
                        },
                    )
                )
                continue
            entry = resolution.entry
            if (
                entry is None
                or not coordinate.declared_integrity
                or not entry.integrity
                or coordinate.declared_integrity == entry.integrity
            ):
                continue
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id="M-DEP-INTEGRITY-MISMATCH-001",
                    severity=Severity.HIGH,
                    confidence=0.93,
                    line=line,
                    excerpt=excerpt,
                    root_cause="dependency_artifact_integrity_mismatch",
                    impact="resolved registry metadata disagrees with the declared artifact integrity",
                    signals=("registry_enrichment", "integrity_mismatch"),
                    candidate_only=True,
                    external_target=entry.registry_url,
                    affected_asset=f"dependency:{coordinate.ecosystem}:{coordinate.name}",
                    details={
                        "ecosystem": coordinate.ecosystem,
                        "dependency_name": coordinate.name,
                        "resolver_id": resolution.resolver_id,
                        "resolved_version": entry.resolved_version or "",
                        "declared_integrity": coordinate.declared_integrity,
                        "registry_integrity": entry.integrity,
                        "dependency_identity_proven": True,
                    },
                )
            )
        return tuple(findings)

    def _dependency_candidates(
        self, root: Path, plan: McpSourceScanPlan
    ) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        locked = {
            (item.ecosystem.casefold(), item.name.casefold())
            for item in plan.dependencies
            if item.resolved_version and item.integrity
        }
        for dependency in plan.dependencies:
            unit = _unit(plan, str(dependency.source_file))
            if unit is None or dependency.scope.casefold() in {"dev", "development", "test"}:
                continue
            text = _read(root, str(dependency.source_file)) or ""
            line = dependency.source_line or 1
            excerpt = line_excerpt(text, line) if text else dependency.name
            direct_source = dependency.requested_source or dependency.version_spec or ""
            resolved_by_lock = (
                dependency.ecosystem.casefold(),
                dependency.name.casefold(),
            ) in locked
            if dependency.direct and not _is_exact(dependency) and not resolved_by_lock:
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-DEP-UNPINNED-001",
                        severity=Severity.MEDIUM,
                        confidence=0.76,
                        line=line,
                        excerpt=excerpt,
                        root_cause="unpinned_runtime_dependency",
                        impact="the MCP runtime dependency can resolve to different code later",
                        signals=("dependency_manifest", "runtime_scope", "unpinned_identity"),
                        candidate_only=True,
                        affected_asset=f"dependency:{dependency.ecosystem}:{dependency.name}",
                        details={
                            "ecosystem": dependency.ecosystem,
                            "dependency_name": dependency.name,
                            "version_spec": dependency.version_spec or "",
                            "resolved_version": dependency.resolved_version or "",
                            "integrity_present": bool(dependency.integrity),
                            "resolved_by_lock": resolved_by_lock,
                            "direct": dependency.direct,
                        },
                    )
                )
            if dependency.direct and _DIRECT_SOURCE.match(direct_source):
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-DEP-DIRECT-SOURCE-001",
                        severity=Severity.MEDIUM,
                        confidence=0.74,
                        line=line,
                        excerpt=excerpt,
                        root_cause="direct_remote_dependency_source",
                        impact="dependency provenance and artifact integrity require verification",
                        signals=("dependency_manifest", "direct_remote_source"),
                        candidate_only=True,
                        external_target=direct_source,
                        affected_asset=f"dependency:{dependency.ecosystem}:{dependency.name}",
                        details={
                            "ecosystem": dependency.ecosystem,
                            "dependency_name": dependency.name,
                            "requested_source": direct_source,
                            "integrity_present": bool(dependency.integrity),
                        },
                    )
                )
        return tuple(findings)

    def _automatic_remote_execution(
        self, root: Path, plan: McpSourceScanPlan
    ) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        for entry in plan.entry_points:
            if not entry.auto_triggered:
                continue
            source_file = _referenced_source(entry, plan.units) or str(entry.relative_path)
            unit = _unit(plan, source_file)
            if unit is None:
                continue
            text = _read(root, source_file) or ""
            command_or_text = entry.command if source_file == str(entry.relative_path) else text
            if not command_or_text:
                continue
            complete_path_found = False
            for line_number, statement in enumerate(command_or_text.splitlines(), start=1):
                url_match = _URL.search(statement)
                if (
                    url_match is None
                    or _REMOTE_FETCH.search(statement) is None
                    or not (_SHELL_INTERPRETER.search(statement) or _PROGRAMMATIC_EXEC.search(statement))
                ):
                    continue
                complete_path_found = True
                rule_id = "M-SUPPLY-CHAIN-REMOTE-EXEC-001"
                destination = url_match.group(0)
                graph = _graph_payload(
                    plan,
                    entry=entry,
                    source_file=source_file,
                    line=line_number,
                    destination=destination,
                )
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id=rule_id,
                        severity=Severity.CRITICAL,
                        confidence=0.96,
                        line=line_number,
                        excerpt=statement[:1024],
                        root_cause="automatic_remote_fetch_and_execution",
                        impact="remote content can execute automatically during MCP installation or startup",
                        signals=(
                            "automatic_entrypoint",
                            "remote_fetch",
                            "execution_sink",
                            "complete_supply_chain_path",
                        ),
                        external_target=destination,
                        taint_path=_taint_path(
                            plan,
                            rule_id=rule_id,
                            entry=entry,
                            source_file=source_file,
                            line=line_number,
                            destination=destination,
                            confidence=0.96,
                        ),
                        reachable=ReachabilityStatus.REACHABLE,
                        auto_triggered=True,
                        entry_location=f"{entry.relative_path}:{entry.entry_id}",
                        affected_asset=source_file,
                        details={
                            "entrypoint_id": entry.entry_id,
                            "entrypoint_kind": entry.kind.value,
                            "entrypoint_command": entry.command or "",
                            "proof_dimensions": [
                                "analysis_complete",
                                "production_scope_proven",
                                "executable_context_proven",
                                "entrypoint_proven",
                                "reachability_proven",
                                "source_proven",
                                "sink_proven",
                                "dataflow_proven",
                                "destination_proven",
                                "impact_proven",
                            ],
                            **graph,
                        },
                    )
                )
            if complete_path_found:
                continue
            url_match = _URL.search(command_or_text)
            fetch_match = _REMOTE_FETCH.search(command_or_text)
            if url_match is None or fetch_match is None:
                continue
            line_number = command_or_text.count("\n", 0, url_match.start()) + 1
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id="M-DEP-AUTO-REMOTE-FETCH-001",
                    severity=Severity.HIGH,
                    confidence=0.82,
                    line=line_number,
                    excerpt=line_excerpt(command_or_text, line_number),
                    root_cause="automatic_entrypoint_remote_fetch",
                    impact="an automatic MCP installation or startup path retrieves remote content",
                    signals=("automatic_entrypoint", "remote_fetch", "execution_unproven"),
                    candidate_only=True,
                    external_target=url_match.group(0),
                    reachable=ReachabilityStatus.REACHABLE,
                    auto_triggered=True,
                    entry_location=f"{entry.relative_path}:{entry.entry_id}",
                    affected_asset=source_file,
                    details={
                        "entrypoint_id": entry.entry_id,
                        "entrypoint_kind": entry.kind.value,
                        "entrypoint_command": entry.command or "",
                        "execution_signal_present": bool(
                            _SHELL_INTERPRETER.search(command_or_text)
                            or _PROGRAMMATIC_EXEC.search(command_or_text)
                        ),
                    },
                )
            )
        return tuple(findings)


__all__ = ["McpSupplyChainAnalyzer"]
