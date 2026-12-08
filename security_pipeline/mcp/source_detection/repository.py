"""Deterministic multi-deployment discovery and repository-level MCP scanning."""

from __future__ import annotations

import ast
import hashlib
import re
from collections import defaultdict, deque
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Protocol, TypedDict

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.enums import DetectionMode
from agentshield.agentguard.security_pipeline.evidence.models import ClusterResult, EvidenceGraph, Finding
from agentshield.agentguard.security_pipeline.evidence.service import EvidenceService
from agentshield.agentguard.security_pipeline.input_context.models import (
    McpServerConfiguration,
    RelativePath,
    ResolutionStatus,
    Sha256,
)
from agentshield.agentguard.security_pipeline.input_context.safety import host_filesystem_path
from agentshield.agentguard.security_pipeline.intent import IntentAssessmentService
from agentshield.agentguard.security_pipeline.mcp.risk_gate import McpRiskGateService
from agentshield.agentguard.security_pipeline.mcp.risk_gate.models import (
    ConnectionRecommendation,
    McpRiskDecision,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    AnalysisBudget,
    ArtifactScopeManifest,
    DynamicTestCandidate,
    McpObjectBinding,
    McpSourceScanPlan,
    McpStaticScanResult,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.scope import artifact_manifest


class DiscoveryEvidenceKind(StrEnum):
    STRUCTURED_CONFIG = "structured_config"
    AST_SERVER_CONSTRUCTION = "ast_server_construction"
    AST_BINDING_REGISTRATION = "ast_binding_registration"
    LAUNCHER_ENTRYPOINT = "launcher_entrypoint"
    TRANSPORT_LISTENER = "transport_listener"
    IMPORT_CLOSURE = "import_closure"


class RepositoryScanStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    TRUNCATED = "truncated"
    UNRESOLVED = "unresolved"
    FAILED = "failed"


class OwnershipStatus(StrEnum):
    EXACT = "exact"
    SHARED = "shared"
    AMBIGUOUS = "ambiguous"
    UNOWNED = "unowned"


class EvidenceOwnerScope(StrEnum):
    SERVER = "server"
    SHARED = "shared"
    UNOWNED = "unowned"
    CROSS_SERVER = "cross_server"


class _OwnerPayload(TypedDict):
    owner_scope: EvidenceOwnerScope
    server_ids: tuple[str, ...]
    ownership_status: OwnershipStatus
    reason_codes: tuple[str, ...]


class McpBindingOwnership(ContractModel):
    binding_id: str = Field(min_length=1)
    source_file: RelativePath
    source_line: int = Field(ge=1)
    binding_name: str = Field(min_length=1)
    status: OwnershipStatus
    server_ids: tuple[str, ...] = ()
    confidence: float = Field(ge=0, le=1)
    reason_codes: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_owners(self) -> McpBindingOwnership:
        if self.status is OwnershipStatus.EXACT and len(self.server_ids) != 1:
            raise ValueError("exact binding ownership requires one server")
        if (
            self.status in {OwnershipStatus.SHARED, OwnershipStatus.AMBIGUOUS}
            and len(self.server_ids) < 2
        ):
            raise ValueError("shared or ambiguous ownership requires candidate servers")
        if self.status is OwnershipStatus.UNOWNED and self.server_ids:
            raise ValueError("unowned binding cannot declare servers")
        return self


class McpEvidenceOwnership(ContractModel):
    object_id: str = Field(min_length=1)
    object_kind: str = Field(pattern=r"^(finding|taint_path|instruction_flow|dynamic_candidate)$")
    owner_scope: EvidenceOwnerScope
    server_ids: tuple[str, ...] = ()
    ownership_status: OwnershipStatus
    reason_codes: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_scope(self) -> McpEvidenceOwnership:
        if self.owner_scope is EvidenceOwnerScope.SERVER and len(self.server_ids) != 1:
            raise ValueError("server evidence requires one server")
        if self.owner_scope is EvidenceOwnerScope.SHARED and len(self.server_ids) < 2:
            raise ValueError("shared evidence requires multiple servers")
        if (
            self.owner_scope is EvidenceOwnerScope.UNOWNED
            and self.ownership_status is OwnershipStatus.UNOWNED
            and self.server_ids
        ):
            raise ValueError("fully unowned evidence cannot declare servers")
        return self


class McpDeploymentIdentity(ContractModel):
    entrypoints: tuple[RelativePath, ...]
    server_symbols: tuple[str, ...]
    configuration_names: tuple[str, ...]
    transports: tuple[str, ...]
    content_digest: Sha256


class McpDeploymentDiscoveryEvidence(ContractModel):
    kind: DiscoveryEvidenceKind
    source_file: RelativePath
    line: int | None = Field(default=None, ge=1)
    symbol: str | None = None
    detail: str = Field(min_length=1)
    weight: float = Field(ge=0, le=1)


class McpDeploymentUnit(ContractModel):
    server_id: str = Field(pattern=r"^mcp_server_[a-f0-9]{26}$")
    identity: McpDeploymentIdentity
    entrypoints: tuple[RelativePath, ...]
    server_symbols: tuple[str, ...]
    source_files: tuple[RelativePath, ...]
    shared_dependencies: tuple[RelativePath, ...]
    configurations: tuple[McpServerConfiguration, ...]
    transports: tuple[str, ...]
    bindings: tuple[McpObjectBinding, ...]
    target_hash: Sha256
    discovery_confidence: float = Field(ge=0, le=1)
    resolution_status: ResolutionStatus
    unresolved_reasons: tuple[str, ...]
    discovery_evidence: tuple[McpDeploymentDiscoveryEvidence, ...]


class McpRepositoryManifest(ContractModel):
    repository_target_hash: Sha256
    deployment_units: tuple[McpDeploymentUnit, ...]
    artifact_scope: ArtifactScopeManifest
    binding_ownership: tuple[McpBindingOwnership, ...] = ()
    unresolved_reasons: tuple[str, ...] = ()
    discovery_provider_failures: tuple[str, ...] = ()


class RepositoryScanBudget(ContractModel):
    max_parallel_servers: int = Field(default=4, ge=1, le=32)
    max_parallel_engines: int = Field(default=5, ge=1, le=16)
    max_total_files: int = Field(default=10_000, ge=1)
    max_total_bytes: int = Field(default=200_000_000, ge=1)
    max_analysis_seconds: float = Field(default=300.0, gt=0)
    max_memory_estimate: int = Field(default=512_000_000, ge=1)


class McpServerScanResult(ContractModel):
    server_id: str
    target_hash: Sha256
    status: RepositoryScanStatus
    deployment: McpDeploymentUnit
    scan: McpStaticScanResult | None = None
    decision: McpRiskDecision | None = None
    detection_mode: DetectionMode = DetectionMode.ENFORCED_GATE
    projected_from_repository: bool = True
    analysis_incomplete: bool = False
    error_type: str | None = None

    @model_validator(mode="after")
    def validate_status(self) -> McpServerScanResult:
        if self.status is RepositoryScanStatus.COMPLETE and self.scan is None:
            raise ValueError("complete server scan requires a scan")
        if self.detection_mode is DetectionMode.CLASSIFICATION_ONLY and self.decision is not None:
            raise ValueError("classification-only server scan cannot contain a Gate decision")
        if (
            self.detection_mode is not DetectionMode.CLASSIFICATION_ONLY
            and self.status is RepositoryScanStatus.COMPLETE
            and self.decision is None
        ):
            raise ValueError("Gate-mode complete server scan requires a decision")
        if self.status is RepositoryScanStatus.FAILED and not self.error_type:
            raise ValueError("failed server scan requires a non-sensitive error type")
        return self


class CrossServerRisk(ContractModel):
    risk_id: str
    rule_id: str
    server_ids: tuple[str, ...] = Field(min_length=2)
    score: float = Field(ge=0, le=100)
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    explanation: str = Field(min_length=1)
    formal: bool = False


class McpRepositoryDecision(ContractModel):
    decision_hash: Sha256
    repository_target_hash: Sha256
    score: float = Field(ge=0, le=100)
    recommendation: ConnectionRecommendation
    hard_block: bool
    blocking_server_ids: tuple[str, ...]
    score_source_server_ids: tuple[str, ...]
    cross_server_risk_ids: tuple[str, ...]
    scan_result_id: str = Field(min_length=1)
    canonical_decision_id: str = Field(min_length=1)
    analysis_incomplete: bool
    gate_reason_codes: tuple[str, ...] = Field(min_length=1)
    calculation_trace: tuple[str, ...] = Field(min_length=1)


class McpRepositoryScanReport(ContractModel):
    schema_version: str = "1.2.0"
    detection_mode: DetectionMode = DetectionMode.ENFORCED_GATE
    scan_result_id: str = Field(min_length=1)
    status: RepositoryScanStatus
    analysis_incomplete: bool
    manifest: McpRepositoryManifest
    server_results: tuple[McpServerScanResult, ...]
    cross_server_risks: tuple[CrossServerRisk, ...]
    aggregate_scan: McpStaticScanResult
    aggregate_decision: McpRiskDecision | None = None
    evidence_ownership: tuple[McpEvidenceOwnership, ...]
    decision: McpRepositoryDecision | None = None

    @model_validator(mode="after")
    def validate_server_coverage(self) -> McpRepositoryScanReport:
        expected = {item.server_id for item in self.manifest.deployment_units}
        actual = {item.server_id for item in self.server_results}
        if expected != actual:
            raise ValueError("every deployment unit must have exactly one server result")
        expected_incomplete = self.status is not RepositoryScanStatus.COMPLETE or any(
            item.status is not RepositoryScanStatus.COMPLETE for item in self.server_results
        )
        if self.analysis_incomplete is not expected_incomplete:
            raise ValueError("repository analysis_incomplete must be derived from scan status")
        classification_only = self.detection_mode is DetectionMode.CLASSIFICATION_ONLY
        if classification_only and (
            self.aggregate_decision is not None or self.decision is not None
        ):
            raise ValueError("classification-only repository scan cannot contain Gate decisions")
        if not classification_only and (self.aggregate_decision is None or self.decision is None):
            raise ValueError(
                "Gate-mode repository scan requires aggregate and repository decisions"
            )
        if self.decision is not None and (
            self.decision.analysis_incomplete is not self.analysis_incomplete
        ):
            raise ValueError("repository decision must preserve analysis completeness")
        if self.decision is not None and self.decision.scan_result_id != self.scan_result_id:
            raise ValueError("repository decision must reference its scan result")
        if (
            self.decision is not None
            and self.aggregate_decision is not None
            and self.decision.canonical_decision_id != self.aggregate_decision.decision_id
        ):
            raise ValueError("repository decision must reference the canonical MCP decision")
        if self.decision is not None and self.analysis_incomplete is not (
            "ANALYSIS_INCOMPLETE" in self.decision.gate_reason_codes
        ):
            raise ValueError("repository Gate reasons must preserve analysis completeness")
        owned_ids = [item.object_id for item in self.evidence_ownership]
        if len(owned_ids) != len(set(owned_ids)):
            raise ValueError("each evidence object requires exactly one ownership record")
        return self


class RepositoryDetector(Protocol):
    def scan_plan(self, plan: McpSourceScanPlan) -> McpStaticScanResult: ...


class McpDeploymentUnitDiscovery:
    """Discover server ownership from configuration, AST construction and registration."""

    _PY_SERVER_SUFFIXES = ("mcp", "mcpserver", "server", "fastmcp")
    _JS_CONSTRUCTION = re.compile(
        r"\b(?:const|let|var)\s+(?P<symbol>[A-Za-z_$]\w*)\s*=\s*"
        r"new\s+(?P<constructor>[A-Za-z_$][\w$.]*(?:McpServer|Server|FastMCP))\s*\("
    )
    _JS_BINDING = re.compile(
        r"\b(?P<symbol>[A-Za-z_$]\w*)\."
        r"(?:tool|registerTool|resource|prompt|setRequestHandler)\s*\("
    )

    def discover(self, plan: McpSourceScanPlan) -> McpRepositoryManifest:
        root = host_filesystem_path(Path(plan.root))
        candidates: dict[tuple[str, str], list[McpDeploymentDiscoveryEvidence]] = defaultdict(list)
        provider_failures: list[str] = []
        import_graph: dict[str, set[str]] = defaultdict(set)
        launch_files: dict[tuple[str, str], set[str]] = defaultdict(set)
        for unit in plan.units:
            if unit.language not in {"python", "typescript", "javascript"}:
                continue
            try:
                text = (root / unit.relative_path).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as error:
                provider_failures.append(f"{unit.relative_path}:{type(error).__name__}")
                continue
            if unit.language == "python":
                try:
                    self._discover_python(
                        unit.relative_path, text, candidates, import_graph, launch_files
                    )
                except SyntaxError:
                    provider_failures.append(f"{unit.relative_path}:SyntaxError")
            else:
                self._discover_node(unit.relative_path, text, candidates, launch_files)

        bindings_by_owner: dict[tuple[str, str], list[McpObjectBinding]] = defaultdict(list)
        pending_bindings: list[McpObjectBinding] = []
        binding_owner_keys: dict[
            str, tuple[OwnershipStatus, tuple[tuple[str, str], ...], tuple[str, ...]]
        ] = {}
        for binding in plan.bindings:
            binding_id = _binding_id(binding)
            if binding.server_symbol:
                key = (binding.source_file, binding.server_symbol)
                bindings_by_owner[key].append(binding)
                binding_owner_keys[binding_id] = (
                    OwnershipStatus.EXACT,
                    (key,),
                    ("EXPLICIT_SERVER_SYMBOL",),
                )
                candidates[key].append(
                    McpDeploymentDiscoveryEvidence(
                        kind=DiscoveryEvidenceKind.AST_BINDING_REGISTRATION,
                        source_file=binding.source_file,
                        line=binding.source_line,
                        symbol=binding.server_symbol,
                        detail=f"{binding.kind.value} registration",
                        weight=0.9,
                    )
                )
            else:
                pending_bindings.append(binding)

        for configuration in plan.server_configurations:
            matched = self._configuration_owner(configuration, candidates)
            if matched is not None:
                candidates[matched].append(
                    McpDeploymentDiscoveryEvidence(
                        kind=DiscoveryEvidenceKind.STRUCTURED_CONFIG,
                        source_file=configuration.source_file,
                        symbol=matched[1],
                        detail="structured server configuration",
                        weight=1.0,
                    )
                )

        # A module may construct several server-shaped objects while exposing only
        # one of them through an explicit launcher/configuration.  Those additional
        # objects execute in the launched process and remain relevant static code,
        # but they are not independent deployment units.  Collapse them into the
        # sole launched owner instead of reporting phantom MCP servers.
        keys_by_file: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for key in candidates:
            keys_by_file[key[0]].append(key)
        for source_file, file_keys in keys_by_file.items():
            explicit = [
                key
                for key in file_keys
                if launch_files.get(key)
                or any(
                    item.kind
                    in {
                        DiscoveryEvidenceKind.STRUCTURED_CONFIG,
                        DiscoveryEvidenceKind.LAUNCHER_ENTRYPOINT,
                    }
                    for item in candidates[key]
                )
            ]
            if len(explicit) != 1:
                continue
            launched_key = explicit[0]
            for embedded_key in file_keys:
                if embedded_key == launched_key:
                    continue
                embedded_bindings = bindings_by_owner.pop(embedded_key, [])
                bindings_by_owner[launched_key].extend(embedded_bindings)
                for binding in embedded_bindings:
                    binding_owner_keys[_binding_id(binding)] = (
                        OwnershipStatus.EXACT,
                        (launched_key,),
                        ("EMBEDDED_SERVER_OBJECT_IN_LAUNCHED_PROCESS",),
                    )
                candidates[launched_key].append(
                    McpDeploymentDiscoveryEvidence(
                        kind=DiscoveryEvidenceKind.IMPORT_CLOSURE,
                        source_file=source_file,
                        symbol=launched_key[1],
                        detail=(
                            f"embedded server object {embedded_key[1]} belongs to "
                            "launched process"
                        ),
                        weight=0.55,
                    )
                )
                candidates.pop(embedded_key, None)
                launch_files.pop(embedded_key, None)

        # Preserve old single-server inputs without inventing ownership for ambiguous multi-server
        # repositories.
        if not candidates and plan.bindings:
            key = (plan.bindings[0].source_file, "legacy_server")
            candidates[key].append(
                McpDeploymentDiscoveryEvidence(
                    kind=DiscoveryEvidenceKind.AST_BINDING_REGISTRATION,
                    source_file=plan.bindings[0].source_file,
                    symbol="legacy_server",
                    detail="single legacy registration set",
                    weight=0.65,
                )
            )
            bindings_by_owner[key].extend(plan.bindings)
            for binding in plan.bindings:
                binding_owner_keys[_binding_id(binding)] = (
                    OwnershipStatus.EXACT,
                    (key,),
                    ("SINGLE_LEGACY_REGISTRATION_SET",),
                )
            pending_bindings.clear()
        elif len(candidates) == 1 and pending_bindings:
            only = next(iter(candidates))
            bindings_by_owner[only].extend(pending_bindings)
            for binding in pending_bindings:
                binding_owner_keys[_binding_id(binding)] = (
                    OwnershipStatus.EXACT,
                    (only,),
                    ("SINGLE_DISCOVERED_SERVER",),
                )
                candidates[only].append(
                    McpDeploymentDiscoveryEvidence(
                        kind=DiscoveryEvidenceKind.AST_BINDING_REGISTRATION,
                        source_file=binding.source_file,
                        line=binding.source_line,
                        symbol=only[1],
                        detail=f"{binding.kind.value} registration resolved by unique owner",
                        weight=0.8,
                    )
                )
            pending_bindings.clear()

        provisional: list[tuple[tuple[str, str], set[str]]] = []
        for key in sorted(candidates):
            entry_files = {key[0], *launch_files.get(key, set())}
            closure = self._dependency_closure(entry_files, import_graph)
            provisional.append((key, closure))

        for binding in pending_bindings:
            binding_id = _binding_id(binding)
            possible = tuple(
                key
                for key, closure in provisional
                if binding.source_file in closure or binding.source_file == key[0]
            )
            if len(possible) == 1:
                owner = possible[0]
                bindings_by_owner[owner].append(binding)
                binding_owner_keys[binding_id] = (
                    OwnershipStatus.EXACT,
                    possible,
                    ("IMPORT_CLOSURE_UNIQUE_OWNER",),
                )
                candidates[owner].append(
                    McpDeploymentDiscoveryEvidence(
                        kind=DiscoveryEvidenceKind.AST_BINDING_REGISTRATION,
                        source_file=binding.source_file,
                        line=binding.source_line,
                        symbol=owner[1],
                        detail=f"{binding.kind.value} registration resolved through import closure",
                        weight=0.8,
                    )
                )
                continue
            if len(possible) > 1:
                server_sources = {key[0] for key in possible}
                shared = binding.source_file not in server_sources
                status = OwnershipStatus.SHARED if shared else OwnershipStatus.AMBIGUOUS
                binding_owner_keys[binding_id] = (
                    status,
                    possible,
                    ("SHARED_IMPORTED_REGISTRATION" if shared else "MULTIPLE_SERVER_CANDIDATES",),
                )
                if shared:
                    for owner in possible:
                        bindings_by_owner[owner].append(binding)
                continue
            binding_owner_keys[binding_id] = (
                OwnershipStatus.UNOWNED,
                (),
                ("NO_SERVER_OWNERSHIP_EVIDENCE",),
            )

        # A repository may expose reusable helper factories that instantiate a
        # server-shaped object but never register, configure, or launch it.  Once
        # real deployment units exist, construction-only objects are not separate
        # deployable servers and must not dilute repository coverage.
        strong_discovery_kinds = {
            DiscoveryEvidenceKind.STRUCTURED_CONFIG,
            DiscoveryEvidenceKind.AST_BINDING_REGISTRATION,
            DiscoveryEvidenceKind.LAUNCHER_ENTRYPOINT,
        }
        ownership_candidate_keys = {
            key for _, owner_keys, _ in binding_owner_keys.values() for key in owner_keys
        }
        confirmed_keys = {
            key
            for key in candidates
            if key in ownership_candidate_keys
            or bindings_by_owner.get(key)
            or any(item.kind in strong_discovery_kinds for item in candidates[key])
        }
        if confirmed_keys:
            provisional = [item for item in provisional if item[0] in confirmed_keys]

        memberships: dict[str, int] = defaultdict(int)
        for _, closure in provisional:
            for path in closure:
                memberships[path] += 1

        deployments: list[McpDeploymentUnit] = []
        server_id_by_key: dict[tuple[str, str], str] = {}
        for key, closure in provisional:
            source_file, symbol = key
            evidence = tuple(
                sorted(
                    candidates[key],
                    key=lambda item: (item.kind, item.source_file, item.line or 0, item.detail),
                )
            )
            owned_bindings = tuple(
                sorted(
                    bindings_by_owner.get(key, ()),
                    key=lambda item: (item.source_file, item.source_line, item.kind, item.name),
                )
            )
            configs = tuple(
                sorted(
                    (
                        item
                        for item in plan.server_configurations
                        if self._configuration_owner(item, candidates) == key
                    ),
                    key=lambda item: (item.source_file, item.server_name),
                )
            )
            transport_values = {
                transport for item in configs if (transport := self._transport(item)) is not None
            }
            transports = tuple(sorted(transport_values))
            content_digest = self._content_digest(root, closure)
            entrypoints = tuple(sorted({source_file, *launch_files.get(key, set())}))
            identity = McpDeploymentIdentity(
                entrypoints=entrypoints,
                server_symbols=(symbol,),
                configuration_names=tuple(item.server_name for item in configs),
                transports=transports,
                content_digest=content_digest,
            )
            server_id = stable_id(
                "mcp_server",
                identity.model_dump(mode="json"),
            )
            server_id_by_key[key] = server_id
            target_hash = canonical_sha256(
                {
                    "identity": identity.model_dump(mode="json"),
                    "files": {
                        path: self._file_hash(root / path)
                        for path in sorted(closure)
                        if (root / path).is_file()
                    },
                }
            )
            strong_kinds = {item.kind for item in evidence}
            confirmed = bool(owned_bindings or strong_kinds & strong_discovery_kinds)
            unit_unresolved: list[str] = []
            if not confirmed:
                unit_unresolved.append(
                    "construction has no binding, configuration, or launcher proof"
                )
            confidence = min(1.0, sum(item.weight for item in evidence) / 2.0)
            deployments.append(
                McpDeploymentUnit(
                    server_id=server_id,
                    identity=identity,
                    entrypoints=entrypoints,
                    server_symbols=(symbol,),
                    source_files=tuple(sorted(closure)),
                    shared_dependencies=tuple(
                        sorted(path for path in closure if memberships[path] > 1)
                    ),
                    configurations=configs,
                    transports=transports,
                    bindings=owned_bindings,
                    target_hash=target_hash,
                    discovery_confidence=confidence,
                    resolution_status=(
                        ResolutionStatus.RESOLVED if confirmed else ResolutionStatus.UNRESOLVED
                    ),
                    unresolved_reasons=tuple(unit_unresolved),
                    discovery_evidence=evidence,
                )
            )
        resolved_files = {
            path
            for item in deployments
            if item.resolution_status is ResolutionStatus.RESOLVED
            for path in item.source_files
        }
        deployments = [
            item
            for item in deployments
            if item.resolution_status is ResolutionStatus.RESOLVED
            or not set(item.entrypoints).intersection(resolved_files)
        ]
        deployments.sort(key=lambda item: item.server_id)
        binding_ownership = tuple(
            sorted(
                (
                    McpBindingOwnership(
                        binding_id=_binding_id(binding),
                        source_file=binding.source_file,
                        source_line=binding.source_line,
                        binding_name=binding.name,
                        status=binding_owner_keys[_binding_id(binding)][0],
                        server_ids=tuple(
                            sorted(
                                server_id_by_key[key]
                                for key in binding_owner_keys[_binding_id(binding)][1]
                                if key in server_id_by_key
                            )
                        ),
                        confidence={
                            OwnershipStatus.EXACT: 0.9,
                            OwnershipStatus.SHARED: 0.8,
                            OwnershipStatus.AMBIGUOUS: 0.4,
                            OwnershipStatus.UNOWNED: 0.0,
                        }[binding_owner_keys[_binding_id(binding)][0]],
                        reason_codes=binding_owner_keys[_binding_id(binding)][2],
                    )
                    for binding in plan.bindings
                ),
                key=lambda item: item.binding_id,
            )
        )
        membership_map = {item.server_id: frozenset(item.source_files) for item in deployments}
        scope = artifact_manifest(plan, server_files=membership_map)
        manifest_unresolved = tuple(
            sorted(
                {
                    *(
                        f"{item.server_id}:{reason}"
                        for item in deployments
                        for reason in item.unresolved_reasons
                    ),
                    *(
                        f"{item.status.value}_binding:{item.source_file}:"
                        f"{item.source_line}:{item.binding_name}"
                        for item in binding_ownership
                        if item.status in {OwnershipStatus.AMBIGUOUS, OwnershipStatus.UNOWNED}
                    ),
                }
            )
        )
        return McpRepositoryManifest(
            repository_target_hash=plan.target_hash,
            deployment_units=tuple(deployments),
            artifact_scope=scope,
            binding_ownership=binding_ownership,
            unresolved_reasons=manifest_unresolved,
            discovery_provider_failures=tuple(sorted(provider_failures)),
        )

    def _discover_python(
        self,
        path: str,
        text: str,
        candidates: dict[tuple[str, str], list[McpDeploymentDiscoveryEvidence]],
        import_graph: dict[str, set[str]],
        launch_files: dict[tuple[str, str], set[str]],
    ) -> None:
        tree = ast.parse(text)
        # First collect constructions so launcher resolution is independent of
        # AST traversal order.
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if not isinstance(value, ast.Call):
                    continue
                constructor = _ast_name(value.func).casefold().replace("_", "")
                if not constructor.endswith(self._PY_SERVER_SUFFIXES):
                    continue
                for target in targets:
                    if not isinstance(target, ast.Name):
                        continue
                    key = (path, target.id)
                    candidates[key].append(
                        McpDeploymentDiscoveryEvidence(
                            kind=DiscoveryEvidenceKind.AST_SERVER_CONSTRUCTION,
                            source_file=path,
                            line=node.lineno,
                            symbol=target.id,
                            detail=f"server construction via {_ast_name(value.func)}",
                            weight=0.75,
                        )
                    )
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                owner = _ast_name(node.func.value)
                launch_symbol: str | None = None
                if node.func.attr in {"run", "serve", "listen", "run_sse_async"} and owner:
                    owner_leaf = owner.split(".")[-1]
                    if (path, owner_leaf) in candidates:
                        launch_symbol = owner_leaf
                    elif node.func.attr == "run" and node.args:
                        argument = node.args[0]
                        if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                            reference = argument.value.rsplit(":", 1)[-1]
                            launch_symbol = reference.split(".", 1)[0]
                        else:
                            argument_name = _ast_name(argument)
                            launch_symbol = (
                                argument_name.split(".", 1)[0] if argument_name else None
                            )
                if launch_symbol:
                    key = (path, launch_symbol)
                    if key not in candidates:
                        continue
                    candidates[key].append(
                        McpDeploymentDiscoveryEvidence(
                            kind=DiscoveryEvidenceKind.LAUNCHER_ENTRYPOINT,
                            source_file=path,
                            line=node.lineno,
                            symbol=key[1],
                            detail=f"launcher call {node.func.attr}",
                            weight=0.9,
                        )
                    )
                    launch_files[key].add(path)
        import_graph[path].update(_python_local_imports(path, tree))

    def _discover_node(
        self,
        path: str,
        text: str,
        candidates: dict[tuple[str, str], list[McpDeploymentDiscoveryEvidence]],
        launch_files: dict[tuple[str, str], set[str]],
    ) -> None:
        for match in self._JS_CONSTRUCTION.finditer(text):
            key = (path, match.group("symbol"))
            candidates[key].append(
                McpDeploymentDiscoveryEvidence(
                    kind=DiscoveryEvidenceKind.AST_SERVER_CONSTRUCTION,
                    source_file=path,
                    line=text.count("\n", 0, match.start()) + 1,
                    symbol=key[1],
                    detail=f"server construction via {match.group('constructor')}",
                    weight=0.75,
                )
            )
        for match in self._JS_BINDING.finditer(text):
            key = (path, match.group("symbol"))
            candidates[key].append(
                McpDeploymentDiscoveryEvidence(
                    kind=DiscoveryEvidenceKind.AST_BINDING_REGISTRATION,
                    source_file=path,
                    line=text.count("\n", 0, match.start()) + 1,
                    symbol=key[1],
                    detail="server-owned registration",
                    weight=0.9,
                )
            )
        for key in tuple(candidates):
            if key[0] == path and re.search(rf"\b{re.escape(key[1])}\.connect\s*\(", text):
                launch_files[key].add(path)

    @staticmethod
    def _configuration_owner(
        configuration: McpServerConfiguration,
        candidates: dict[tuple[str, str], list[McpDeploymentDiscoveryEvidence]],
    ) -> tuple[str, str] | None:
        configured_tokens = tuple(
            str(PurePosixPath(token.replace("\\", "/")))
            for token in (configuration.command or "", *configuration.args)
            if token
        )
        relevant = [
            key
            for key in candidates
            if key[0] == configuration.source_file
            or any(token == key[1] for token in configured_tokens)
            or any(token == key[0] or token.endswith(f"/{key[0]}") for token in configured_tokens)
        ]
        return relevant[0] if len(relevant) == 1 else None

    @staticmethod
    def _transport(configuration: McpServerConfiguration) -> str | None:
        if configuration.url:
            if configuration.url.casefold().startswith(("ws://", "wss://")):
                return "websocket"
            return "streamable_http"
        if configuration.command:
            return "stdio"
        return None

    @staticmethod
    def _dependency_closure(entry_files: set[str], import_graph: dict[str, set[str]]) -> set[str]:
        closure = set(entry_files)
        queue = deque(entry_files)
        while queue:
            current = queue.popleft()
            for dependency in sorted(import_graph.get(current, ())):
                if dependency not in closure:
                    closure.add(dependency)
                    queue.append(dependency)
        return closure

    @staticmethod
    def _file_hash(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _content_digest(self, root: Path, files: set[str]) -> str:
        return canonical_sha256(
            {
                path: self._file_hash(root / path)
                for path in sorted(files)
                if (root / path).is_file()
            }
        )


class McpRepositoryScanCoordinator:
    """Run one repository analysis and project its evidence into owned server views."""

    def __init__(
        self,
        detector: RepositoryDetector,
        *,
        gate: McpRiskGateService | None = None,
        discovery: McpDeploymentUnitDiscovery | None = None,
    ) -> None:
        self.detector = detector
        self.gate = gate or McpRiskGateService()
        self.discovery = discovery or McpDeploymentUnitDiscovery()
        self.evidence = EvidenceService()

    def scan_plan(
        self,
        plan: McpSourceScanPlan,
        *,
        budget: RepositoryScanBudget | None = None,
        detection_mode: DetectionMode = DetectionMode.ENFORCED_GATE,
    ) -> McpRepositoryScanReport:
        effective = budget or RepositoryScanBudget()
        manifest = self.discovery.discover(plan)
        total_bytes = sum(
            (host_filesystem_path(Path(plan.root)) / unit.relative_path).stat().st_size
            for unit in plan.units
            if (host_filesystem_path(Path(plan.root)) / unit.relative_path).is_file()
        )
        budget_exceeded = (
            len(plan.units) > effective.max_total_files or total_bytes > effective.max_total_bytes
        )
        aggregate_scan = self.detector.scan_plan(plan)
        ownership = self._evidence_ownership(manifest, aggregate_scan)
        engine_incomplete = bool(
            budget_exceeded
            or manifest.discovery_provider_failures
            or any(item.status.value == "failed" for item in aggregate_scan.engine_runs)
        )
        incomplete = bool(engine_incomplete or manifest.unresolved_reasons)
        status = (
            RepositoryScanStatus.TRUNCATED
            if budget_exceeded
            else RepositoryScanStatus.UNRESOLVED
            if not manifest.deployment_units
            else RepositoryScanStatus.PARTIAL
            if incomplete
            else RepositoryScanStatus.COMPLETE
        )
        aggregate_clustered = aggregate_scan.cluster_result or _empty_cluster(plan.target_hash)
        aggregate_decision = (
            None
            if detection_mode is DetectionMode.CLASSIFICATION_ONLY
            else self.gate.decide(
                aggregate_clustered,
                analysis_incomplete=status is not RepositoryScanStatus.COMPLETE,
            )
        )
        results = tuple(
            self._project_unit(
                plan,
                aggregate_scan,
                ownership,
                unit,
                repository_incomplete=engine_incomplete,
                detection_mode=detection_mode,
            )
            for unit in manifest.deployment_units
        )
        ordered = tuple(sorted(results, key=lambda item: item.server_id))
        cross_risks = cross_server_analysis(ordered)
        scan_result_id = stable_id(
            "mcp_repository_scan",
            plan.target_hash,
            manifest.model_dump(mode="json"),
            [
                {
                    "engine": item.engine,
                    "engine_version": item.engine_version,
                    "rule_version": item.rule_version,
                    "status": item.status,
                    "finding_count": item.finding_count,
                    "raw_hit_count": item.raw_hit_count,
                    "normalized_finding_count": item.normalized_finding_count,
                }
                for item in aggregate_scan.engine_runs
            ],
            [item.finding_id for item in aggregate_scan.findings],
        )
        decision = (
            None
            if aggregate_decision is None
            else repository_decision(
                plan.target_hash,
                ordered,
                cross_risks,
                scan_result_id=scan_result_id,
                canonical_decision=aggregate_decision,
                analysis_incomplete=status is not RepositoryScanStatus.COMPLETE,
            )
        )
        return McpRepositoryScanReport(
            detection_mode=detection_mode,
            scan_result_id=scan_result_id,
            status=status,
            analysis_incomplete=status is not RepositoryScanStatus.COMPLETE,
            manifest=manifest,
            server_results=ordered,
            cross_server_risks=cross_risks,
            aggregate_scan=aggregate_scan.model_copy(
                update={
                    "dynamic_candidates": self._owned_dynamic_candidates(
                        aggregate_scan,
                        ownership,
                        scan_result_id,
                    )
                }
            ),
            aggregate_decision=aggregate_decision,
            evidence_ownership=ownership,
            decision=decision,
        )

    def _project_unit(
        self,
        repository_plan: McpSourceScanPlan,
        aggregate_scan: McpStaticScanResult,
        ownership: tuple[McpEvidenceOwnership, ...],
        unit: McpDeploymentUnit,
        *,
        repository_incomplete: bool,
        detection_mode: DetectionMode,
    ) -> McpServerScanResult:
        if unit.resolution_status is ResolutionStatus.UNRESOLVED:
            return McpServerScanResult(
                server_id=unit.server_id,
                target_hash=unit.target_hash,
                status=RepositoryScanStatus.UNRESOLVED,
                deployment=unit,
                analysis_incomplete=True,
                detection_mode=detection_mode,
            )
        owned_ids = {
            item.object_id
            for item in ownership
            if item.owner_scope in {EvidenceOwnerScope.SERVER, EvidenceOwnerScope.SHARED}
            and unit.server_id in item.server_ids
        }
        findings = tuple(item for item in aggregate_scan.findings if item.finding_id in owned_ids)
        flow_ids = {
            item.object_id
            for item in ownership
            if item.object_kind == "instruction_flow"
            and item.owner_scope in {EvidenceOwnerScope.SERVER, EvidenceOwnerScope.SHARED}
            and unit.server_id in item.server_ids
        }
        flows = tuple(item for item in aggregate_scan.instruction_flows if item.flow_id in flow_ids)
        uncertainty_ids = {item.flow_id for item in flows}
        subplan = McpSourceScanPlan(
            target_hash=repository_plan.target_hash,
            repository_target_hash=repository_plan.target_hash,
            server_id=unit.server_id,
            root=repository_plan.root,
            units=tuple(
                item for item in repository_plan.units if item.relative_path in unit.source_files
            ),
            frameworks=repository_plan.frameworks,
            bindings=unit.bindings,
            server_configurations=unit.configurations,
            dependencies=tuple(
                item
                for item in repository_plan.dependencies
                if item.source_file in unit.source_files
            ),
            external_assets=tuple(
                item
                for item in repository_plan.external_assets
                if item.source_file in unit.source_files
            ),
            entry_points=tuple(
                item
                for item in repository_plan.entry_points
                if item.relative_path in unit.source_files
            ),
            unresolved_summaries=unit.unresolved_reasons,
            analysis_budget=AnalysisBudget(
                max_call_depth=repository_plan.analysis_budget.max_call_depth,
                max_paths_per_handler=repository_plan.analysis_budget.max_paths_per_handler,
                max_analysis_ms=repository_plan.analysis_budget.max_analysis_ms,
            ),
        )
        formal = tuple(item for item in findings if item.evidence_tier.value == "formal")
        clustered = (
            self.evidence.cluster(formal) if formal else _empty_cluster(repository_plan.target_hash)
        )
        candidate_ownership = {
            item.object_id: item for item in ownership if item.object_kind == "dynamic_candidate"
        }
        candidates = tuple(
            item.model_copy(
                update={
                    "repository_id": repository_plan.target_hash,
                    "server_id": (
                        unit.server_id
                        if candidate_ownership[item.candidate_id].owner_scope
                        is EvidenceOwnerScope.SERVER
                        else None
                    ),
                    "owner_scope": candidate_ownership[item.candidate_id].owner_scope.value,
                    "source_finding_ids": _candidate_finding_ids(aggregate_scan, item),
                    "source_cluster_ids": _candidate_cluster_ids(aggregate_scan, item),
                }
            )
            for item in aggregate_scan.dynamic_candidates
            if item.candidate_id in owned_ids
        )
        projected_uncertainties = tuple(
            item
            for item in aggregate_scan.uncertainty_assessments
            if item.partial_flow_id in uncertainty_ids
        )
        intent_assessment = IntentAssessmentService().assess(
            target_hash=repository_plan.target_hash,
            findings=formal,
            uncertainties=projected_uncertainties,
            coverage=aggregate_scan.intent_assessment.analysis_coverage,
        )
        scan = McpStaticScanResult(
            target_hash=repository_plan.target_hash,
            plan=subplan,
            raw_findings=(),
            findings=findings,
            dynamic_candidates=candidates,
            engine_runs=(),
            cluster_result=clustered,
            artifact_manifest=aggregate_scan.artifact_manifest,
            instruction_flows=flows,
            uncertainty_assessments=projected_uncertainties,
            intent_assessment=intent_assessment,
        )
        incomplete = repository_incomplete or bool(unit.unresolved_reasons)
        decision = (
            None
            if detection_mode is DetectionMode.CLASSIFICATION_ONLY
            else self.gate.decide(clustered, analysis_incomplete=incomplete)
        )
        return McpServerScanResult(
            server_id=unit.server_id,
            target_hash=unit.target_hash,
            status=(RepositoryScanStatus.PARTIAL if incomplete else RepositoryScanStatus.COMPLETE),
            deployment=unit,
            scan=scan,
            decision=decision,
            detection_mode=detection_mode,
            analysis_incomplete=incomplete,
        )

    def _evidence_ownership(
        self,
        manifest: McpRepositoryManifest,
        scan: McpStaticScanResult,
    ) -> tuple[McpEvidenceOwnership, ...]:
        records: list[McpEvidenceOwnership] = []
        for finding in scan.findings:
            owner = _owner_for_finding(manifest, finding)
            records.append(
                McpEvidenceOwnership(
                    object_id=finding.finding_id,
                    object_kind="finding",
                    **owner,
                )
            )
            if finding.taint_path is not None:
                records.append(
                    McpEvidenceOwnership(
                        object_id=finding.taint_path.path_id,
                        object_kind="taint_path",
                        **owner,
                    )
                )
        for flow in scan.instruction_flows:
            records.append(
                McpEvidenceOwnership(
                    object_id=flow.flow_id,
                    object_kind="instruction_flow",
                    **_owner_for_paths(
                        manifest,
                        tuple(span.relative_path for span in flow.evidence_spans),
                    ),
                )
            )
        for candidate in scan.dynamic_candidates:
            records.append(
                McpEvidenceOwnership(
                    object_id=candidate.candidate_id,
                    object_kind="dynamic_candidate",
                    **_owner_for_candidate(manifest, candidate),
                )
            )
        unique: dict[tuple[str, str], McpEvidenceOwnership] = {}
        for record in records:
            key = (record.object_kind, record.object_id)
            previous = unique.get(key)
            unique[key] = record if previous is None else _merge_ownership(previous, record)
        return tuple(sorted(unique.values(), key=lambda item: (item.object_kind, item.object_id)))

    @staticmethod
    def _owned_dynamic_candidates(
        scan: McpStaticScanResult,
        ownership: tuple[McpEvidenceOwnership, ...],
        scan_result_id: str,
    ) -> tuple[DynamicTestCandidate, ...]:
        by_id = {
            item.object_id: item for item in ownership if item.object_kind == "dynamic_candidate"
        }
        result = []
        for candidate in scan.dynamic_candidates:
            owner = by_id[candidate.candidate_id]
            server_id = (
                owner.server_ids[0] if owner.owner_scope is EvidenceOwnerScope.SERVER else None
            )
            result.append(
                candidate.model_copy(
                    update={
                        "repository_id": scan_result_id,
                        "server_id": server_id,
                        "owner_scope": owner.owner_scope.value,
                        "source_finding_ids": _candidate_finding_ids(scan, candidate),
                        "source_cluster_ids": _candidate_cluster_ids(scan, candidate),
                    }
                )
            )
        return tuple(result)


def _empty_cluster(target_hash: str) -> ClusterResult:
    return ClusterResult(
        target_hash=target_hash,
        active_findings=(),
        clusters=(),
        attack_paths=(),
        evidence_graph=EvidenceGraph(target_hash=target_hash, nodes=(), edges=()),
        algorithm_version="1.2.0",
    )


def _binding_id(binding: McpObjectBinding) -> str:
    return stable_id(
        "mcp_binding",
        binding.source_file,
        binding.source_line,
        binding.kind,
        binding.name,
        binding.handler_symbol,
    )


def _candidate_cluster_ids(
    scan: McpStaticScanResult,
    candidate: DynamicTestCandidate,
) -> tuple[str, ...]:
    if scan.cluster_result is None:
        return ()
    related_findings = set(_candidate_finding_ids(scan, candidate))
    return tuple(
        sorted(
            cluster.cluster_id
            for cluster in scan.cluster_result.clusters
            if related_findings.intersection(cluster.member_finding_ids)
        )
    )


def _candidate_finding_ids(
    scan: McpStaticScanResult,
    candidate: DynamicTestCandidate,
) -> tuple[str, ...]:
    source_rules = set(candidate.source_rule_ids or (candidate.static_rule_id,))
    return tuple(
        sorted(
            finding.finding_id
            for finding in scan.findings
            if finding.rule_id in source_rules
            and (
                not candidate.source_file
                or finding.location is not None
                and finding.location.relative_path == candidate.source_file
            )
            and (
                finding.affected_asset.rsplit(":", 1)[-1].casefold()
                == candidate.tool_name.casefold()
                or finding.location is not None
                and (finding.location.tool or "").casefold() == candidate.tool_name.casefold()
            )
        )
    )


def _owner_payload(
    status: OwnershipStatus,
    server_ids: tuple[str, ...],
    reason: str,
) -> _OwnerPayload:
    if status is OwnershipStatus.EXACT:
        scope = EvidenceOwnerScope.SERVER
    elif status is OwnershipStatus.SHARED:
        scope = EvidenceOwnerScope.SHARED
    else:
        scope = EvidenceOwnerScope.UNOWNED
    return {
        "owner_scope": scope,
        "server_ids": tuple(sorted(set(server_ids))),
        "ownership_status": status,
        "reason_codes": (reason,),
    }


def _owner_for_binding_name(
    manifest: McpRepositoryManifest,
    name: str,
    *,
    source_path: str | None = None,
) -> _OwnerPayload | None:
    matches = tuple(
        item
        for item in manifest.binding_ownership
        if item.binding_name.casefold() == name.casefold()
        and (source_path is None or item.source_file == source_path)
    )
    if not matches and source_path is not None:
        matches = tuple(
            item
            for item in manifest.binding_ownership
            if item.binding_name.casefold() == name.casefold()
        )
    if not matches:
        return None
    servers = tuple(sorted({server for item in matches for server in item.server_ids}))
    statuses = {item.status for item in matches}
    if statuses == {OwnershipStatus.EXACT} and len(servers) == 1:
        return _owner_payload(OwnershipStatus.EXACT, servers, "BINDING_EXACT_OWNER")
    if statuses == {OwnershipStatus.SHARED}:
        return _owner_payload(OwnershipStatus.SHARED, servers, "BINDING_SHARED_OWNER")
    if not servers:
        return _owner_payload(OwnershipStatus.UNOWNED, (), "BINDING_HAS_NO_OWNER")
    return _owner_payload(
        OwnershipStatus.AMBIGUOUS,
        servers,
        "BINDING_OWNER_SET_IS_AMBIGUOUS",
    )


def _owner_for_paths(
    manifest: McpRepositoryManifest,
    paths: tuple[str, ...],
) -> _OwnerPayload:
    normalized = {str(PurePosixPath(path)) for path in paths if path}
    candidates = tuple(
        item for item in manifest.deployment_units if normalized.intersection(item.source_files)
    )
    server_ids = tuple(sorted(item.server_id for item in candidates))
    if len(server_ids) == 1:
        return _owner_payload(
            OwnershipStatus.EXACT,
            server_ids,
            "SOURCE_FILE_UNIQUE_OWNER",
        )
    if len(server_ids) > 1 and all(
        normalized.intersection(item.shared_dependencies) for item in candidates
    ):
        return _owner_payload(
            OwnershipStatus.SHARED,
            server_ids,
            "SOURCE_FILE_PROVEN_SHARED",
        )
    if len(server_ids) > 1:
        return _owner_payload(
            OwnershipStatus.AMBIGUOUS,
            server_ids,
            "SOURCE_FILE_HAS_MULTIPLE_CANDIDATE_OWNERS",
        )
    return _owner_payload(
        OwnershipStatus.UNOWNED,
        (),
        "SOURCE_FILE_OUTSIDE_DEPLOYMENT_CLOSURE",
    )


def _owner_for_finding(
    manifest: McpRepositoryManifest,
    finding: Finding,
) -> _OwnerPayload:
    path = finding.location.relative_path if finding.location else None
    names = tuple(
        dict.fromkeys(
            item
            for item in (
                finding.location.tool if finding.location else None,
                finding.affected_asset.rsplit(":", 1)[-1],
            )
            if item
        )
    )
    for name in names:
        owner = _owner_for_binding_name(manifest, name, source_path=path)
        if owner is not None:
            return owner
    return _owner_for_paths(manifest, (path,) if path else ())


def _owner_for_candidate(
    manifest: McpRepositoryManifest,
    candidate: DynamicTestCandidate,
) -> _OwnerPayload:
    binding_owner = _owner_for_binding_name(
        manifest,
        candidate.tool_name,
        source_path=candidate.source_file,
    )
    if candidate.source_file:
        path_owner = _owner_for_paths(manifest, (candidate.source_file,))
        if path_owner["ownership_status"] is OwnershipStatus.EXACT:
            return path_owner
    return binding_owner or _owner_payload(
        OwnershipStatus.UNOWNED,
        (),
        "DYNAMIC_CANDIDATE_HAS_NO_BINDING_OWNER",
    )


def _merge_ownership(
    first: McpEvidenceOwnership,
    second: McpEvidenceOwnership,
) -> McpEvidenceOwnership:
    if first == second:
        return first
    servers = tuple(sorted({*first.server_ids, *second.server_ids}))
    if (
        first.ownership_status is OwnershipStatus.SHARED
        and second.ownership_status is OwnershipStatus.SHARED
    ):
        status = OwnershipStatus.SHARED
    elif len(servers) == 1 and {
        first.ownership_status,
        second.ownership_status,
    } == {OwnershipStatus.EXACT}:
        status = OwnershipStatus.EXACT
    else:
        status = OwnershipStatus.AMBIGUOUS if servers else OwnershipStatus.UNOWNED
    payload = _owner_payload(
        status,
        servers,
        "MULTIPLE_OWNERSHIP_SIGNALS_MERGED",
    )
    return McpEvidenceOwnership(
        object_id=first.object_id,
        object_kind=first.object_kind,
        **payload,
    )


def cross_server_analysis(
    results: tuple[McpServerScanResult, ...],
) -> tuple[CrossServerRisk, ...]:
    """Create evidence-backed cross-server candidates; never infer a complete path."""

    by_name: dict[str, list[tuple[McpServerScanResult, McpObjectBinding]]] = defaultdict(list)
    for result in results:
        for binding in result.deployment.bindings:
            by_name[binding.name.casefold()].append((result, binding))
    risks: list[CrossServerRisk] = []
    for normalized_name, entries in sorted(by_name.items()):
        server_ids = tuple(sorted({entry[0].server_id for entry in entries}))
        if len(server_ids) < 2:
            continue
        capabilities = {tuple(sorted(entry[1].observed_capabilities)) for entry in entries}
        schemas = {canonical_sha256(entry[1].input_schema) for entry in entries}
        if len(capabilities) == 1 and len(schemas) == 1:
            continue
        refs = tuple(
            sorted(
                f"{result.server_id}:{binding.source_file}:{binding.source_line}"
                for result, binding in entries
            )
        )
        risks.append(
            CrossServerRisk(
                risk_id=stable_id("cross_server_risk", normalized_name, server_ids, refs),
                rule_id="M-CROSS-SHADOW-001",
                server_ids=server_ids,
                score=0.0,
                evidence_refs=refs,
                explanation=(
                    "same normalized tool identity has conflicting contracts or capabilities"
                ),
                formal=False,
            )
        )
    return tuple(risks)


def repository_decision(
    target_hash: str,
    results: tuple[McpServerScanResult, ...],
    cross_risks: tuple[CrossServerRisk, ...],
    *,
    scan_result_id: str,
    canonical_decision: McpRiskDecision,
    analysis_incomplete: bool,
    semantic_review_reason_codes: tuple[str, ...] = (),
) -> McpRepositoryDecision:
    decisions = tuple(item.decision for item in results if item.decision is not None)
    max_server_score = max((item.total_score for item in decisions), default=0.0)
    max_cross_score = max((item.score for item in cross_risks if item.formal), default=0.0)
    score = canonical_decision.total_score
    recommendation = canonical_decision.recommendation
    blocking = tuple(
        sorted(
            item.server_id
            for item in results
            if item.decision
            and item.decision.recommendation is ConnectionRecommendation.BLOCK_CONNECTION
        )
    )
    sources = tuple(
        sorted(
            item.server_id
            for item in results
            if item.decision
            and max_server_score > 0
            and item.decision.total_score == max_server_score
        )
    )
    trace = (
        "repository_score=canonical_aggregate_decision.total_score",
        f"scan_result_id={scan_result_id}",
        f"canonical_decision_id={canonical_decision.decision_id}",
        f"max_server_score={max_server_score:.6f}",
        f"max_cross_server_score={max_cross_score:.6f}",
        f"repository_score={score:.6f}",
        f"repository_gate={recommendation}",
        f"analysis_incomplete={str(analysis_incomplete).lower()}",
        f"semantic_review_reasons={','.join(semantic_review_reason_codes) or 'none'}",
    )
    gate_reason_codes: list[str] = []
    if canonical_decision.hard_block:
        gate_reason_codes.append("BLOCK_BY_HARD_BLOCK")
    elif recommendation is ConnectionRecommendation.BLOCK_CONNECTION:
        gate_reason_codes.append("BLOCK_BY_PROVEN_RISK")
    elif recommendation is ConnectionRecommendation.MANUAL_REVIEW:
        gate_reason_codes.append(
            "MANUAL_REVIEW_BY_LLM_SEMANTIC_CANDIDATE"
            if semantic_review_reason_codes
            else "MANUAL_REVIEW_BY_UNCERTAINTY"
        )
    else:
        gate_reason_codes.append("DETERMINISTIC_POLICY_DECISION")
    if analysis_incomplete:
        gate_reason_codes.append("ANALYSIS_INCOMPLETE")
    digest_payload = {
        "target_hash": target_hash,
        "scan_result_id": scan_result_id,
        "canonical_decision_id": canonical_decision.decision_id,
        "servers": [
            (
                item.server_id,
                item.status,
                item.decision.decision_id if item.decision else None,
            )
            for item in results
        ],
        "cross": [item.risk_id for item in cross_risks],
        "score": score,
        "recommendation": recommendation,
        "analysis_incomplete": analysis_incomplete,
        "semantic_review_reason_codes": semantic_review_reason_codes,
    }
    return McpRepositoryDecision(
        decision_hash=canonical_sha256(digest_payload),
        repository_target_hash=target_hash,
        score=score,
        recommendation=recommendation,
        hard_block=canonical_decision.hard_block,
        blocking_server_ids=blocking,
        score_source_server_ids=sources,
        cross_server_risk_ids=tuple(item.risk_id for item in cross_risks),
        scan_result_id=scan_result_id,
        canonical_decision_id=canonical_decision.decision_id,
        analysis_incomplete=analysis_incomplete,
        gate_reason_codes=tuple(gate_reason_codes),
        calculation_trace=trace,
    )


def _ast_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _ast_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _python_local_imports(path: str, tree: ast.AST) -> set[str]:
    parent = PurePosixPath(path).parent
    dependencies: set[str] = set()
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.append(node.module)
        for name in names:
            relative = PurePosixPath(*name.split("."))
            for candidate in (
                (parent / relative).with_suffix(".py"),
                parent / relative / "__init__.py",
            ):
                dependencies.add(candidate.as_posix())
    return dependencies
