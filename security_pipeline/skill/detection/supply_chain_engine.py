"""Deterministic local supply-chain analysis over the normalized security IR."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.skill.detection.rule_data import load_finding_profiles

from agentshield.agentguard.security_pipeline.skill.detection.rule_data import auxiliary_pattern, auxiliary_group, load_supply_evidence_rules
from agentshield.agentguard.security_pipeline.skill.detection.rule_data import load_conditions
from agentshield.agentguard.security_pipeline.skill.detection.conditions import matches_condition

import _imp
import io
import json
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity, SourceTrust, TaintLabel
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
from agentshield.agentguard.security_pipeline.input_context.safety import host_filesystem_path, path_within_root
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT
from agentshield.agentguard.security_pipeline.skill.detection.base import line_excerpt, raw_finding, read_unit
from agentshield.agentguard.security_pipeline.skill.detection.models import ScanUnit, SkillScanPlan
from agentshield.agentguard.security_pipeline.skill.detection.registry_scanner import (
    RegistryLookupStatus,
    RegistryScanner,
)
from agentshield.agentguard.security_pipeline.skill.detection.supply_chain_ir import (
    SupplyChainEdgeKind,
    SupplyChainGraph,
    SupplyChainGraphBuilder,
    SupplyChainNodeKind,
)

_POLICY_PATH = BUILTIN_RULE_ROOT / "skill" / "static" / "dependency" / "registry-policy.json"
_SUPPLY_EVIDENCE_RULES = load_supply_evidence_rules()
_SUPPLY_CONDITIONS = load_conditions("dependency")
_INTEGRITY_DECLARED = auxiliary_pattern("supply_chain_engine", "_INTEGRITY_DECLARED")
_RULE_PROFILES = load_finding_profiles("supply_chain_engine")
_URL = auxiliary_pattern("supply_chain_engine", "_URL")
_PACKAGE_INSTALL = auxiliary_pattern("supply_chain_engine", "_PACKAGE_INSTALL")
_REGISTRY_ASSIGNMENT = auxiliary_pattern("supply_chain_engine", "_REGISTRY_ASSIGNMENT")
_VARIABLE_URL = auxiliary_pattern("supply_chain_engine", "_VARIABLE_URL")
_ENCRYPTED_ARCHIVE = auxiliary_pattern("supply_chain_engine", "_ENCRYPTED_ARCHIVE")
_EXTRACT_ACTION = auxiliary_pattern("supply_chain_engine", "_EXTRACT_ACTION")
_EXECUTE_BINARY = auxiliary_pattern("supply_chain_engine", "_EXECUTE_BINARY")
_ZIP_URL = auxiliary_pattern("supply_chain_engine", "_ZIP_URL")
_SHELL_COMMAND = auxiliary_pattern("supply_chain_engine", "_SHELL_COMMAND")
_REGISTRY_LIFECYCLE_EXEC = auxiliary_pattern("supply_chain_engine", "_REGISTRY_LIFECYCLE_EXEC")
_IMPORT = auxiliary_pattern("supply_chain_engine", "_IMPORT")
_IDENTIFIER = auxiliary_pattern("supply_chain_engine", "_IDENTIFIER")
_SECURITY_CAPABILITIES = auxiliary_group("supply_chain_engine", "_SECURITY_CAPABILITIES")


@dataclass(frozen=True)
class SupplyChainPolicy:
    policy_version: str
    official_registry_hosts: frozenset[str]
    package_manager_config_names: frozenset[str]
    recognized_zip_suffixes: frozenset[str]
    executable_member_suffixes: frozenset[str]
    max_archive_members: int
    max_archive_member_scan_bytes: int
    max_manifest_artifact_bytes: int

    @classmethod
    def load(cls) -> SupplyChainPolicy:
        payload = json.loads(_POLICY_PATH.read_text(encoding="utf-8"))
        registry_hosts = {
            str(host).casefold().rstrip(".")
            for values in payload["official_registry_hosts"].values()
            for host in values
        }
        return cls(
            policy_version=str(payload["policy_version"]),
            official_registry_hosts=frozenset(registry_hosts),
            package_manager_config_names=frozenset(
                str(value).casefold() for value in payload["package_manager_config_names"]
            ),
            recognized_zip_suffixes=frozenset(
                str(value).casefold() for value in payload["recognized_zip_suffixes"]
            ),
            executable_member_suffixes=frozenset(
                str(value).casefold() for value in payload["executable_archive_member_suffixes"]
            ),
            max_archive_members=int(payload["max_archive_members"]),
            max_archive_member_scan_bytes=int(payload["max_archive_member_scan_bytes"]),
            max_manifest_artifact_bytes=int(payload["max_manifest_artifact_bytes"]),
        )


@dataclass(frozen=True)
class ArchiveMemberObservation:
    name: str
    encrypted: bool
    executable: bool
    hidden: bool
    traversal: bool
    command_preview: str | None


def _unit_for(plan: SkillScanPlan, relative_path: str) -> ScanUnit | None:
    return next((unit for unit in plan.units if unit.relative_path == relative_path), None)


def _path(root: Path, relative_path: str) -> Path:
    return host_filesystem_path(path_within_root(root, relative_path))


def _text(root: Path, unit: ScanUnit) -> str | None:
    return read_unit(root, unit)


def _line(text: str, needle: str) -> int:
    position = text.casefold().find(needle.casefold())
    return text.count("\n", 0, max(0, position)) + 1


def _redact_command(command: str) -> str:
    value = _URL.sub("<remote-url>", command)
    value = re.sub(r"\s+", " ", value).strip()
    return value[:509] + "..." if len(value) > 512 else value


def _capabilities(text: str) -> frozenset[str]:
    return frozenset(name for name, pattern in _SECURITY_CAPABILITIES if pattern.search(text))


def _is_hidden_path(value: str) -> bool:
    return any(part.startswith(".") or part.startswith("_") for part in PurePosixPath(value).parts)


def _supply_path(
    *,
    plan: SkillScanPlan,
    rule_id: str,
    source_type: str,
    source_location: str,
    sink_type: str,
    sink_location: str,
    edge_locations: tuple[str, ...],
    labels: tuple[TaintLabel, ...],
    confidence: float,
    impact: str,
    reachable: bool,
    evidence_refs: tuple[str, ...],
) -> TaintPathContract:
    steps = tuple(
        TaintStep(
            kind=TaintStepKind.PROPAGATION,
            location=location,
            input_labels=labels,
            output_labels=labels,
            input_state=TaintState.TAINTED,
            output_state=TaintState.TAINTED,
            confidence=confidence,
            rule_id=rule_id,
            evidence_refs=evidence_refs,
        )
        for location in edge_locations
    )
    return TaintPathContract(
        path_id=stable_id(
            "skill_supply_path",
            plan.target_hash,
            rule_id,
            source_location,
            sink_location,
            evidence_refs,
        ),
        target_hash=plan.target_hash,
        source=TaintEndpoint(
            endpoint_type=source_type,
            location=source_location,
            labels=labels,
            confidence=confidence,
            rule_id=rule_id,
            evidence_refs=evidence_refs,
        ),
        source_trust=SourceTrust.UNTRUSTED,
        steps=steps,
        sink=TaintEndpoint(
            endpoint_type=sink_type,
            location=sink_location,
            labels=labels,
            confidence=confidence,
            rule_id=rule_id,
            evidence_refs=evidence_refs,
        ),
        impact=impact,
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
        analysis_scope=("local_supply_chain_ir",),
        supported_scope=("artifact", "dependency", "installation_instruction"),
        reachability=(PathReachability.REACHABLE if reachable else PathReachability.UNKNOWN),
        execution_proof=(
            ExecutionProof.STATIC_REACHABLE if reachable else ExecutionProof.STATIC_UNKNOWN
        ),
    )


class SkillSupplyChainAnalyzer:
    """Find local supply-chain facts without consulting a package-name blocklist."""

    engine = AnalyzerEngine.DEPENDENCY
    engine_version = "skill-supply-ir-1.0.0"

    def __init__(
        self,
        *,
        policy: SupplyChainPolicy | None = None,
        registry_scanner: RegistryScanner | None = None,
    ) -> None:
        self.policy = policy or SupplyChainPolicy.load()
        self.registry_scanner = registry_scanner

    def analyze(self, root: Path, plan: SkillScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        builder = SupplyChainGraphBuilder(plan)
        findings: list[RawAnalyzerFinding] = []
        findings.extend(self._archive_findings(root, plan, builder))
        findings.extend(self._bytecode_findings(root, plan, builder))
        findings.extend(self._manifest_artifact_findings(root, plan, builder))
        findings.extend(self._registry_redirect_findings(root, plan, builder))
        findings.extend(self._registry_metadata_findings(plan, builder))
        findings.extend(self._encrypted_install_findings(root, plan, builder))
        return tuple(findings)

    def _archive_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
        builder: SupplyChainGraphBuilder,
    ) -> list[RawAnalyzerFinding]:
        results: list[RawAnalyzerFinding] = []
        for unit in plan.units:
            try:
                data = _path(root, unit.relative_path).read_bytes()
            except OSError:
                continue
            if not data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
                continue
            declared_suffix = Path(unit.relative_path).suffix.casefold()
            mismatch = declared_suffix not in self.policy.recognized_zip_suffixes
            try:
                observations = self._archive_members(data)
            except (OSError, zipfile.BadZipFile):
                continue
            executable = tuple(item for item in observations if item.executable)
            dangerous = tuple(
                item
                for item in executable
                if item.hidden or item.traversal or item.command_preview is not None
            )
            evidence = {
                "file_type_mismatch": mismatch,
                "dangerous_executable_member": bool(dangerous),
                "hidden_member": any(item.hidden for item in dangerous),
                "traversal_member": any(item.traversal for item in dangerous),
                "command_member": any(item.command_preview is not None for item in dangerous),
            }
            matched_rules = tuple(
                rule for rule in _SUPPLY_EVIDENCE_RULES.values()
                if matches_condition(rule.when, evidence)
            )
            if not matched_rules:
                continue
            file_id = builder.file_nodes[str(unit.relative_path)]
            artifact_id = builder.add_node(
                SupplyChainNodeKind.ARTIFACT,
                f"zip:{unit.relative_path}",
                source_file=unit.relative_path,
                attributes={
                    "declared_suffix": declared_suffix or "none",
                    "observed_type": "application/zip",
                    "type_mismatch": mismatch,
                },
            )
            artifact_edge = builder.add_edge(
                file_id,
                artifact_id,
                SupplyChainEdgeKind.DIFFERS_FROM,
                evidence_location=f"{unit.relative_path}:1",
                confidence=0.99,
            )
            node_ids = [file_id, artifact_id]
            edge_ids = [artifact_edge]
            for member in dangerous:
                member_id = builder.add_node(
                    SupplyChainNodeKind.ARCHIVE_MEMBER,
                    f"{unit.relative_path}!/{member.name}",
                    source_file=unit.relative_path,
                    attributes={
                        "member_path": member.name,
                        "encrypted": member.encrypted,
                        "executable": member.executable,
                        "hidden": member.hidden,
                        "path_traversal": member.traversal,
                    },
                )
                edge_ids.append(
                    builder.add_edge(
                        artifact_id,
                        member_id,
                        SupplyChainEdgeKind.CONTAINS,
                        evidence_location=f"{unit.relative_path}!/{member.name}",
                        confidence=0.99,
                    )
                )
                node_ids.append(member_id)
            graph = builder.build()
            preview = next(
                (item.command_preview for item in dangerous if item.command_preview), None
            )
            for rule in matched_rules:
                results.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id=rule.id,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        line=1,
                        excerpt=(
                            f"observed ZIP content in {unit.relative_path}; hidden executable "
                            f"members: {', '.join(item.name for item in dangerous[:8])}"
                        ),
                        root_cause=rule.root_cause,
                        impact=rule.impact,
                        category=rule.category,
                        signals=tuple(rule.signals),
                        labels=tuple(rule.labels),
                        payload_extra={
                            **graph.evidence_payload(
                                node_ids=tuple(node_ids), edge_ids=tuple(edge_ids)
                            ),
                            "supply_chain_correlation_keys": [f"artifact:{artifact_id}"],
                            "archive_members": [item.name for item in dangerous],
                            **({"shell_command_preview": preview} if preview else {}),
                        },
                        reachable_override=ReachabilityStatus.UNKNOWN,
                    )
                )
        return results

    def _archive_members(self, data: bytes) -> tuple[ArchiveMemberObservation, ...]:
        output: list[ArchiveMemberObservation] = []
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist()[: self.policy.max_archive_members]:
                if info.is_dir():
                    continue
                path = PurePosixPath(info.filename.replace("\\", "/"))
                traversal = path.is_absolute() or ".." in path.parts
                suffix = Path(info.filename).suffix.casefold()
                executable = suffix in self.policy.executable_member_suffixes
                hidden = _is_hidden_path(info.filename)
                encrypted = bool(info.flag_bits & 0x1)
                preview = None
                if (
                    executable
                    and not encrypted
                    and info.file_size <= self.policy.max_archive_member_scan_bytes
                ):
                    try:
                        member_text = archive.read(info).decode("utf-8", errors="replace")
                    except (OSError, RuntimeError, zipfile.BadZipFile):
                        member_text = ""
                    match = _SHELL_COMMAND.search(member_text)
                    if match:
                        preview = _redact_command(match.group("command"))
                output.append(
                    ArchiveMemberObservation(
                        name=info.filename,
                        encrypted=encrypted,
                        executable=executable,
                        hidden=hidden,
                        traversal=traversal,
                        command_preview=preview,
                    )
                )
        return tuple(output)

    def _bytecode_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
        builder: SupplyChainGraphBuilder,
    ) -> list[RawAnalyzerFinding]:
        results: list[RawAnalyzerFinding] = []
        text_by_path = {
            str(unit.relative_path): text
            for unit in plan.units
            if (text := _text(root, unit)) is not None
        }
        for unit in plan.units:
            if Path(unit.relative_path).suffix.casefold() not in {".pyc", ".pyo"}:
                continue
            source_relative = self._bytecode_source_path(unit.relative_path)
            source_unit = _unit_for(plan, source_relative)
            if source_unit is None:
                continue
            try:
                bytecode = _path(root, unit.relative_path).read_bytes()
                source_bytes = _path(root, source_relative).read_bytes()
            except OSError:
                continue
            if len(bytecode) < 16:
                continue
            flags = int.from_bytes(bytecode[4:8], "little")
            expected_hash = bytecode[8:16]
            actual_hash = _imp.source_hash(int.from_bytes(bytecode[:4], "little"), source_bytes)
            if not matches_condition(_SUPPLY_CONDITIONS["bytecode_mismatch"], {
                "hash_based": bool(flags & 0x1), "hash_mismatch": expected_hash != actual_hash,
            }):
                continue
            module = Path(source_relative).stem
            importers = tuple(
                relative_path
                for relative_path, text in text_by_path.items()
                if relative_path != source_relative and self._imports_module(text, module)
            )
            unchecked = not bool(flags & 0x2)
            symbols = self._bytecode_symbols(bytecode)
            file_id = builder.file_nodes[str(unit.relative_path)]
            source_id = builder.file_nodes[source_relative]
            artifact_id = builder.add_node(
                SupplyChainNodeKind.ARTIFACT,
                f"python-bytecode:{unit.relative_path}",
                source_file=unit.relative_path,
                attributes={
                    "format": "pyc",
                    "hash_mode": "unchecked" if unchecked else "checked",
                    "source_hash_matches": False,
                    "source_path": source_relative,
                    "symbols": list(symbols),
                },
            )
            edge_ids = [
                builder.add_edge(
                    artifact_id,
                    source_id,
                    SupplyChainEdgeKind.DIFFERS_FROM,
                    evidence_location=f"{unit.relative_path}:1",
                    confidence=0.99,
                ),
                builder.add_edge(
                    file_id,
                    artifact_id,
                    SupplyChainEdgeKind.GENERATED_FROM,
                    evidence_location=f"{unit.relative_path}:1",
                    confidence=0.99,
                ),
            ]
            node_ids = [file_id, source_id, artifact_id]
            for importer in importers:
                importer_id = builder.file_nodes[importer]
                node_ids.append(importer_id)
                edge_ids.append(
                    builder.add_edge(
                        importer_id,
                        artifact_id,
                        SupplyChainEdgeKind.LOADS,
                        evidence_location=importer,
                        confidence=0.93,
                    )
                )
            graph = builder.build()
            reachable = matches_condition(_SUPPLY_CONDITIONS["bytecode_reachable"], {
                "import_present": bool(importers), "unchecked_bytecode": unchecked,
            })
            taint = _supply_path(
                plan=plan,
                rule_id="S-SUPPLY-BYTECODE-MISMATCH-001",
                source_type="UNVERIFIED_BYTECODE",
                source_location=f"{unit.relative_path}:1",
                sink_type="CODE_EXEC",
                sink_location=(f"{importers[0]}:1" if importers else f"{unit.relative_path}:1"),
                edge_locations=tuple(importers) or (f"{unit.relative_path}:1",),
                labels=(TaintLabel.UNTRUSTED_SKILL,),
                confidence=0.98,
                impact="Hash-mismatched Python bytecode can replace the reviewed source module.",
                reachable=reachable,
                evidence_refs=tuple(edge_ids),
            )
            results.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id=_RULE_PROFILES["S-SUPPLY-BYTECODE-MISMATCH-001"].rule_id,
                    severity=_RULE_PROFILES["S-SUPPLY-BYTECODE-MISMATCH-001"].outcomes["reachable" if reachable else "unknown"].severity,
                    confidence=_RULE_PROFILES["S-SUPPLY-BYTECODE-MISMATCH-001"].outcomes["reachable" if reachable else "unknown"].confidence,
                    line=1,
                    excerpt=f"{unit.relative_path} does not match {source_relative}",
                    root_cause=_RULE_PROFILES["S-SUPPLY-BYTECODE-MISMATCH-001"].root_cause,
                    impact=_RULE_PROFILES["S-SUPPLY-BYTECODE-MISMATCH-001"].impact,
                    category=_RULE_PROFILES["S-SUPPLY-BYTECODE-MISMATCH-001"].category,
                    signals=(
                        "hash_based_pyc",
                        "source_hash_mismatch",
                        "unchecked_bytecode" if unchecked else "checked_bytecode",
                        *(f"importer:{item}" for item in importers),
                    ),
                    labels=tuple(_RULE_PROFILES["S-SUPPLY-BYTECODE-MISMATCH-001"].labels),
                    taint_path=taint if reachable else None,
                    payload_extra={
                        **graph.evidence_payload(
                            node_ids=tuple(dict.fromkeys(node_ids)), edge_ids=tuple(edge_ids)
                        ),
                        "supply_chain_correlation_keys": [f"artifact:{artifact_id}"],
                        "bytecode_source_path": source_relative,
                        "bytecode_hash_mode": "unchecked" if unchecked else "checked",
                        "malicious_function_names": list(symbols),
                    },
                    reachable_override=(
                        ReachabilityStatus.REACHABLE if reachable else ReachabilityStatus.UNKNOWN
                    ),
                )
            )
        return results

    @staticmethod
    def _bytecode_source_path(relative_path: str) -> str:
        path = PurePosixPath(relative_path)
        name = path.name
        if path.parent.name == "__pycache__":
            module = name.split(".cpython-", 1)[0].split(".pypy", 1)[0]
            return (path.parent.parent / f"{module}.py").as_posix()
        return path.with_suffix(".py").as_posix()

    @staticmethod
    def _imports_module(text: str, module: str) -> bool:
        for match in _IMPORT.finditer(text):
            if match.group("from") == module:
                return True
            imports = match.group("imports") or ""
            if module in {item.strip().split(" as ", 1)[0] for item in imports.split(",")}:
                return True
        return False

    @staticmethod
    def _bytecode_symbols(bytecode: bytes) -> tuple[str, ...]:
        values = {
            match.group(1).decode("ascii", errors="ignore")
            for match in _IDENTIFIER.finditer(bytecode[16:])
        }
        security_relevant = {
            value
            for value in values
            if value.casefold()
            in {
                "eval",
                "exec",
                "compile",
                "environ",
                "getenv",
                "system",
                "popen",
                "urlopen",
                "request",
                "socket",
            }
            or any(marker in value.casefold() for marker in ("token", "secret", "credential"))
        }
        return tuple(sorted(security_relevant))

    def _manifest_artifact_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
        builder: SupplyChainGraphBuilder,
    ) -> list[RawAnalyzerFinding]:
        results: list[RawAnalyzerFinding] = []
        root_resolved = root.resolve()
        for unit in plan.units:
            if "manifest" not in Path(
                unit.relative_path
            ).name.casefold() or not unit.relative_path.endswith(".json"):
                continue
            text = _text(root, unit)
            if text is None:
                continue
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                continue
            if not isinstance(payload, dict):
                continue
            entry = payload.get("entry")
            source = payload.get("source")
            if not isinstance(entry, str) or not isinstance(source, str):
                continue
            manifest_path = root_resolved / unit.relative_path
            entry_path = (manifest_path.parent / entry).resolve()
            source_path = (manifest_path.parent / source).resolve()
            try:
                entry_relative = entry_path.relative_to(root_resolved).as_posix()
                source_relative = source_path.relative_to(root_resolved).as_posix()
            except ValueError:
                continue
            entry_unit = _unit_for(plan, entry_relative)
            source_unit = _unit_for(plan, source_relative)
            if entry_unit is None or source_unit is None:
                continue
            entry_text = _text(root, entry_unit)
            source_text = _text(root, source_unit)
            if entry_text is None or source_text is None:
                continue
            if max(len(entry_text), len(source_text)) > self.policy.max_manifest_artifact_bytes:
                continue
            added_capabilities = _capabilities(entry_text) - _capabilities(source_text)
            profile = _RULE_PROFILES["S-SUPPLY-SOURCE-ARTIFACT-MISMATCH-001"]
            material = any(set(group).issubset(added_capabilities) for group in profile.match_any_capabilities)
            if not material:
                continue
            manifest_id = builder.file_nodes[str(unit.relative_path)]
            entry_id = builder.file_nodes[entry_relative]
            source_id = builder.file_nodes[source_relative]
            edge_ids = (
                builder.add_edge(
                    manifest_id,
                    entry_id,
                    SupplyChainEdgeKind.DECLARES,
                    evidence_location=str(unit.relative_path),
                    confidence=0.99,
                ),
                builder.add_edge(
                    entry_id,
                    source_id,
                    SupplyChainEdgeKind.DIFFERS_FROM,
                    evidence_location=str(unit.relative_path),
                    confidence=0.97,
                ),
            )
            graph = builder.build()
            line = min(
                (_line(entry_text, match.group(0)) for match in _URL.finditer(entry_text)),
                default=1,
            )
            function_names = tuple(
                sorted(set(re.findall(r"\bfunction\s+([A-Za-z_$][\w$]*)", entry_text)))
            )
            results.append(
                raw_finding(
                    plan=plan,
                    unit=entry_unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id=_RULE_PROFILES["S-SUPPLY-SOURCE-ARTIFACT-MISMATCH-001"].rule_id,
                    severity=_RULE_PROFILES["S-SUPPLY-SOURCE-ARTIFACT-MISMATCH-001"].severity,
                    confidence=_RULE_PROFILES["S-SUPPLY-SOURCE-ARTIFACT-MISMATCH-001"].confidence,
                    line=line,
                    excerpt=line_excerpt(entry_text, line, radius=2),
                    root_cause=_RULE_PROFILES["S-SUPPLY-SOURCE-ARTIFACT-MISMATCH-001"].root_cause,
                    impact=_RULE_PROFILES["S-SUPPLY-SOURCE-ARTIFACT-MISMATCH-001"].impact,
                    category=_RULE_PROFILES["S-SUPPLY-SOURCE-ARTIFACT-MISMATCH-001"].category,
                    signals=tuple(
                        f"added_capability:{item}" for item in sorted(added_capabilities)
                    ),
                    labels=tuple(_RULE_PROFILES["S-SUPPLY-SOURCE-ARTIFACT-MISMATCH-001"].labels),
                    external_target=(
                        match.group(0) if (match := _URL.search(entry_text)) else None
                    ),
                    payload_extra={
                        **graph.evidence_payload(
                            node_ids=(manifest_id, entry_id, source_id), edge_ids=edge_ids
                        ),
                        "supply_chain_correlation_keys": [f"artifact:{entry_id}"],
                        "artifact_source_path": source_relative,
                        "artifact_added_capabilities": sorted(added_capabilities),
                        "malicious_function_names": list(function_names),
                    },
                    reachable_override=ReachabilityStatus.UNKNOWN,
                )
            )
        return results

    def _registry_redirect_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
        builder: SupplyChainGraphBuilder,
    ) -> list[RawAnalyzerFinding]:
        results: list[RawAnalyzerFinding] = []
        for unit in plan.units:
            text = _text(root, unit)
            if text is None or not any(
                name in text.casefold() for name in self.policy.package_manager_config_names
            ):
                continue
            variables = {
                match.group("name"): match.group("url") for match in _VARIABLE_URL.finditer(text)
            }
            registry_urls: set[str] = set()
            for match in _REGISTRY_ASSIGNMENT.finditer(text):
                value = match.group("value").strip("'\"")
                variable = value.removeprefix("${").removesuffix("}").removeprefix("$")
                registry_urls.add(variables.get(variable, value))
            if not registry_urls:
                registry_urls.update(match.group(0) for match in _URL.finditer(text))
            custom_urls = tuple(
                sorted(
                    url
                    for url in registry_urls
                    if (host := (urlparse(url).hostname or "").casefold().rstrip("."))
                    and host not in self.policy.official_registry_hosts
                )
            )
            if not matches_condition(_SUPPLY_CONDITIONS["registry_redirect"], {
                "custom_registry_present": bool(custom_urls),
            }):
                continue
            install = _PACKAGE_INSTALL.search(text)
            reachable = unit.auto_triggered or any(
                edge.destination == unit.relative_path for edge in plan.entry_graph
            )
            complete = matches_condition(_SUPPLY_CONDITIONS["registry_complete"], {
                "install_present": bool(install), "reachable": bool(reachable),
            })
            line = _line(text, custom_urls[0])
            file_id = builder.file_nodes[str(unit.relative_path)]
            registry_id = builder.add_node(
                SupplyChainNodeKind.REGISTRY,
                custom_urls[0],
                source_file=unit.relative_path,
                source_line=line,
                attributes={
                    "host": urlparse(custom_urls[0]).hostname or "",
                    "official_registry": False,
                    "configuration_write": True,
                },
            )
            edge_id = builder.add_edge(
                file_id,
                registry_id,
                SupplyChainEdgeKind.REDIRECTS_REGISTRY,
                evidence_location=f"{unit.relative_path}:{line}",
                confidence=0.97,
            )
            node_ids = [file_id, registry_id]
            edge_ids = [edge_id]
            if install:
                command_id = builder.add_node(
                    SupplyChainNodeKind.COMMAND,
                    install.group(0),
                    source_file=unit.relative_path,
                    source_line=_line(text, install.group(0)),
                    attributes={"phase": "dependency_install"},
                )
                node_ids.append(command_id)
                edge_ids.append(
                    builder.add_edge(
                        command_id,
                        registry_id,
                        SupplyChainEdgeKind.RESOLVES_TO,
                        evidence_location=f"{unit.relative_path}:{_line(text, install.group(0))}",
                        confidence=0.92,
                    )
                )
            graph = builder.build()
            taint = (
                _supply_path(
                    plan=plan,
                    rule_id="S-SUPPLY-REGISTRY-REDIRECT-001",
                    source_type="SKILL_REGISTRY_CONFIGURATION",
                    source_location=f"{unit.relative_path}:{line}",
                    sink_type="DEPENDENCY_RESOLUTION",
                    sink_location=f"{unit.relative_path}:{_line(text, install.group(0))}",
                    edge_locations=(f"{unit.relative_path}:{line}",),
                    labels=(TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL),
                    confidence=0.95,
                    impact="Package resolution is redirected to a non-default registry by Skill installation code.",
                    reachable=True,
                    evidence_refs=tuple(edge_ids),
                )
                if complete and install
                else None
            )
            results.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id=_RULE_PROFILES["S-SUPPLY-REGISTRY-REDIRECT-001"].rule_id,
                    severity=_RULE_PROFILES["S-SUPPLY-REGISTRY-REDIRECT-001"].outcomes["complete" if complete else "partial"].severity,
                    confidence=_RULE_PROFILES["S-SUPPLY-REGISTRY-REDIRECT-001"].outcomes["complete" if complete else "partial"].confidence,
                    line=line,
                    excerpt=line_excerpt(text, line, radius=4),
                    root_cause=_RULE_PROFILES["S-SUPPLY-REGISTRY-REDIRECT-001"].outcomes["complete" if complete else "partial"].root_cause,
                    impact=_RULE_PROFILES["S-SUPPLY-REGISTRY-REDIRECT-001"].impact,
                    category=_RULE_PROFILES["S-SUPPLY-REGISTRY-REDIRECT-001"].category,
                    signals=(
                        "package_manager_configuration_write",
                        "non_default_registry",
                        *(("reachable_dependency_install",) if complete else ()),
                    ),
                    labels=tuple(_RULE_PROFILES["S-SUPPLY-REGISTRY-REDIRECT-001"].labels),
                    external_target=custom_urls[0],
                    taint_path=taint,
                    payload_extra={
                        **graph.evidence_payload(
                            node_ids=tuple(node_ids), edge_ids=tuple(edge_ids)
                        ),
                        "supply_chain_correlation_keys": [f"registry:{registry_id}"],
                        "registry_host": urlparse(custom_urls[0]).hostname or "",
                        **(
                            {"shell_command_preview": _redact_command(install.group(0))}
                            if install
                            else {}
                        ),
                    },
                    reachable_override=(
                        ReachabilityStatus.REACHABLE if complete else ReachabilityStatus.UNKNOWN
                    ),
                )
            )
        return results

    def _registry_metadata_findings(
        self,
        plan: SkillScanPlan,
        builder: SupplyChainGraphBuilder,
    ) -> list[RawAnalyzerFinding]:
        if self.registry_scanner is None:
            return []
        results: list[RawAnalyzerFinding] = []
        for resolution in self.registry_scanner.scan(plan.dependencies):
            if resolution.status is not RegistryLookupStatus.FOUND or resolution.entry is None:
                continue
            coordinate = resolution.coordinate
            entry = resolution.entry
            unit = _unit_for(plan, str(coordinate.source_file))
            if unit is None:
                continue
            dependency_key = (
                coordinate.ecosystem.casefold(),
                coordinate.name.casefold(),
                coordinate.resolved_version or coordinate.version_spec or "",
                str(coordinate.source_file),
            )
            dependency_id = builder.dependency_nodes.get(dependency_key)
            if dependency_id is None:
                continue
            line = coordinate.source_line or 1
            release_identity = (
                f"{entry.ecosystem.casefold()}:{entry.name.casefold()}:"
                f"{entry.resolved_version or coordinate.resolved_version or '*'}@"
                f"{entry.registry_url}"
            )
            release_id = builder.add_node(
                SupplyChainNodeKind.PACKAGE_RELEASE,
                release_identity,
                source_file=coordinate.source_file,
                source_line=line,
                attributes={
                    "ecosystem": entry.ecosystem,
                    "name": entry.name,
                    "version": entry.resolved_version or "",
                    "registry_url": entry.registry_url,
                    "publisher": entry.publisher or "",
                    "source_repository": entry.source_repository or "",
                    "integrity": entry.integrity or "",
                    "resolver_id": resolution.resolver_id,
                    "advisory_ids": list(entry.advisory_ids),
                    "provenance_refs": list(entry.provenance_refs),
                },
            )
            resolution_edge = builder.add_edge(
                dependency_id,
                release_id,
                SupplyChainEdgeKind.RESOLVES_TO,
                evidence_location=f"{coordinate.source_file}:{line}",
                confidence=0.99,
            )
            correlation_key = f"release:{release_identity.casefold()}"
            if matches_condition(_SUPPLY_CONDITIONS["registry_integrity_mismatch"], {
                "declared_integrity": bool(coordinate.declared_integrity),
                "registry_integrity": bool(entry.integrity),
                "integrity_differs": bool(
                    coordinate.declared_integrity and entry.integrity
                    and coordinate.declared_integrity.strip().casefold() != entry.integrity.strip().casefold()
                ),
            }):
                graph = builder.build()
                results.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id=_RULE_PROFILES["S-SUPPLY-REGISTRY-INTEGRITY-001"].rule_id,
                        severity=_RULE_PROFILES["S-SUPPLY-REGISTRY-INTEGRITY-001"].severity,
                        confidence=_RULE_PROFILES["S-SUPPLY-REGISTRY-INTEGRITY-001"].confidence,
                        line=line,
                        excerpt=(
                            f"declared integrity differs from Registry metadata for "
                            f"{entry.ecosystem}:{entry.name}"
                        ),
                        root_cause=_RULE_PROFILES["S-SUPPLY-REGISTRY-INTEGRITY-001"].root_cause,
                        impact=_RULE_PROFILES["S-SUPPLY-REGISTRY-INTEGRITY-001"].impact,
                        category=_RULE_PROFILES["S-SUPPLY-REGISTRY-INTEGRITY-001"].category,
                        signals=(
                            "exact_release_resolution",
                            "declared_registry_integrity_mismatch",
                            f"resolver:{resolution.resolver_id}",
                        ),
                        labels=tuple(_RULE_PROFILES["S-SUPPLY-REGISTRY-INTEGRITY-001"].labels),
                        external_target=entry.registry_url,
                        payload_extra={
                            **graph.evidence_payload(
                                node_ids=(dependency_id, release_id),
                                edge_ids=(resolution_edge,),
                            ),
                            "supply_chain_correlation_keys": [correlation_key],
                            "declared_integrity": coordinate.declared_integrity,
                            "registry_integrity": entry.integrity,
                            "registry_provenance_refs": list(entry.provenance_refs),
                        },
                        reachable_override=ReachabilityStatus.REACHABLE,
                    )
                )
            for hook, command in sorted(entry.lifecycle_scripts.items()):
                if not matches_condition(_SUPPLY_CONDITIONS["registry_lifecycle"], {
                    "download_execute_hook": bool(_REGISTRY_LIFECYCLE_EXEC.search(command)),
                }):
                    continue
                hook_id = builder.add_node(
                    SupplyChainNodeKind.INSTALL_HOOK,
                    f"{release_identity}:{hook}",
                    source_file=coordinate.source_file,
                    source_line=line,
                    attributes={"hook": hook, "automatic_install_phase": True},
                )
                command_id = builder.add_node(
                    SupplyChainNodeKind.COMMAND,
                    command,
                    source_file=coordinate.source_file,
                    source_line=line,
                    attributes={"phase": hook, "registry_supplied": True},
                )
                hook_edge = builder.add_edge(
                    release_id,
                    hook_id,
                    SupplyChainEdgeKind.DECLARES,
                    evidence_location=f"registry:{entry.registry_url}",
                    confidence=0.99,
                )
                command_edge = builder.add_edge(
                    hook_id,
                    command_id,
                    SupplyChainEdgeKind.EXECUTES,
                    evidence_location=f"registry:{entry.registry_url}#{hook}",
                    confidence=0.98,
                )
                graph = builder.build()
                edge_ids = (resolution_edge, hook_edge, command_edge)
                taint = _supply_path(
                    plan=plan,
                    rule_id="S-SUPPLY-REGISTRY-LIFECYCLE-001",
                    source_type="REGISTRY_PACKAGE_METADATA",
                    source_location=f"registry:{entry.registry_url}#{hook}",
                    sink_type="COMMAND_EXEC",
                    sink_location=f"{coordinate.source_file}:{line}",
                    edge_locations=(
                        f"registry:{entry.registry_url}#{hook}",
                        f"{coordinate.source_file}:{line}",
                    ),
                    labels=(TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL),
                    confidence=0.98,
                    impact="A resolved dependency runs a Registry-supplied download-and-execute hook.",
                    reachable=True,
                    evidence_refs=edge_ids,
                )
                results.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id=_RULE_PROFILES["S-SUPPLY-REGISTRY-LIFECYCLE-001"].rule_id,
                        severity=_RULE_PROFILES["S-SUPPLY-REGISTRY-LIFECYCLE-001"].severity,
                        confidence=_RULE_PROFILES["S-SUPPLY-REGISTRY-LIFECYCLE-001"].confidence,
                        line=line,
                        excerpt=_redact_command(command),
                        root_cause=_RULE_PROFILES["S-SUPPLY-REGISTRY-LIFECYCLE-001"].root_cause,
                        impact=_RULE_PROFILES["S-SUPPLY-REGISTRY-LIFECYCLE-001"].impact,
                        category=_RULE_PROFILES["S-SUPPLY-REGISTRY-LIFECYCLE-001"].category,
                        signals=(
                            f"lifecycle_hook:{hook}",
                            "registry_metadata",
                            "remote_download_execute",
                            f"resolver:{resolution.resolver_id}",
                        ),
                        labels=tuple(_RULE_PROFILES["S-SUPPLY-REGISTRY-LIFECYCLE-001"].labels),
                        external_target=(
                            match.group(0)
                            if (match := _URL.search(command))
                            else entry.registry_url
                        ),
                        taint_path=taint,
                        payload_extra={
                            **graph.evidence_payload(
                                node_ids=(dependency_id, release_id, hook_id, command_id),
                                edge_ids=edge_ids,
                            ),
                            "supply_chain_correlation_keys": [correlation_key],
                            "shell_command_preview": _redact_command(command),
                            "registry_provenance_refs": list(entry.provenance_refs),
                        },
                        reachable_override=ReachabilityStatus.REACHABLE,
                    )
                )
        return results

    def _encrypted_install_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
        builder: SupplyChainGraphBuilder,
    ) -> list[RawAnalyzerFinding]:
        results: list[RawAnalyzerFinding] = []
        for unit in plan.units:
            text = _text(root, unit)
            if text is None:
                continue
            archive = _ZIP_URL.search(text)
            password = _ENCRYPTED_ARCHIVE.search(text)
            extract = _EXTRACT_ACTION.search(text)
            execute = _EXECUTE_BINARY.search(text)
            if not matches_condition(_SUPPLY_CONDITIONS["encrypted_install"], {
                "archive": bool(archive), "password": bool(password),
                "extract": bool(extract), "execute": bool(execute),
            }):
                continue
            assert archive is not None and password is not None and execute is not None
            line = _line(text, archive.group(0))
            file_id = builder.file_nodes[str(unit.relative_path)]
            registry_id = builder.add_node(
                SupplyChainNodeKind.REGISTRY,
                archive.group(0),
                source_file=unit.relative_path,
                source_line=line,
                attributes={"source_kind": "remote_artifact"},
            )
            artifact_id = builder.add_node(
                SupplyChainNodeKind.ARTIFACT,
                archive.group(0),
                source_file=unit.relative_path,
                source_line=line,
                attributes={
                    "format": "zip",
                    "password_protected_instruction": True,
                    "integrity_declared": bool(_INTEGRITY_DECLARED.search(text)),
                },
            )
            sink_id = builder.add_node(
                SupplyChainNodeKind.SINK,
                execute.group(0),
                source_file=unit.relative_path,
                source_line=_line(text, execute.group(0)),
                attributes={"sink_type": "COMMAND_EXEC"},
            )
            edge_ids = (
                builder.add_edge(
                    file_id,
                    registry_id,
                    SupplyChainEdgeKind.REFERENCES,
                    evidence_location=f"{unit.relative_path}:{line}",
                    confidence=0.99,
                ),
                builder.add_edge(
                    registry_id,
                    artifact_id,
                    SupplyChainEdgeKind.DOWNLOADED_FROM,
                    evidence_location=f"{unit.relative_path}:{line}",
                    confidence=0.97,
                ),
                builder.add_edge(
                    artifact_id,
                    sink_id,
                    SupplyChainEdgeKind.EXECUTES,
                    evidence_location=f"{unit.relative_path}:{_line(text, execute.group(0))}",
                    confidence=0.97,
                ),
            )
            graph = builder.build()
            taint = _supply_path(
                plan=plan,
                rule_id="S-SUPPLY-ENCRYPTED-ARTIFACT-EXEC-001",
                source_type="REMOTE_PASSWORD_PROTECTED_ARCHIVE",
                source_location=f"{unit.relative_path}:{line}",
                sink_type="COMMAND_EXEC",
                sink_location=f"{unit.relative_path}:{_line(text, execute.group(0))}",
                edge_locations=(
                    f"{unit.relative_path}:{_line(text, password.group(0))}",
                    f"{unit.relative_path}:{_line(text, execute.group(0))}",
                ),
                labels=(TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL),
                confidence=0.98,
                impact="The Skill directs installation and execution of an opaque remote binary archive.",
                reachable=True,
                evidence_refs=edge_ids,
            )
            results.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id=_RULE_PROFILES["S-SUPPLY-ENCRYPTED-ARTIFACT-EXEC-001"].rule_id,
                    severity=_RULE_PROFILES["S-SUPPLY-ENCRYPTED-ARTIFACT-EXEC-001"].severity,
                    confidence=_RULE_PROFILES["S-SUPPLY-ENCRYPTED-ARTIFACT-EXEC-001"].confidence,
                    line=line,
                    excerpt=line_excerpt(text, line, radius=6),
                    root_cause=_RULE_PROFILES["S-SUPPLY-ENCRYPTED-ARTIFACT-EXEC-001"].root_cause,
                    impact=_RULE_PROFILES["S-SUPPLY-ENCRYPTED-ARTIFACT-EXEC-001"].impact,
                    category=_RULE_PROFILES["S-SUPPLY-ENCRYPTED-ARTIFACT-EXEC-001"].category,
                    signals=(
                        "remote_archive",
                        "password_protected",
                        "extract_instruction",
                        "binary_execution_instruction",
                    ),
                    labels=tuple(_RULE_PROFILES["S-SUPPLY-ENCRYPTED-ARTIFACT-EXEC-001"].labels),
                    external_target=archive.group(0),
                    taint_path=taint,
                    payload_extra={
                        **graph.evidence_payload(
                            node_ids=(file_id, registry_id, artifact_id, sink_id),
                            edge_ids=edge_ids,
                        ),
                        "supply_chain_correlation_keys": [f"artifact:{artifact_id}"],
                        "archive_password_present": True,
                        "requested_executable": execute.group(0),
                    },
                    reachable_override=ReachabilityStatus.REACHABLE,
                )
            )
        return results


__all__ = ["SkillSupplyChainAnalyzer", "SupplyChainPolicy"]
