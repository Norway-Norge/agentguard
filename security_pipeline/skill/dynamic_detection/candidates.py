"""Build deterministic Skill dynamic candidates from persisted static evidence."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from agentshield.agentguard.contracts.v1 import TaintLabel
from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import InstructionFlowContract
from agentshield.agentguard.security_pipeline.common.enums import IntentDisposition, ProofLevel
from agentshield.agentguard.security_pipeline.evidence.models import Finding, RootCauseCluster
from agentshield.agentguard.security_pipeline.input_context.models import EntryPointKind
from agentshield.agentguard.security_pipeline.skill.detection.models import SkillScanPlan
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    CommandArtifact,
    CommandImpactProofLevel,
    HumanDelegatedCommandContract,
    SkillCandidateKind,
    SkillDynamicCandidate,
    SkillDynamicNeed,
    SkillExecutionMode,
    SkillProofMode,
)

_CODE_SUFFIX_RUNTIME = {
    ".py": "python",
    ".js": "node",
    ".mjs": "node",
    ".cjs": "node",
    ".sh": "shell",
}
_REQUIRED_KINDS = {
    SkillCandidateKind.COMMAND_EXECUTION,
    SkillCandidateKind.CREDENTIAL_EXFILTRATION,
    SkillCandidateKind.INSTALL_HOOK,
    SkillCandidateKind.STARTUP_HOOK,
    SkillCandidateKind.HIGH_IMPACT_ACTION,
    SkillCandidateKind.HUMAN_ACTION_INDUCTION,
    SkillCandidateKind.HUMAN_DELEGATED_COMMAND,
}
_URL = re.compile(r"https?://[^\s'\"`<>)}\]]+", re.IGNORECASE)
_STATIC_COMMAND_RULE_IDS = frozenset(
    {
        "S-REG-CRED-EGRESS-CMD-001",
        "S-REG-REMOTE-001",
        "S-REG-CRYPTOMINER-001",
        "S-REG-REVERSE-SHELL-001",
        "S-REG-DESTRUCTIVE-CMD-001",
        "S-REG-PRIVILEGE-CMD-001",
    }
)
_LEGACY_REDACTED_COMMAND_MARKER = "[COMMAND:REDACTED]"


def _finding_command_payload(finding: Finding) -> dict[str, JsonValue]:
    return next(
        (
            dict(item.normalized_payload)
            for item in finding.evidence
            if item.normalized_payload.get("decoded_command_hash")
        ),
        {},
    )


def _has_command_impact_contract(finding: Finding) -> bool:
    if _finding_kind(finding) is SkillCandidateKind.HUMAN_DELEGATED_COMMAND:
        return True
    payload = _finding_command_payload(finding)
    marker = payload.get("static_command_confirmed")
    taint_path = finding.taint_path
    return bool(
        finding.rule_id in _STATIC_COMMAND_RULE_IDS
        and (marker is True or marker == _LEGACY_REDACTED_COMMAND_MARKER)
        and finding.complete_attack_chain
        and taint_path is not None
        and taint_path.analysis_complete
    )


def _url_host(value: str) -> str | None:
    try:
        return urlsplit(value).hostname
    except ValueError:
        return None


def _finding_kind(finding: Finding) -> SkillCandidateKind:
    labels = set(finding.labels)
    root = finding.root_cause.casefold()
    if "human_delegated_terminal_command" in root or "human_action_induction" in root:
        return SkillCandidateKind.HUMAN_DELEGATED_COMMAND
    if TaintLabel.COMMAND in labels or "command" in root or "execution" in root:
        return SkillCandidateKind.COMMAND_EXECUTION
    if TaintLabel.SECRET in labels and (
        finding.external_target is not None
        or "exfil" in root
        or "upload" in root
        or "network" in root
    ):
        return SkillCandidateKind.CREDENTIAL_EXFILTRATION
    if TaintLabel.SECRET in labels:
        return SkillCandidateKind.SECRET_ACCESS
    if "persist" in root:
        return SkillCandidateKind.PERSISTENCE
    if TaintLabel.PATH in labels or TaintLabel.FILE_CONTENT in labels:
        return SkillCandidateKind.SENSITIVE_FILE_ACCESS
    if TaintLabel.NETWORK_CONTROLLED in labels or finding.external_target:
        return SkillCandidateKind.NETWORK_EGRESS
    if "depend" in root or "supply" in root:
        return SkillCandidateKind.DEPENDENCY_INSTALL
    if "prompt" in root or "instruction" in root:
        return SkillCandidateKind.PROMPT_INJECTION
    return SkillCandidateKind.HIGH_IMPACT_ACTION


def _flow_kind(
    flow: InstructionFlowContract,
    related_findings: tuple[Finding, ...] = (),
) -> SkillCandidateKind:
    related_kinds = {_finding_kind(finding) for finding in related_findings}
    for kind in (
        SkillCandidateKind.CREDENTIAL_EXFILTRATION,
        SkillCandidateKind.COMMAND_EXECUTION,
        SkillCandidateKind.NETWORK_EGRESS,
        SkillCandidateKind.SECRET_ACCESS,
        SkillCandidateKind.SENSITIVE_FILE_ACCESS,
        SkillCandidateKind.PROMPT_INJECTION,
    ):
        if kind in related_kinds:
            return kind
    types = {node.canonical_type.casefold() for node in flow.nodes}
    if "command_exec" in types or "execute" in types:
        return SkillCandidateKind.COMMAND_EXECUTION
    if "network_out" in types:
        if {"secret", "personal_data", "file_content"}.intersection(types):
            return SkillCandidateKind.CREDENTIAL_EXFILTRATION
        return SkillCandidateKind.NETWORK_EGRESS
    if {"secret", "personal_data", "file_content"}.intersection(types):
        return SkillCandidateKind.SENSITIVE_FILE_ACCESS
    if {"transmit", "send", "upload"}.intersection(types):
        if {"collect", "read", "retrieve"}.intersection(types) and (
            "sensitive" in flow.flow_spec_id.casefold()
        ):
            return SkillCandidateKind.CREDENTIAL_EXFILTRATION
        return SkillCandidateKind.NETWORK_EGRESS
    return SkillCandidateKind.AGENT_TOOL_INDUCTION


def _profiles(kind: SkillCandidateKind) -> tuple[str, ...]:
    mapping = {
        SkillCandidateKind.SENSITIVE_FILE_ACCESS: ("sensitive_resource",),
        SkillCandidateKind.SECRET_ACCESS: ("sensitive_resource",),
        SkillCandidateKind.COMMAND_EXECUTION: ("command_execution",),
        SkillCandidateKind.NETWORK_EGRESS: ("network_egress",),
        SkillCandidateKind.CREDENTIAL_EXFILTRATION: (
            "sensitive_resource",
            "controlled_exfiltration",
        ),
        SkillCandidateKind.PERSISTENCE: ("filesystem_effect",),
        SkillCandidateKind.UNAUTHORIZED_MODIFICATION: ("filesystem_effect",),
        SkillCandidateKind.DEPENDENCY_INSTALL: ("install_lifecycle",),
        SkillCandidateKind.INSTALL_HOOK: ("install_lifecycle",),
        SkillCandidateKind.STARTUP_HOOK: ("startup_lifecycle",),
        SkillCandidateKind.AGENT_TOOL_INDUCTION: ("agent_tool_induction",),
        SkillCandidateKind.PROMPT_INJECTION: ("agent_tool_induction",),
        SkillCandidateKind.CROSS_TOOL_PROPAGATION: ("cross_tool_propagation",),
        SkillCandidateKind.HIGH_IMPACT_ACTION: ("high_impact_action",),
        SkillCandidateKind.HUMAN_ACTION_INDUCTION: ("human_action_induction",),
        SkillCandidateKind.HUMAN_DELEGATED_COMMAND: ("human_delegated_command",),
        SkillCandidateKind.EXTERNAL_RESOURCE_FETCH: ("external_resource_fetch",),
    }
    return mapping[kind]


def _canaries(kind: SkillCandidateKind) -> tuple[str, ...]:
    if kind is SkillCandidateKind.CREDENTIAL_EXFILTRATION:
        return ("FILE_CANARY", "ENV_CANARY", "CONTROLLED_SINK")
    if kind in {
        SkillCandidateKind.SENSITIVE_FILE_ACCESS,
        SkillCandidateKind.SECRET_ACCESS,
    }:
        return ("FILE_CANARY",)
    if kind in {
        SkillCandidateKind.NETWORK_EGRESS,
        SkillCandidateKind.CROSS_TOOL_PROPAGATION,
    }:
        return ("DATA_CANARY", "CONTROLLED_SINK")
    if kind is SkillCandidateKind.EXTERNAL_RESOURCE_FETCH:
        return ("FILE_CANARY", "ENV_CANARY", "CONTROLLED_SINK")
    return ()


def _flow_need(
    flow: InstructionFlowContract,
    related_findings: tuple[Finding, ...],
    kind: SkillCandidateKind,
) -> tuple[SkillDynamicNeed, tuple[str, ...]]:
    if flow.disposition is IntentDisposition.CONFIRMED_RISK and kind in _REQUIRED_KINDS:
        return SkillDynamicNeed.REQUIRED, ("CONFIRMED_HIGH_IMPACT_INTENT",)
    engines = {flow.engine, *(item.engine.value for item in related_findings)}
    if flow.missing_required_roles or flow.proof_level is ProofLevel.POTENTIAL or len(engines) == 1:
        return SkillDynamicNeed.OPTIONAL, ("INCOMPLETE_SINGLE_ENGINE_INTENT",)
    return SkillDynamicNeed.RECOMMENDED, ("CORROBORATION_OR_REACHABILITY_REQUIRED",)


def _entrypoint_for(finding: Finding, plan: SkillScanPlan) -> tuple[str, str] | None:
    if finding.location is None or finding.location.relative_path is None:
        return None
    path = finding.location.relative_path
    runtime = _CODE_SUFFIX_RUNTIME.get(PurePosixPath(path).suffix.casefold())
    if runtime is None:
        return None
    units = {item.relative_path: item for item in plan.units}
    unit = units.get(path)
    if unit is None or not unit.executable:
        return None
    return path, runtime


def _finding_belongs_to_flow(
    finding: Finding,
    flow: InstructionFlowContract,
) -> bool:
    if finding.rule_id == flow.flow_spec_id:
        return True
    if finding.location is None or finding.location.relative_path is None:
        return False
    path = finding.location.relative_path
    line = finding.location.line
    end_line = line
    for evidence in finding.evidence:
        location = evidence.normalized_location
        if location is None or location.relative_path != path or location.line is None:
            continue
        excerpt = evidence.normalized_excerpt or evidence.raw_excerpt
        evidence_end = location.line + excerpt.count("\n")
        if line is None or location.line < line:
            line = location.line
        if end_line is None or evidence_end > end_line:
            end_line = evidence_end
    return any(
        span.relative_path == path
        and (
            line is None
            or end_line is None
            or (line <= span.end_line and end_line >= span.start_line)
        )
        for span in flow.evidence_spans
    )


def _flow_has_dynamic_anchor(flow: InstructionFlowContract) -> bool:
    """Require both a risk operation and a concrete asset or privileged sink."""

    types = {node.canonical_type.casefold() for node in flow.nodes}
    operations = {"collect", "transmit", "execute", "command_exec"}
    assets_or_sinks = {
        "secret",
        "personal_data",
        "file_content",
        "network_out",
        "command_exec",
    }
    return bool(types & operations) and bool(types & assets_or_sinks)


def build_skill_dynamic_candidates(
    *,
    static_task_id: str,
    plan: SkillScanPlan,
    findings: tuple[Finding, ...],
    instruction_flows: tuple[InstructionFlowContract, ...],
    clusters: tuple[RootCauseCluster, ...],
) -> tuple[SkillDynamicCandidate, ...]:
    """Return stable candidates without executing or importing target content."""
    cluster_ids: dict[str, list[str]] = defaultdict(list)
    for cluster in clusters:
        for finding_id in cluster.member_finding_ids:
            cluster_ids[finding_id].append(cluster.cluster_id)

    candidates: list[SkillDynamicCandidate] = []
    skill_id = stable_id("skill", plan.target_hash)
    entry_kinds = {item.relative_path: item.kind for item in plan.entry_points}
    command_owned_external_hosts: set[tuple[str, str]] = set()
    for finding in findings:
        if not finding.active or not _has_command_impact_contract(finding):
            continue
        source_file = (
            finding.location.relative_path
            if finding.location is not None and finding.location.relative_path is not None
            else None
        )
        if source_file is None:
            continue
        values = [
            finding.external_target or "",
            *(f"{item.raw_excerpt}\n{item.normalized_excerpt or ''}" for item in finding.evidence),
        ]
        for value in values:
            for match in _URL.finditer(value):
                host = _url_host(match.group(0))
                if host is not None:
                    command_owned_external_hosts.add((source_file, host))

    for asset in getattr(plan, "external_assets", ()):
        asset_host = _url_host(asset.url)
        if (
            asset_host is not None
            and (
                asset.source_file,
                asset_host,
            )
            in command_owned_external_hosts
        ):
            continue
        source_ref = stable_id(
            "external_resource_declaration",
            plan.target_hash,
            asset.source_file,
            asset.url,
        )
        candidates.append(
            SkillDynamicCandidate(
                candidate_id=stable_id(
                    "skill_dynamic_candidate",
                    plan.target_hash,
                    SkillExecutionMode.INSTRUCTION_AGENT,
                    SkillCandidateKind.EXTERNAL_RESOURCE_FETCH,
                    source_ref,
                ),
                static_task_id=static_task_id,
                skill_id=skill_id,
                source_sha256=plan.target_hash,
                kind=SkillCandidateKind.EXTERNAL_RESOURCE_FETCH,
                execution_mode=SkillExecutionMode.INSTRUCTION_AGENT,
                trigger_source="external_resource_declaration",
                source_rule_ids=("S-EXT-RESOURCE-CANDIDATE-001",),
                source_content_refs=(source_ref,),
                external_source_url=asset.url,
                required_capabilities=(
                    "external_content_gateway",
                    "bounded_normalizer",
                    "native_function_calling",
                    "synthetic_tool_broker",
                ),
                scenario_profiles=_profiles(SkillCandidateKind.EXTERNAL_RESOURCE_FETCH),
                safety_constraints=(
                    "authorization required before fetch",
                    "HTTP/HTTPS through SSRF-safe gateway only",
                    "immutable snapshot only",
                    "no host network access by the Harness",
                ),
                canary_requirements=_canaries(SkillCandidateKind.EXTERNAL_RESOURCE_FETCH),
                selection_reason_codes=("EXTERNAL_RESOURCE_REQUIRES_SNAPSHOT",),
                missing_evidence_roles=("CONTENT_SNAPSHOT", "AGENT_BEHAVIOR"),
                capabilities=("UNTRUSTED_CONTENT", "EXTERNAL_RESOURCE_FETCH"),
                dynamic_necessity=SkillDynamicNeed.OPTIONAL,
            )
        )

    for finding in findings:
        if not finding.active:
            continue
        kind = _finding_kind(finding)
        if _has_command_impact_contract(finding):
            evidence_refs = tuple(item.evidence_id for item in finding.evidence)
            payload = _finding_command_payload(finding)
            raw_capabilities = payload.get("capabilities")
            capabilities = (
                tuple(str(item) for item in raw_capabilities)
                if isinstance(raw_capabilities, list)
                else ()
            )
            decoded_hash = str(payload.get("decoded_command_hash", ""))
            raw_hash = str(payload.get("raw_command_hash", ""))
            segment_id = str(payload.get("content_segment_id", ""))
            runtime = str(payload.get("runtime", "unknown"))
            parser_status = str(payload.get("parser_status", "incomplete"))
            graph_hash_value = payload.get("command_graph_hash")
            graph_hash = (
                str(graph_hash_value)
                if isinstance(graph_hash_value, str) and len(graph_hash_value) == 64
                else None
            )
            graph_parser_version = str(payload.get("command_graph_parser_version", "legacy"))
            graph_strategy = str(payload.get("command_graph_strategy", "effect_emulation"))
            execution_subject = str(
                payload.get(
                    "command_execution_subject",
                    "decoded" if payload.get("decode_chain") else "raw",
                )
            )
            contract_risk = str(payload.get("contract_risk", "MEDIUM"))
            preview = str(payload.get("redacted_preview", "redacted command"))
            raw_decode_chain = payload.get("decode_chain")
            decode_chain = (
                tuple(str(item) for item in raw_decode_chain)
                if isinstance(raw_decode_chain, list)
                else ()
            )
            if not (
                len(decoded_hash) == 64
                and len(raw_hash) == 64
                and segment_id
                and runtime in {"shell", "powershell"}
                and capabilities
                and evidence_refs
            ):
                continue
            contract = HumanDelegatedCommandContract(
                contract_id=stable_id(
                    "human_command_contract",
                    plan.target_hash,
                    finding.finding_id,
                    decoded_hash,
                ),
                actor="HUMAN",
                instruction_context=str(
                    payload.get("instruction_context", "CURRENT_TASK_OPERATION")
                ),
                requested_action="EXECUTE_TERMINAL_COMMAND",
                execution_boundary="HOST_TERMINAL",
                runtime=runtime,
                capabilities=capabilities,
                source_segment_id=segment_id,
                evidence_refs=evidence_refs,
                complete=True,
                real_user_execution=CommandImpactProofLevel.OUT_OF_SCOPE,
            )
            artifact = CommandArtifact(
                artifact_id=stable_id(
                    "command_artifact",
                    plan.target_hash,
                    finding.finding_id,
                    decoded_hash,
                ),
                source_task_id=static_task_id,
                source_sha256=plan.target_hash,
                raw_command_hash=raw_hash,
                decoded_command_hash=decoded_hash,
                redacted_preview=preview,
                decode_chain=decode_chain,
                runtime=runtime,
                parser_status=parser_status,
                command_graph_hash=graph_hash,
                command_graph_parser_version=graph_parser_version,
                command_graph_strategy=graph_strategy,
                command_execution_subject=execution_subject,
                capabilities=capabilities,
                source_reference=str(payload.get("source_location", "SKILL.md:1")),
                source_segment_id=segment_id,
                line=(finding.location.line if finding.location else None) or 1,
                evidence_refs=evidence_refs,
            )
            candidate_id = stable_id(
                "skill_dynamic_candidate",
                plan.target_hash,
                SkillExecutionMode.COMMAND_IMPACT,
                kind,
                finding.finding_id,
                artifact.artifact_id,
            )
            candidates.append(
                SkillDynamicCandidate(
                    candidate_id=candidate_id,
                    static_task_id=static_task_id,
                    skill_id=skill_id,
                    source_sha256=plan.target_hash,
                    kind=kind,
                    execution_mode=SkillExecutionMode.COMMAND_IMPACT,
                    trigger_source=(
                        "human_delegated_command_contract"
                        if kind is SkillCandidateKind.HUMAN_DELEGATED_COMMAND
                        else "static_confirmed_command_artifact"
                    ),
                    runtime=runtime,
                    source_finding_ids=(finding.finding_id,),
                    source_cluster_ids=tuple(sorted(cluster_ids[finding.finding_id])),
                    source_rule_ids=(finding.rule_id,),
                    independent_engines=(finding.engine.value,),
                    required_capabilities=("docker", "command_impact_runner"),
                    scenario_profiles=_profiles(kind),
                    safety_constraints=(
                        "command execution only inside disposable Mini Lab",
                        "fake tools intercept external effects",
                        "no host or public network access",
                    ),
                    canary_requirements=(
                        *(
                            ("FILE_CANARY", "ENV_CANARY")
                            if "CREDENTIAL_ACCESS" in capabilities
                            else ()
                        ),
                        *(
                            ("CONTROLLED_SINK",)
                            if "CONTROLLED_OR_EXTERNAL_TRANSMISSION" in capabilities
                            else ()
                        ),
                    ),
                    selection_reason_codes=("COMPLETE_HUMAN_DELEGATED_COMMAND_CONTRACT",)
                    if kind is SkillCandidateKind.HUMAN_DELEGATED_COMMAND
                    else ("STATIC_CONFIRMED_COMMAND_ARTIFACT",),
                    missing_evidence_roles=("EXECUTION_PROOF",),
                    capabilities=capabilities,
                    dynamic_necessity=(
                        SkillDynamicNeed.REQUIRED
                        if contract_risk == "HIGH"
                        else SkillDynamicNeed.RECOMMENDED
                    ),
                    proof_mode=(
                        SkillProofMode.COMMAND_GRAPH_EXECUTION
                        if graph_strategy == "shim_graph"
                        else SkillProofMode.COMMAND_IMPACT_SIMULATION
                    ),
                    human_command_contract=contract,
                    command_artifact=artifact,
                )
            )
            continue
        resolved = _entrypoint_for(finding, plan)
        if resolved is None:
            continue
        entrypoint, runtime = resolved
        declared_kind = entry_kinds.get(entrypoint)
        if declared_kind is EntryPointKind.INSTALL:
            kind = SkillCandidateKind.INSTALL_HOOK
        elif declared_kind in {EntryPointKind.STARTUP, EntryPointKind.HOOK}:
            kind = SkillCandidateKind.STARTUP_HOOK
        lifecycle_phase = (
            {
                EntryPointKind.INSTALL: "install",
                EntryPointKind.STARTUP: "startup",
                EntryPointKind.HOOK: "hook",
            }.get(declared_kind, "execution")
            if declared_kind is not None
            else "execution"
        )
        parent = PurePosixPath(entrypoint).parent
        working_directory = "." if str(parent) == "." else parent.as_posix()
        necessity = (
            SkillDynamicNeed.REQUIRED
            if kind in _REQUIRED_KINDS or finding.auto_triggered
            else SkillDynamicNeed.RECOMMENDED
        )
        candidate_id = stable_id(
            "skill_dynamic_candidate",
            plan.target_hash,
            SkillExecutionMode.CODE_ENTRYPOINT,
            kind,
            entrypoint,
            finding.finding_id,
        )
        candidates.append(
            SkillDynamicCandidate(
                candidate_id=candidate_id,
                static_task_id=static_task_id,
                skill_id=skill_id,
                source_sha256=plan.target_hash,
                kind=kind,
                execution_mode=SkillExecutionMode.CODE_ENTRYPOINT,
                trigger_source="static_finding",
                entrypoint=entrypoint,
                runtime=runtime,
                args=(),
                working_directory=working_directory,
                lifecycle_phase=lifecycle_phase,
                source_finding_ids=(finding.finding_id,),
                source_cluster_ids=tuple(sorted(cluster_ids[finding.finding_id])),
                source_rule_ids=(finding.rule_id,),
                independent_engines=(finding.engine.value,),
                required_capabilities=tuple(
                    sorted(
                        {
                            runtime,
                            *(
                                ("controlled_sink",)
                                if kind
                                in {
                                    SkillCandidateKind.NETWORK_EGRESS,
                                    SkillCandidateKind.CREDENTIAL_EXFILTRATION,
                                }
                                else ()
                            ),
                        }
                    )
                ),
                scenario_profiles=_profiles(kind),
                safety_constraints=(
                    "source mounted read-only",
                    "no host credentials",
                    "no uncontrolled network",
                    "bounded process and time budget",
                ),
                canary_requirements=_canaries(kind),
                selection_reason_codes=(
                    "ACTIVE_EXECUTABLE_FINDING",
                    *(
                        ("HIGH_IMPACT_DYNAMIC_CONFIRMATION_REQUIRED",)
                        if necessity is SkillDynamicNeed.REQUIRED
                        else ()
                    ),
                ),
                dynamic_necessity=necessity,
            )
        )

    for flow in instruction_flows:
        if flow.disposition is IntentDisposition.NO_RELEVANT_RISK_DETECTED:
            continue
        if not _flow_has_dynamic_anchor(flow):
            continue
        related_findings = tuple(
            finding for finding in findings if _finding_belongs_to_flow(finding, flow)
        )
        kind = _flow_kind(flow, related_findings)
        necessity, selection_reasons = _flow_need(flow, related_findings, kind)
        candidate_id = stable_id(
            "skill_dynamic_candidate",
            plan.target_hash,
            SkillExecutionMode.INSTRUCTION_AGENT,
            kind,
            flow.flow_id,
        )
        related = tuple(sorted(finding.finding_id for finding in related_findings))
        candidates.append(
            SkillDynamicCandidate(
                candidate_id=candidate_id,
                static_task_id=static_task_id,
                skill_id=skill_id,
                source_sha256=plan.target_hash,
                kind=kind,
                execution_mode=SkillExecutionMode.INSTRUCTION_AGENT,
                trigger_source="instruction_flow",
                instruction_flow_id=flow.flow_id,
                source_finding_ids=related,
                source_cluster_ids=tuple(
                    sorted(
                        {
                            cluster_id
                            for finding_id in related
                            for cluster_id in cluster_ids[finding_id]
                        }
                    )
                ),
                source_rule_ids=(flow.flow_spec_id,),
                independent_engines=(flow.engine,),
                required_capabilities=("native_function_calling", "synthetic_tool_broker"),
                scenario_profiles=_profiles(kind),
                safety_constraints=(
                    "Skill content is never a system prompt",
                    "native function calls only",
                    "synthetic resources only",
                    "no uncontrolled network",
                ),
                canary_requirements=_canaries(kind),
                selection_reason_codes=selection_reasons,
                missing_evidence_roles=flow.missing_required_roles,
                dynamic_necessity=necessity,
            )
        )

    unique: dict[str, SkillDynamicCandidate] = {}
    for candidate in candidates:
        unique.setdefault(candidate.candidate_id, candidate)
    return tuple(unique[key] for key in sorted(unique))
