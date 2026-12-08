"""Deterministic root-cause keying, de-duplication, and m_j/n_j aggregation."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from agentshield.agentguard.contracts.v1 import ReachabilityStatus
from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind
from agentshield.agentguard.security_pipeline.evidence.models import (
    ClusterKey,
    Finding,
    RootCauseCluster,
    SixDimensionEvidence,
)

DEFAULT_CLUSTER_VERSION = "1.2.0"
DEFAULT_CLUSTER_PARAMETERS: dict[str, JsonValue] = {
    "key_fields": [
        "root_cause",
        "source_location",
        "sink_location",
        "taint_labels",
        "affected_asset",
        "external_target",
    ],
    "fallback_fields": ["tool", "symbol", "location"],
    "llm_required": False,
}

_CAPABILITY_MARKERS = (
    ("command_execution", ("command", "shell", "process", "exec")),
    ("file_system", ("file", "path", "filesystem", "directory")),
    ("network_output", ("network", "http", "ssrf", "socket", "upload", "exfiltrat")),
    ("database", ("sql", "database", "query")),
    ("credential_access", ("credential", "secret", "token", "api_key")),
    ("unsafe_deserialization", ("deserial", "pickle", "yaml.load", "jsonpickle")),
    ("authorization", ("authoriz", "permission", "scope", "privilege")),
    ("tool_metadata", ("metadata", "description", "prompt", "poison")),
    ("persistence", ("persist", "startup", "cron", "runonce")),
)


def _normalize_location(value: str) -> str:
    return re.sub(r"/+", "/", value.replace("\\", "/").strip())


def _normalize_external_target(value: str | None) -> str:
    if not value:
        return ""
    parsed = urlsplit(value)
    if not parsed.scheme or not parsed.hostname:
        return value.strip()
    host = parsed.hostname.rstrip(".").casefold()
    default_port = 443 if parsed.scheme.casefold() == "https" else 80
    try:
        port = parsed.port
    except ValueError:
        return value.strip()
    authority = host if port in {None, default_port} else f"{host}:{port}"
    return urlunsplit(
        (
            parsed.scheme.casefold(),
            authority,
            parsed.path or "/",
            urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True))),
            "",
        )
    )


def _capability_family(finding: Finding) -> str:
    text = " ".join(
        (
            finding.root_cause,
            *(str(label) for label in finding.labels),
        )
    ).casefold()
    for family, markers in _CAPABILITY_MARKERS:
        if any(marker in text for marker in markers):
            return family
    if finding.taint_path is not None:
        sink = finding.taint_path.sink.endpoint_type.strip().casefold()
        if sink:
            return sink
    return re.sub(r"\s+", "_", finding.root_cause.strip().casefold())


def cluster_key_for(finding: Finding) -> ClusterKey:
    source_location = ""
    sink_location = ""
    labels = set(finding.labels)
    fallback = ""
    if finding.taint_path is not None:
        source_location = _normalize_location(finding.taint_path.source.location)
        sink_location = _normalize_location(finding.taint_path.sink.location)
        labels.update(finding.taint_path.source.labels)
        labels.update(finding.taint_path.sink.labels)
    elif finding.location is not None:
        fallback = (
            finding.location.tool
            or finding.location.handler
            or finding.location.symbol
            or finding.location.canonical()
        )
    return ClusterKey(
        root_cause=re.sub(r"\s+", " ", finding.root_cause.strip()).casefold(),
        source_location=source_location,
        sink_location=sink_location,
        taint_labels=tuple(sorted(labels, key=str)),
        affected_asset=_normalize_location(finding.affected_asset),
        external_target=_normalize_external_target(finding.external_target),
        constrained_fallback=fallback,
    )


def _supports_precise_finding(supporting: Finding, precise: Finding) -> bool:
    if supporting.taint_path is not None or precise.taint_path is None:
        return False
    if (
        supporting.root_cause.casefold() != precise.root_cause.casefold()
        and _capability_family(supporting) != _capability_family(precise)
    ) or supporting.affected_asset != precise.affected_asset:
        return False
    supporting_target = _normalize_external_target(supporting.external_target)
    precise_target = _normalize_external_target(precise.external_target)
    if supporting_target and precise_target and supporting_target != precise_target:
        return False
    if (
        supporting.labels
        and precise.labels
        and not set(supporting.labels).intersection(precise.labels)
    ):
        return False
    if supporting.location is None or precise.location is None:
        return False
    same_object = bool(
        supporting.location.tool and supporting.location.tool == precise.location.tool
    )
    same_file_coordinate = bool(
        supporting.location.relative_path
        and supporting.location.relative_path == precise.location.relative_path
        and supporting.location.line == precise.location.line
    )
    return same_object or same_file_coordinate


def _reachable_location(finding: Finding) -> str | None:
    if finding.reachable is not ReachabilityStatus.REACHABLE:
        return None
    if finding.entry_location:
        return _normalize_location(finding.entry_location)
    if finding.location:
        return finding.location.canonical()
    return None


def _proven_mitigations(findings: Iterable[Finding]) -> tuple[str, ...]:
    evidence: set[str] = set()
    treatments = {
        TaintStepKind.GUARD,
        TaintStepKind.VALIDATOR,
        TaintStepKind.SANITIZER,
        TaintStepKind.DECLASSIFIER,
    }
    for finding in findings:
        if finding.taint_path is None:
            continue
        sink_type = finding.taint_path.sink.endpoint_type
        for step in finding.taint_path.steps:
            if (
                step.kind in treatments
                and step.proof_status is ProofStatus.PROVEN
                and sink_type in step.applicable_sinks
                and step.output_state
                in {
                    TaintState.VALIDATED,
                    TaintState.SANITIZED,
                    TaintState.DECLASSIFIED,
                }
            ):
                evidence.update(step.evidence_refs)
    return tuple(sorted(evidence))


def _six_dimensions(findings: tuple[Finding, ...]) -> SixDimensionEvidence:
    impact = {f"{finding.finding_id}:{finding.impact}" for finding in findings if finding.impact}
    exploitability = {
        f"{finding.finding_id}:dynamic_oracle"
        for finding in findings
        if finding.dynamic_evidence and finding.dynamic_evidence.oracle_status.value == "confirmed"
    }
    exploitability.update(
        f"{finding.finding_id}:auto_triggered" for finding in findings if finding.auto_triggered
    )
    reachability = {
        value for finding in findings if (value := _reachable_location(finding)) is not None
    }
    privilege = {
        f"{finding.finding_id}:{item}"
        for finding in findings
        for item in (finding.affected_asset, *finding.required_privilege)
    }
    evidence_quality = {
        f"{evidence.evidence_id}:{finding.engine}"
        for finding in findings
        for evidence in finding.evidence
    }
    evidence_quality.update(
        f"{finding.finding_id}:complete_chain"
        for finding in findings
        if finding.complete_attack_chain
    )
    persistence_markers = ("persist", "backdoor", "startup", "self-propag")
    autonomy = {
        f"{finding.finding_id}:{finding.impact}"
        for finding in findings
        if any(marker in finding.impact.casefold() for marker in persistence_markers)
    }
    return SixDimensionEvidence(
        impact=tuple(sorted(impact)),
        exploitability=tuple(sorted(exploitability)),
        reachability=tuple(sorted(reachability)),
        privilege_asset=tuple(sorted(privilege)),
        evidence_quality=tuple(sorted(evidence_quality)),
        autonomy_persistence=tuple(sorted(autonomy)),
    )


class RootCauseClusterer:
    def __init__(
        self,
        *,
        algorithm_version: str = DEFAULT_CLUSTER_VERSION,
        algorithm_parameters: dict[str, JsonValue] | None = None,
    ) -> None:
        self.algorithm_version = algorithm_version
        self.algorithm_parameters = algorithm_parameters or DEFAULT_CLUSTER_PARAMETERS

    def cluster(self, findings: Iterable[Finding]) -> tuple[RootCauseCluster, ...]:
        active = tuple(
            sorted((item for item in findings if item.active), key=lambda item: item.finding_id)
        )
        if not active:
            return ()
        target_hashes = {item.target_hash for item in active}
        if len(target_hashes) != 1:
            raise ValueError("one clustering run may contain only one target hash")
        groups: dict[str, list[Finding]] = defaultdict(list)
        keys: dict[str, ClusterKey] = {}
        precise = tuple(item for item in active if item.taint_path is not None)
        for finding in active:
            key = cluster_key_for(finding)
            if finding.taint_path is None:
                candidate_keys = {
                    cluster_key_for(candidate).canonical(): cluster_key_for(candidate)
                    for candidate in precise
                    if _supports_precise_finding(finding, candidate)
                }
                if len(candidate_keys) == 1:
                    key = next(iter(candidate_keys.values()))
            canonical = key.canonical()
            keys[canonical] = key
            groups[canonical].append(finding)
        result: list[RootCauseCluster] = []
        for canonical in sorted(groups):
            members = tuple(sorted(groups[canonical], key=lambda item: item.finding_id))
            key = keys[canonical]
            cluster_id = stable_id(
                "cluster",
                members[0].target_hash,
                self.algorithm_version,
                self.algorithm_parameters,
                key.model_dump(mode="json"),
            )
            attack_path_id = stable_id("attack_path", cluster_id)
            reachable_locations = tuple(
                sorted(
                    {
                        value
                        for member in members
                        if (value := _reachable_location(member)) is not None
                    }
                )
            )
            states = tuple(
                sorted(
                    {
                        member.taint_path.state
                        if member.taint_path is not None
                        else TaintState.UNKNOWN
                        for member in members
                    },
                    key=str,
                )
            )
            engines = {member.engine for member in members}
            origins = tuple(sorted({member.origin for member in members}, key=str))
            trace = (
                f"algorithm={self.algorithm_version}",
                f"key={canonical}",
                f"members={','.join(member.finding_id for member in members)}",
                f"m_j={len(engines)} unique engines",
                f"n_j={len(reachable_locations)} unique reachable locations",
                f"max_confidence={max(member.calibrated_confidence for member in members):.6f}",
            )
            result.append(
                RootCauseCluster(
                    cluster_id=cluster_id,
                    target_hash=members[0].target_hash,
                    cluster_key=key,
                    member_finding_ids=tuple(member.finding_id for member in members),
                    max_confidence=max(member.calibrated_confidence for member in members),
                    independent_engine_count=len(engines),
                    reachable_locations=reachable_locations,
                    independent_reachable_count=len(reachable_locations),
                    taint_states=states,
                    proven_mitigation_evidence=_proven_mitigations(members),
                    origins=origins,
                    six_dimension_evidence=_six_dimensions(members),
                    algorithm_version=self.algorithm_version,
                    algorithm_parameters=self.algorithm_parameters,
                    calculation_trace=trace,
                    attack_path_id=attack_path_id,
                )
            )
        return tuple(result)
