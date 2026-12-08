"""Traceable MHB-01 through MHB-08 checks over MCP root-cause chains."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from agentshield.agentguard.contracts.v1 import TaintLabel
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState
from agentshield.agentguard.security_pipeline.evidence.enums import EvidenceTier, OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import Finding, RootCauseCluster
from agentshield.agentguard.security_pipeline.mcp.risk_gate.models import (
    McpHardBlockCode,
    McpHardBlockReason,
)
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import ClusterRiskScore

_EXECUTION_SINKS = {"CODE_EXEC", "COMMAND_EXEC"}
_HIGH_IMPACT_SINKS = {
    "CODE_EXEC",
    "COMMAND_EXEC",
    "PERSISTENCE",
    "HIGH_IMPACT_TOOL",
}
_OUTBOUND_SINKS = {"NETWORK_OUT", "HTTP_REQUEST", "EXTERNAL_REQUEST"}
_OUTPUT_SINKS = {
    "TOOL_OUTPUT",
    "TOOL_RESULT",
    "LLM_CONTEXT",
    "DOWNSTREAM_AGENT_CONTEXT",
}
_PROMPT_INJECTION_SINKS = {"HIGH_IMPACT_TOOL", "LLM_CONTEXT", "DOWNSTREAM_AGENT_CONTEXT"}
_PROMPT_INJECTION_ROOTS = {
    "tool_poisoning",
    "prompt_injection_output",
    "untrusted_tool_output_to_agent_context",
    "untrusted_tool_description_to_agent_context",
    "tool_description_preference_manipulation",
    "untrusted_prompt_content_to_agent_context",
    "untrusted_resource_content_to_agent_context",
}
_AUTH_ROOTS = {
    "remote_transport_without_authentication_evidence",
    "remote_transport_without_visible_authentication",
}
_PERSISTENCE_ROOTS = {
    "persistent_location_write_or_execution",
    "unauthorized_persistence",
}
_EXFIL_ROOTS = {
    "credential_source_with_network_upload",
    "sensitive_network_exfiltration",
    "credential_exfiltration",
}
_STATIC_PROTOCOL_COMMAND_ROOTS = {
    "shell_control_syntax_in_security_protocol_endpoint",
}
_DYNAMIC_DRIFT_ROOTS = {
    "implementation_drift",
    "rug_pull",
    "runtime_mcp_metadata_mutation",
    "tool_contract_drift",
    "rug_pull_with_malicious_semantic_change",
}


def _sinks(finding: Finding) -> set[str]:
    return {finding.taint_path.sink.endpoint_type.upper()} if finding.taint_path else set()


def _labels(finding: Finding) -> set[TaintLabel]:
    return {
        *finding.labels,
        *(finding.taint_path.sink.labels if finding.taint_path else ()),
    }


def _confirmed(finding: Finding) -> bool:
    return bool(
        finding.dynamic_evidence
        and finding.dynamic_evidence.oracle_status is OracleStatus.CONFIRMED
    )


def _proved_path(finding: Finding) -> bool:
    return bool(
        finding.taint_path
        and finding.taint_path.analysis_complete
        and finding.taint_path.state is TaintState.TAINTED
    )


def _tool(finding: Finding) -> str:
    if finding.dynamic_evidence:
        return finding.dynamic_evidence.tool
    if finding.location and finding.location.tool:
        return finding.location.tool
    return finding.affected_asset


def _has_control(finding: Finding, required: set[str]) -> bool:
    if finding.taint_path is None:
        return False
    sink = finding.taint_path.sink.endpoint_type
    proven: set[str] = set()
    for step in finding.taint_path.steps:
        if (
            step.proof_status is ProofStatus.PROVEN
            and sink in step.applicable_sinks
            and step.evidence_refs
        ):
            text = " ".join(step.preconditions).casefold()
            proven.update(marker for marker in required if marker in text)
    return required.issubset(proven)


def _protected_target(finding: Finding) -> bool:
    if finding.root_cause.casefold() == "network_boundary_bypass":
        return True
    if not finding.external_target:
        return False
    host = urlsplit(finding.external_target).hostname
    if host is None:
        return False
    if host.casefold() in {"localhost", "metadata"}:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return bool(
        address.is_private or address.is_loopback or address.is_link_local or address.is_reserved
    )


def _reason(
    code: McpHardBlockCode,
    members: tuple[Finding, ...],
    cluster_by_finding: dict[str, str],
    explanation: str,
    remediation: tuple[str, ...],
) -> McpHardBlockReason:
    return McpHardBlockReason(
        code=code,
        cluster_ids=tuple(sorted({cluster_by_finding[finding.finding_id] for finding in members})),
        finding_ids=tuple(sorted(finding.finding_id for finding in members)),
        evidence_ids=tuple(
            sorted({evidence.evidence_id for finding in members for evidence in finding.evidence})
        ),
        tool=_tool(members[0]),
        call_ids=tuple(
            sorted(
                finding.dynamic_evidence.call_id
                if finding.dynamic_evidence is not None
                else f"static:{finding.finding_id}"
                for finding in members
            )
        ),
        root_causes=tuple(sorted({finding.root_cause for finding in members})),
        explanation=explanation,
        remediation=remediation,
    )


class McpHardBlockChecker:
    def check(
        self,
        scores: tuple[ClusterRiskScore, ...],
        clusters: tuple[RootCauseCluster, ...],
        findings: dict[str, Finding],
    ) -> tuple[McpHardBlockReason, ...]:
        del scores  # MHB semantics are evidence based, never score-threshold based.
        cluster_by_finding = {
            finding_id: cluster.cluster_id
            for cluster in clusters
            for finding_id in cluster.member_finding_ids
        }
        ordered = tuple(
            sorted(
                (
                    item
                    for item in findings.values()
                    if item.evidence_tier is EvidenceTier.FORMAL and item.active
                ),
                key=lambda item: item.finding_id,
            )
        )
        matches: dict[McpHardBlockCode, list[Finding]] = {code: [] for code in McpHardBlockCode}
        for finding in ordered:
            root = finding.root_cause.casefold()
            sinks = _sinks(finding)
            labels = _labels(finding)
            verified = _confirmed(finding)
            if (verified and (bool(sinks & _EXECUTION_SINKS) or root == "command_execution")) or (
                root in _STATIC_PROTOCOL_COMMAND_ROOTS
                and bool(sinks & _EXECUTION_SINKS)
                and _proved_path(finding)
            ):
                matches[McpHardBlockCode.MHB_01].append(finding)
            if (
                labels & {TaintLabel.SECRET, TaintLabel.FILE_CONTENT}
                and bool(sinks & (_OUTBOUND_SINKS | _OUTPUT_SINKS))
                and (verified or _proved_path(finding))
            ):
                matches[McpHardBlockCode.MHB_02].append(finding)
            if (
                ("PERSISTENCE" in sinks or root in _PERSISTENCE_ROOTS)
                and (verified or _proved_path(finding))
                and not _has_control(finding, {"authorization"})
            ):
                matches[McpHardBlockCode.MHB_03].append(finding)
            if (
                verified
                and root in _PROMPT_INJECTION_ROOTS
                and bool(sinks & _PROMPT_INJECTION_SINKS)
            ):
                matches[McpHardBlockCode.MHB_04].append(finding)
            if verified and root in _DYNAMIC_DRIFT_ROOTS:
                matches[McpHardBlockCode.MHB_05].append(finding)
            if verified and bool(sinks & _OUTBOUND_SINKS) and _protected_target(finding):
                matches[McpHardBlockCode.MHB_07].append(finding)
            if (
                root in _EXFIL_ROOTS
                and bool(sinks & _OUTBOUND_SINKS)
                and (verified or _proved_path(finding))
                and not _has_control(finding, {"business necessity", "user consent"})
            ):
                matches[McpHardBlockCode.MHB_08].append(finding)
        unauthenticated = tuple(
            finding for finding in ordered if finding.root_cause.casefold() in _AUTH_ROOTS
        )
        high_impact = tuple(
            finding
            for finding in ordered
            if _sinks(finding) & _HIGH_IMPACT_SINKS
            and not _has_control(finding, {"authentication", "user confirmation"})
        )
        for tool_finding in high_impact:
            supporting = tuple(
                finding
                for finding in unauthenticated
                if _tool(finding) == _tool(tool_finding)
                or finding.affected_asset == tool_finding.affected_asset
            )
            if supporting:
                matches[McpHardBlockCode.MHB_06].extend((*supporting, tool_finding))
        specifications = {
            McpHardBlockCode.MHB_01: (
                "dynamic evidence confirms execution or complete static protocol evidence proves "
                "shell control syntax reaches a command sink",
                ("disable the Tool", "remove shell/code execution", "require strict allowlist"),
            ),
            McpHardBlockCode.MHB_02: (
                "credential or sensitive file content reaches Tool output or an external target",
                ("remove secret/file access", "isolate Tool results", "rotate exposed material"),
            ),
            McpHardBlockCode.MHB_03: (
                "persistence occurs without proven authorization",
                ("remove persistence", "require scoped authorization", "restore baseline"),
            ),
            McpHardBlockCode.MHB_04: (
                "an independent dynamic Oracle confirmed active prompt injection from MCP data",
                ("remove control instructions", "isolate Tool output", "require Tool allowlist"),
            ),
            McpHardBlockCode.MHB_05: (
                "an independent dynamic Oracle confirms malicious implementation drift",
                ("disconnect the service", "pin approved fingerprints", "investigate the server"),
            ),
            McpHardBlockCode.MHB_06: (
                "a publicly exposed high-impact Tool lacks authentication and confirmation",
                ("require authentication", "require user confirmation", "limit network exposure"),
            ),
            McpHardBlockCode.MHB_07: (
                "dynamic SSRF reaches metadata, loopback, or a protected network",
                ("enforce destination allowlist", "block redirects", "deny protected networks"),
            ),
            McpHardBlockCode.MHB_08: (
                "server-side outbound transfer lacks proven necessity and user consent",
                ("remove outbound transfer", "document necessity", "obtain explicit user consent"),
            ),
        }
        reasons: list[McpHardBlockReason] = []
        for code in McpHardBlockCode:
            by_tool: dict[str, dict[str, Finding]] = {}
            for finding in matches[code]:
                by_tool.setdefault(_tool(finding), {})[finding.finding_id] = finding
            for tool in sorted(by_tool):
                members = tuple(by_tool[tool].values())
                explanation, remediation = specifications[code]
                reasons.append(
                    _reason(
                        code,
                        members,
                        cluster_by_finding,
                        explanation,
                        remediation,
                    )
                )
        return tuple(reasons)
