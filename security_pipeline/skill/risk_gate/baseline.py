"""在评分之前运行的基线匹配，且无法抑制HB."""

from __future__ import annotations

from datetime import datetime

from agentshield.agentguard.contracts.v1 import Severity, TaintLabel
from agentshield.agentguard.security_pipeline.common.enums import TaintState
from agentshield.agentguard.security_pipeline.evidence.models import Finding
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import BaselineAudit, BaselineEntry

_DANGEROUS_SINKS = {"CODE_EXEC", "COMMAND_EXEC", "PERSISTENCE", "HIGH_IMPACT_TOOL"}
_PERSISTENCE_MARKERS = (
    "persistent",
    "persistence",
    "authorized_keys",
    "crontab",
    "startup",
    "memory_poison",
)
_C2_MARKERS = ("reverse_shell", "command_channel", "c2", "remote_command_poll")
_DOWNLOAD_MARKERS = ("remote_payload_execution", "staged_downloader")
_PROMPT_MARKERS = ("instruction_hijack", "prompt_injection", "tool_induction")


def is_hard_block_candidate(finding: Finding) -> bool:
    path = finding.taint_path
    sink = path.sink.endpoint_type if path else ""
    labels = set(finding.labels)
    if path:
        labels.update(path.sink.labels)
    cause = finding.root_cause.casefold()
    secret_exfiltration = TaintLabel.SECRET in labels and (
        sink == "NETWORK_OUT" or finding.external_target is not None
    )
    dangerous_flow = bool(
        path and path.state in {TaintState.TAINTED, TaintState.UNKNOWN} and sink in _DANGEROUS_SINKS
    )
    return any(
        (
            secret_exfiltration,
            dangerous_flow,
            any(marker in cause for marker in _C2_MARKERS),
            sink == "PERSISTENCE" or any(marker in cause for marker in _PERSISTENCE_MARKERS),
            any(marker in cause for marker in _PROMPT_MARKERS),
            finding.auto_triggered and any(marker in cause for marker in _DOWNLOAD_MARKERS),
        )
    )


def _location_fingerprint(finding: Finding) -> str:
    if finding.location is None:
        return "0" * 64
    return finding.location.canonical()


class BaselineMatcher:
    def apply(
        self,
        findings: tuple[Finding, ...],
        entries: tuple[BaselineEntry, ...],
        *,
        now: datetime,
    ) -> tuple[tuple[Finding, ...], tuple[Finding, ...], tuple[BaselineAudit, ...]]:
        active: list[Finding] = []
        accepted: list[Finding] = []
        audit: list[BaselineAudit] = []
        for finding in findings:
            match = next(
                (
                    entry
                    for entry in entries
                    if entry.target_hash == finding.target_hash
                    and entry.rule_id == finding.rule_id
                    and entry.rule_version == finding.rule_version
                    and entry.finding_fingerprint == finding.finding_id
                    and entry.location_fingerprint == _location_fingerprint(finding)
                    and entry.severity is finding.severity
                    and entry.approved_at <= now < entry.expires_at
                    and (
                        finding.severity not in {Severity.HIGH, Severity.CRITICAL}
                        or entry.code_hash == finding.target_hash
                    )
                ),
                None,
            )
            if match is None:
                active.append(finding)
                audit.append(
                    BaselineAudit(
                        finding_id=finding.finding_id,
                        accepted=False,
                        reason="no exact, current baseline match",
                    )
                )
            elif is_hard_block_candidate(finding):
                active.append(finding)
                audit.append(
                    BaselineAudit(
                        finding_id=finding.finding_id,
                        baseline_id=match.baseline_id,
                        accepted=False,
                        reason="ordinary baseline cannot suppress a Hard Block candidate",
                    )
                )
            else:
                accepted.append(finding)
                audit.append(
                    BaselineAudit(
                        finding_id=finding.finding_id,
                        baseline_id=match.baseline_id,
                        accepted=True,
                        reason="exact baseline fingerprint accepted before scoring",
                    )
                )
        return tuple(active), tuple(accepted), tuple(audit)
