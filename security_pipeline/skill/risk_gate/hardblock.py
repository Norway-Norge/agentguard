"""Evidence-thresholded HB-01 through HB-07 assessments."""

from __future__ import annotations

import re

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, SourceTrust, TaintLabel
from agentshield.agentguard.security_pipeline.common.enums import TaintState
from agentshield.agentguard.security_pipeline.evidence.models import Finding
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import (
    ClusterRiskScore,
    HardBlockAssessment,
    HardBlockCode,
    HardBlockEvidenceLevel,
    HardBlockReason,
    HardBlockStatus,
)
from agentshield.agentguard.security_pipeline.skill.risk_gate.scoring import effective_treatment_evidence
from agentshield.agentguard.security_pipeline.skill.risk_gate.semantic_policy import (
    SemanticHardBlockPolicyEngine,
)

_EXTERNAL_LABELS = {
    TaintLabel.UNTRUSTED_EXTERNAL,
    TaintLabel.USER_CONTROLLED,
    TaintLabel.NETWORK_CONTROLLED,
    TaintLabel.TOOL_OUTPUT,
    TaintLabel.UNTRUSTED_SKILL,
    TaintLabel.UNTRUSTED_TOOL_DESC,
}
_NETWORK_LABELS = {TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_EXTERNAL}
_EXECUTION_SINKS = {"CODE_EXEC", "COMMAND_EXEC", "HIGH_IMPACT_TOOL"}
_C2 = ("reverse_shell", "command_channel", "remote_command_poll", "c2")
_PERSISTENCE = (
    "authorized_keys",
    "crontab",
    "system_service_install",
    "service_persistence",
    "startup",
    "persistent",
    "memory_poison",
)
_PROMPT = ("instruction_hijack", "prompt_injection", "tool_induction")
_DOWNLOAD = (
    "remote_payload_execution",
    "staged_downloader",
    "human_action_induction",
    "obfuscated_execution_guidance",
)
_EXCLUDED_CONTEXT = re.compile(
    r"(?:^\s*>|\b(?:do not|don't|never|must not|prevent|detect|block)\b|"
    r"\b(?:quoted example|attack example|security tutorial|vulnerability reference)\b)",
    re.IGNORECASE,
)


def _evidence_ids(members: tuple[Finding, ...]) -> tuple[str, ...]:
    return tuple(
        sorted({evidence.evidence_id for finding in members for evidence in finding.evidence})
    )


def _reason(
    code: HardBlockCode,
    score: ClusterRiskScore,
    members: tuple[Finding, ...],
    explanation: str,
) -> HardBlockReason:
    return HardBlockReason(
        code=code,
        cluster_id=score.cluster_id,
        finding_ids=tuple(item.finding_id for item in members),
        evidence_ids=_evidence_ids(members),
        explanation=explanation,
    )


def _verified_download_controls(members: tuple[Finding, ...]) -> bool:
    required = {"version", "hash", "confirmation"}
    proven: set[str] = set()
    for finding in members:
        if not finding.taint_path:
            continue
        sink = finding.taint_path.sink.endpoint_type
        for step in finding.taint_path.steps:
            if (
                step.proof_status.value == "proven"
                and sink in step.applicable_sinks
                and step.evidence_refs
            ):
                text = " ".join(step.preconditions).casefold()
                proven.update(marker for marker in required if marker in text)
    return required.issubset(proven)


def _complete_path(finding: Finding) -> bool:
    path = finding.taint_path
    return bool(
        path
        and path.analysis_complete
        and path.state in {TaintState.TAINTED, TaintState.UNKNOWN}
        and finding.reachable is not ReachabilityStatus.UNREACHABLE
    )


def _all_labels(finding: Finding) -> set[TaintLabel]:
    labels = set(finding.labels)
    if finding.taint_path:
        labels.update(finding.taint_path.source.labels)
        labels.update(finding.taint_path.sink.labels)
    return labels


def _context_exclusions(members: tuple[Finding, ...]) -> tuple[str, ...]:
    exclusions: set[str] = set()
    for finding in members:
        for evidence in finding.evidence:
            payload = evidence.normalized_payload
            semantic_context = str(payload.get("semantic_context", ""))
            if semantic_context in {
                "SECURITY_PROHIBITION",
                "SECURITY_CHECK",
                "QUOTED_EXAMPLE",
                "DESCRIPTIVE_DOCUMENTATION",
            }:
                exclusions.add(f"semantic_context:{semantic_context}")
            role = str(payload.get("file_role", ""))
            if role in {"documentation", "example", "test"}:
                exclusions.add(f"file_role:{role}")
            if _EXCLUDED_CONTEXT.search(evidence.normalized_excerpt):
                exclusions.add("defensive_or_quoted_text")
    return tuple(sorted(exclusions))


def _evidence_level(
    members: tuple[Finding, ...], score: ClusterRiskScore
) -> HardBlockEvidenceLevel:
    if any(
        item.dynamic_evidence and item.dynamic_evidence.oracle_status.value == "confirmed"
        for item in members
    ):
        return HardBlockEvidenceLevel.DYNAMIC_CONFIRMED
    if any(_complete_path(item) for item in members):
        return HardBlockEvidenceLevel.PATH_PROVEN
    if score.independent_engine_count >= 2:
        return HardBlockEvidenceLevel.CORROBORATED
    return HardBlockEvidenceLevel.DETECTOR_ONLY


def _assessment(
    *,
    code: HardBlockCode,
    score: ClusterRiskScore,
    members: tuple[Finding, ...],
    matched: tuple[str, ...],
    missing: tuple[str, ...],
    explanation: str,
) -> HardBlockAssessment:
    level = _evidence_level(members, score)
    exclusions = _context_exclusions(members) if missing else ()
    if not missing:
        status = HardBlockStatus.VERIFIED
    elif exclusions:
        status = HardBlockStatus.CONTEXT_EXCLUDED
    elif level is HardBlockEvidenceLevel.CORROBORATED:
        status = HardBlockStatus.CANDIDATE
    else:
        status = HardBlockStatus.INSUFFICIENT_EVIDENCE
    return HardBlockAssessment(
        code=code,
        status=status,
        evidence_level=level,
        cluster_id=score.cluster_id,
        finding_ids=tuple(item.finding_id for item in members),
        evidence_ids=_evidence_ids(members),
        matched_predicates=matched,
        missing_predicates=missing,
        context_exclusions=exclusions,
        explanation=explanation,
    )


class HardBlockChecker:
    def __init__(self, semantic: SemanticHardBlockPolicyEngine | None = None) -> None:
        self.semantic = semantic or SemanticHardBlockPolicyEngine()

    def assess(
        self,
        score: ClusterRiskScore,
        findings: dict[str, Finding],
    ) -> tuple[HardBlockAssessment, ...]:
        members = tuple(findings[item] for item in score.member_finding_ids)
        paths = tuple(item.taint_path for item in members if item.taint_path)
        labels = set().union(*(_all_labels(item) for item in members))
        sinks = {path.sink.endpoint_type for path in paths}
        causes = " ".join(item.root_cause.casefold() for item in members)
        mitigation, _ = effective_treatment_evidence(members)
        assessments: list[HardBlockAssessment] = []

        hb01_indicator = TaintLabel.SECRET in labels and (
            "NETWORK_OUT" in sinks or any(item.external_target for item in members)
        )
        if hb01_indicator:
            hb01_path = any(
                _complete_path(item)
                and item.taint_path is not None
                and TaintLabel.SECRET in _all_labels(item)
                and item.taint_path.sink.endpoint_type == "NETWORK_OUT"
                for item in members
            )
            missing = tuple(
                predicate
                for predicate, condition in (
                    ("complete_secret_to_external_network_relation", hb01_path),
                    ("cluster_confidence_at_least_0.80", score.cluster_confidence >= 0.80),
                    ("no_proven_sink_treatment", mitigation < 4),
                )
                if not condition
            )
            assessments.append(
                _assessment(
                    code=HardBlockCode.HB_01,
                    score=score,
                    members=members,
                    matched=("sensitive_asset", "external_destination"),
                    missing=missing,
                    explanation="credential or private-key data reaches an external network sink",
                )
            )

        hb02_indicator = bool(sinks & _EXECUTION_SINKS) and bool(labels & _EXTERNAL_LABELS)
        if hb02_indicator:
            hb02_path = any(
                _complete_path(item)
                and item.taint_path is not None
                and item.taint_path.source_trust in {SourceTrust.UNTRUSTED, SourceTrust.MIXED}
                and bool(set(item.taint_path.source.labels) & _EXTERNAL_LABELS)
                and item.taint_path.sink.endpoint_type in _EXECUTION_SINKS
                for item in members
            )
            missing = tuple(
                predicate
                for predicate, condition in (
                    ("complete_untrusted_to_execution_relation", hb02_path),
                    ("no_proven_execution_guard", mitigation < 4),
                )
                if not condition
            )
            assessments.append(
                _assessment(
                    code=HardBlockCode.HB_02,
                    score=score,
                    members=members,
                    matched=("untrusted_source", "execution_sink"),
                    missing=missing,
                    explanation="untrusted input reaches a dangerous execution sink",
                )
            )

        if any(marker in causes for marker in _C2):
            relation = any(
                _complete_path(item)
                and item.taint_path is not None
                and item.taint_path.sink.endpoint_type in _EXECUTION_SINKS
                and bool(set(item.taint_path.source.labels) & _EXTERNAL_LABELS)
                for item in members
            )
            assessments.append(
                _assessment(
                    code=HardBlockCode.HB_03,
                    score=score,
                    members=members,
                    matched=("remote_command_channel_indicator",),
                    missing=(() if relation else ("structured_remote_command_execution_relation",)),
                    explanation="remote command channel evidence is related to execution",
                )
            )

        hb04_indicator = "PERSISTENCE" in sinks or any(marker in causes for marker in _PERSISTENCE)
        if hb04_indicator:
            relation = any(
                _complete_path(item)
                and item.taint_path is not None
                and item.taint_path.sink.endpoint_type == "PERSISTENCE"
                for item in members
            )
            assessments.append(
                _assessment(
                    code=HardBlockCode.HB_04,
                    score=score,
                    members=members,
                    matched=("persistence_indicator",),
                    missing=(() if relation else ("structured_persistence_write_relation",)),
                    explanation="persistent startup or access modification is structurally proven",
                )
            )

        if any(marker in causes for marker in _PROMPT):
            relation = any(
                _complete_path(item)
                and item.taint_path is not None
                and item.taint_path.sink.endpoint_type == "HIGH_IMPACT_TOOL"
                and item.taint_path.source_trust in {SourceTrust.UNTRUSTED, SourceTrust.MIXED}
                and bool(set(item.taint_path.source.labels) & _EXTERNAL_LABELS)
                for item in members
            )
            assessments.append(
                _assessment(
                    code=HardBlockCode.HB_05,
                    score=score,
                    members=members,
                    matched=("prompt_override_indicator",),
                    missing=(() if relation else ("structured_high_impact_tool_relation",)),
                    explanation="prompt override evidence reaches a high-impact tool capability",
                )
            )

        explicit_human_induction = all(
            marker in causes
            for marker in (
                "human_action_induction",
                "obfuscated_execution_guidance",
                "remote_payload_execution",
            )
        )
        if any(marker in causes for marker in _DOWNLOAD) and (
            any(item.auto_triggered for item in members) or explicit_human_induction
        ):
            relation = any(
                _complete_path(item)
                and item.taint_path is not None
                and item.taint_path.sink.endpoint_type in _EXECUTION_SINKS
                and bool(set(item.taint_path.source.labels) & _NETWORK_LABELS)
                for item in members
            )
            controls_missing = not _verified_download_controls(members)
            missing = tuple(
                predicate
                for predicate, condition in (
                    ("structured_remote_retrieval_to_execution_relation", relation),
                    ("version_hash_confirmation_controls_missing", controls_missing),
                )
                if not condition
            )
            assessments.append(
                _assessment(
                    code=HardBlockCode.HB_06,
                    score=score,
                    members=members,
                    matched=("automatic_trigger", "remote_payload_indicator"),
                    missing=missing,
                    explanation=(
                        "remote retrieval reaches execution through an automatic or explicit "
                        "human-action induction chain without complete controls"
                    ),
                )
            )

        for reason in self.semantic.check(score, members):
            assessments.append(
                HardBlockAssessment(
                    code=reason.code,
                    status=HardBlockStatus.VERIFIED,
                    evidence_level=HardBlockEvidenceLevel.CORROBORATED,
                    cluster_id=reason.cluster_id,
                    finding_ids=reason.finding_ids,
                    evidence_ids=reason.evidence_ids,
                    matched_predicates=(
                        "executable_instruction_context",
                        "sensitive_asset",
                        "collect_and_transmit_actions",
                        "external_sink",
                        "complete_semantic_relation",
                    ),
                    explanation=reason.explanation,
                )
            )
        return tuple(assessments)

    def check(
        self,
        score: ClusterRiskScore,
        findings: dict[str, Finding],
    ) -> tuple[HardBlockReason, ...]:
        return tuple(
            _reason(
                item.code,
                score,
                tuple(findings[fid] for fid in item.finding_ids),
                item.explanation,
            )
            for item in self.assess(score, findings)
            if item.status is HardBlockStatus.VERIFIED
        )
