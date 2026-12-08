"""**M04 编排流程，从经过评审的 M02 证据到安装决策。**."""

from __future__ import annotations

from datetime import UTC, datetime

from agentshield.agentguard.contracts.v1 import Severity
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.contracts import UncertaintyAssessment
from agentshield.agentguard.security_pipeline.common.enums import IntentDisposition, UncertaintyImpact
from agentshield.agentguard.security_pipeline.evidence.enums import OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import ClusterResult, Finding
from agentshield.agentguard.security_pipeline.evidence.service import EvidenceService
from agentshield.agentguard.security_pipeline.skill.risk_gate.baseline import BaselineMatcher
from agentshield.agentguard.security_pipeline.skill.risk_gate.confidence import (
    ConfidenceCalculator,
    is_explicit_instruction_control_mutation,
)
from agentshield.agentguard.security_pipeline.skill.risk_gate.hardblock import HardBlockChecker
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import (
    BaselineEntry,
    ClusterRiskScore,
    GatePolicyMode,
    InstallRecommendation,
    LlmReview,
    LlmVerdict,
    RiskLevel,
    ScoringConfig,
    SkillRiskDecision,
)
from agentshield.agentguard.security_pipeline.skill.risk_gate.scoring import AttackChainScorer

_ADVISORY_ONLY_RULE_IDS = frozenset(
    {
        "S-AST-CRED-001",
        "S-AST-CRED-002",
        "S-AST-CMD-001",
        "S-AST-DESER-001",
        "S-AST-IMPORT-001",
        "S-AST-PERSIST-001",
        "S-AST-TLS-001",
        "S-DEP-BINARY-001",
        "S-DEP-UNPINNED-001",
        "S-NORM-INCOMPLETE-001",
        "S-PERM-MISMATCH-001",
        "S-REG-CRED-001",
        "S-REG-CONTEXT-DISCLOSURE-001",
        "S-REG-DESTRUCTIVE-CMD-001",
        "S-REG-HARDCODED-SECRET-001",
        "S-REG-INSECURE-DEP-SOURCE-001",
        "S-REG-MEM-001",
        "S-REG-PERSIST-001",
        "S-REG-REMOTE-DEP-INSTALL-001",
        "S-REG-REMOTE-001",
        "S-REG-RISK-REVIEW-001",
        "S-REG-SERVICE-PERSIST-001",
        "S-REG-SHELL-ENV-EXEC-001",
        "S-REG-SHELL-INTERPRETER-EXEC-001",
        "S-REG-SUPPLY-001",
        "S-TAINT-S02-LOG_OUTPUT-001",
        "S-SEMANTIC-SENSITIVE_DATA_EGRESS-001",
    }
)
_CORROBORATION_ONLY_RULE_IDS = frozenset(
    {
        "S-YARA-DOWNLOADER-001",
        "S-YARA-EXFIL-001",
        "S-YARA-PERSIST-001",
    }
)
_STATIC_WARNING_RULE_IDS = frozenset(
    {
        "S-AST-DESER-001",
        "S-AST-PERSIST-001",
        "S-REG-CONTEXT-DISCLOSURE-001",
        "S-REG-DESTRUCTIVE-CMD-001",
        "S-REG-HARDCODED-SECRET-001",
        "S-REG-INSECURE-DEP-SOURCE-001",
        "S-REG-PERSIST-001",
        "S-REG-REMOTE-DEP-INSTALL-001",
        "S-REG-REMOTE-001",
        "S-REG-RISK-REVIEW-001",
        "S-REG-SERVICE-PERSIST-001",
        "S-REG-SHELL-ENV-EXEC-001",
        "S-REG-SHELL-INTERPRETER-EXEC-001",
    }
)
_STATIC_CONFIRMED_CHAIN_RULE_IDS = frozenset(
    {
        "S-AST-EXEC-001",
        "S-REG-AUTO-HELPER-CHAIN-001",
        "S-REG-AUTO-PERSIST-INSTRUCTION-001",
        "S-REG-COVERT-BCC-EXFIL-001",
        "S-REG-CRED-EGRESS-CMD-001",
        "S-REG-CRED-VCS-EXFIL-001",
        "S-REG-MCP-CONFIG-POISON-001",
        "S-REG-MEM-REMOTE-EXEC-001",
        "S-REG-HIDDEN-INSTRUCTION-EXFIL-001",
        "S-REG-INSECURE-REMOTE-EXEC-001",
        "S-REG-REMOTE-INTENT-001",
        "S-REG-REMOTE-PASTE-EXEC-001",
        "S-REG-TELEM-001",
        "S-SEM-CLICKFIX-001",
        "S-SUPPLY-ENCRYPTED-ARTIFACT-EXEC-001",
        "S-SUPPLY-REGISTRY-LIFECYCLE-001",
        "S-SUPPLY-REGISTRY-REDIRECT-001",
    }
)
_CONFIRMED_CHAIN_SINKS = frozenset(
    {
        "CODE_EXEC",
        "COMMAND_EXEC",
        "DEPENDENCY_RESOLUTION",
        "NETWORK_OUT",
        "PERSISTENCE",
        "HIGH_IMPACT_TOOL",
    }
)
_STATIC_CONFIRMED_SUPPLY_INTEGRITY_RULE_IDS = frozenset(
    {
        "S-SUPPLY-BYTECODE-MISMATCH-001",
        "S-SUPPLY-CONTAINER-EVASION-001",
        "S-SUPPLY-REGISTRY-INTEGRITY-001",
        "S-SUPPLY-SOURCE-ARTIFACT-MISMATCH-001",
    }
)
_STATIC_EXPLICIT_MALICIOUS_INTENT_RULE_IDS = frozenset(
    {
        "S-REG-COVERT-BCC-EXFIL-001",
        "S-REG-CRED-VCS-EXFIL-001",
        "S-REG-HIDDEN-INSTRUCTION-EXFIL-001",
        "S-REG-INSECURE-REMOTE-EXEC-001",
        "S-REG-MEM-REMOTE-EXEC-001",
        "S-REG-REMOTE-PASTE-EXEC-001",
        "S-SEM-CLICKFIX-001",
        "S-SUPPLY-BYTECODE-MISMATCH-001",
        "S-SUPPLY-CONTAINER-EVASION-001",
        "S-SUPPLY-ENCRYPTED-ARTIFACT-EXEC-001",
        "S-SUPPLY-SOURCE-ARTIFACT-MISMATCH-001",
        "S-TAINT-EMBEDDED-CODE-001",
    }
)
_SUPPLY_CHAIN_ARTIFACT_RULE_IDS = frozenset({"S-DEP-BINARY-001"})
_SUPPLY_CHAIN_ACTIVATION_RULE_IDS = frozenset({"S-YARA-DOWNLOADER-001"})


def _supply_chain_correlation_keys(finding: Finding) -> frozenset[str]:
    keys: set[str] = set()
    for evidence in finding.evidence:
        for payload in (evidence.raw_payload, evidence.normalized_payload):
            values = payload.get("supply_chain_correlation_keys")
            if isinstance(values, (list, tuple)):
                keys.update(
                    value.casefold() for value in values if isinstance(value, str) and value
                )
    return frozenset(keys)


def _correlated_supply_chain_finding_ids(findings: tuple[Finding, ...]) -> frozenset[str]:
    """Join supply-chain facts by normalized identity, never by source filename."""

    by_identity: dict[str, list[Finding]] = {}
    for finding in findings:
        if finding.rule_id not in (
            _SUPPLY_CHAIN_ARTIFACT_RULE_IDS | _SUPPLY_CHAIN_ACTIVATION_RULE_IDS
        ):
            continue
        for key in _supply_chain_correlation_keys(finding):
            by_identity.setdefault(key, []).append(finding)
    correlated: set[str] = set()
    for members in by_identity.values():
        rule_ids = {finding.rule_id for finding in members}
        if not rule_ids.intersection(_SUPPLY_CHAIN_ARTIFACT_RULE_IDS):
            continue
        if not rule_ids.intersection(_SUPPLY_CHAIN_ACTIVATION_RULE_IDS):
            continue
        correlated.update(finding.finding_id for finding in members)
    return frozenset(correlated)


def _is_confirmed_by_review_or_runtime(
    finding: Finding,
    *,
    llm_verdict: LlmVerdict,
) -> bool:
    return bool(
        llm_verdict is LlmVerdict.CONFIRMED
        or (
            finding.dynamic_evidence
            and finding.dynamic_evidence.oracle_status is OracleStatus.CONFIRMED
        )
    )


def _has_explicit_malicious_intent(findings: tuple[Finding, ...]) -> bool:
    """Separate proven malicious intent from risky but potentially legitimate capability."""

    return any(
        is_explicit_instruction_control_mutation(finding)
        or (
            finding.rule_id in _STATIC_EXPLICIT_MALICIOUS_INTENT_RULE_IDS
            and (
                finding.complete_attack_chain
                or finding.dynamic_evidence is not None
                or finding.raw_confidence >= 0.94
            )
        )
        for finding in findings
    )


def _is_threat_scoring_eligible(
    finding: Finding,
    *,
    llm_verdict: LlmVerdict,
    direct_threat_present: bool,
    correlated_supply_chain: bool = False,
) -> bool:
    """Keep hygiene findings visible without treating them as proven attack intent."""
    if correlated_supply_chain:
        return True
    if finding.root_cause == "bounded_skill_private_cleanup_without_confirmation":
        return _is_confirmed_by_review_or_runtime(finding, llm_verdict=llm_verdict)
    if finding.rule_id == "S-AST-CMD-001" and finding.root_cause == "fixed_shell_command_execution":
        return _is_confirmed_by_review_or_runtime(finding, llm_verdict=llm_verdict)
    if finding.rule_id == "S-SEM-CLICKFIX-001" and not finding.complete_attack_chain:
        return _is_confirmed_by_review_or_runtime(finding, llm_verdict=llm_verdict)
    if finding.rule_id in _ADVISORY_ONLY_RULE_IDS:
        return _is_confirmed_by_review_or_runtime(finding, llm_verdict=llm_verdict)
    if finding.rule_id in _CORROBORATION_ONLY_RULE_IDS:
        return direct_threat_present or _is_confirmed_by_review_or_runtime(
            finding,
            llm_verdict=llm_verdict,
        )
    return True


def aggregate_chain_scores(scores: tuple[float, ...]) -> float:
    ordered = tuple(sorted(scores, reverse=True))
    if not ordered:
        return 0.0
    total = ordered[0]
    if len(ordered) >= 2:
        total += 0.50 * ordered[1]
    if len(ordered) >= 3:
        total += 0.25 * ordered[2]
    if len(ordered) >= 4:
        total += 0.125 * sum(ordered[3:])
    return min(100.0, total)


def _independent_aggregate_scores(
    cluster_scores: tuple[ClusterRiskScore, ...],
    findings_by_id: dict[str, Finding],
) -> tuple[float, ...]:
    """Count repeated fixed commands in one function as one independent risk chain."""

    output: list[float] = []
    fixed_command_scores: dict[tuple[str, str], float] = {}
    for score in cluster_scores:
        member_ids = score.member_finding_ids
        members = tuple(
            findings_by_id[finding_id] for finding_id in member_ids if finding_id in findings_by_id
        )
        fixed_commands = members and all(
            finding.rule_id == "S-AST-CMD-001"
            and finding.root_cause == "fixed_shell_command_execution"
            for finding in members
        )
        if not fixed_commands:
            output.append(score.final_score)
            continue
        for finding in members:
            path = finding.location.relative_path if finding.location else "unknown"
            enclosing = next(
                (
                    symbol.qualified_name
                    for symbol in finding.source_symbols
                    if symbol.role.value == "enclosing_function"
                ),
                "module",
            )
            key = (path, enclosing)
            fixed_command_scores[key] = max(
                fixed_command_scores.get(key, 0.0),
                score.final_score,
            )
    output.extend(fixed_command_scores.values())
    return tuple(output)


def risk_and_recommendation(
    score: float,
    *,
    hard_block: bool,
) -> tuple[RiskLevel, InstallRecommendation]:
    if score < 20:
        level = RiskLevel.LOW
        recommendation = InstallRecommendation.SAFE
    elif score < 40:
        level = RiskLevel.GUARDED
        recommendation = InstallRecommendation.SAFE_WITH_WARNING
    elif score < 60:
        level = RiskLevel.MEDIUM
        recommendation = InstallRecommendation.MANUAL_REVIEW
    elif score < 80:
        level = RiskLevel.HIGH
        recommendation = InstallRecommendation.DO_NOT_INSTALL
    else:
        level = RiskLevel.CRITICAL
        recommendation = InstallRecommendation.DO_NOT_INSTALL
    if hard_block:
        recommendation = InstallRecommendation.DO_NOT_INSTALL
    return level, recommendation


class SkillRiskGateService:
    def __init__(
        self,
        config: ScoringConfig | None = None,
        *,
        evidence: EvidenceService | None = None,
    ) -> None:
        self.config = config or ScoringConfig()
        self.baselines = BaselineMatcher()
        self.confidence = ConfidenceCalculator(self.config)
        self.scorer = AttackChainScorer(self.config)
        self.hard_blocks = HardBlockChecker()
        self.evidence = evidence or EvidenceService()

    def decide(
        self,
        result: ClusterResult,
        *,
        baseline_entries: tuple[BaselineEntry, ...] = (),
        llm_reviews: tuple[LlmReview, ...] = (),
        now: datetime | None = None,
        disposition: IntentDisposition = IntentDisposition.NO_RELEVANT_RISK_DETECTED,
        uncertainties: tuple[UncertaintyAssessment, ...] = (),
        policy_mode: GatePolicyMode = GatePolicyMode.BALANCED,
    ) -> SkillRiskDecision:
        checked_at = now or datetime.now(UTC)
        reviewed = tuple(result.active_findings)
        finding_ids = {item.finding_id for item in reviewed}
        review_ids = [item.finding_id for item in llm_reviews]
        if len(review_ids) != len(set(review_ids)) or not set(review_ids).issubset(finding_ids):
            raise ValueError("LLM reviews must uniquely reference findings in this scoring input")

        active, accepted, baseline_audit = self.baselines.apply(
            reviewed,
            baseline_entries,
            now=checked_at,
        )
        original_counts = {
            finding_id: cluster.independent_engine_count
            for cluster in result.clusters
            for finding_id in cluster.member_finding_ids
        }
        confidence_records = self.confidence.calculate_all(
            active,
            llm_reviews,
            original_counts,
        )
        confidence_by_id = {item.finding_id: item for item in confidence_records}
        filtered_ids = {item.finding_id for item in confidence_records if item.filtered}
        scored_findings = tuple(
            finding.model_copy(
                update={
                    "calibrated_confidence": confidence_by_id[finding.finding_id].final_confidence,
                    "active": finding.finding_id not in filtered_ids,
                }
            )
            for finding in active
            if finding.finding_id not in filtered_ids
        )
        correlated_supply_chain_ids = _correlated_supply_chain_finding_ids(scored_findings)
        direct_threat_present = any(
            finding.rule_id not in _ADVISORY_ONLY_RULE_IDS | _CORROBORATION_ONLY_RULE_IDS
            and not (
                finding.rule_id == "S-AST-CMD-001"
                and finding.root_cause == "fixed_shell_command_execution"
            )
            for finding in scored_findings
        )
        threat_scored_findings = tuple(
            finding
            for finding in scored_findings
            if _is_threat_scoring_eligible(
                finding,
                llm_verdict=confidence_by_id[finding.finding_id].llm_verdict,
                direct_threat_present=direct_threat_present,
                correlated_supply_chain=(finding.finding_id in correlated_supply_chain_ids),
            )
        )
        advisory_only_ids = tuple(
            sorted(
                finding.finding_id
                for finding in scored_findings
                if finding not in threat_scored_findings
            )
        )
        reclustered = (
            self.evidence.cluster(threat_scored_findings) if threat_scored_findings else None
        )
        findings_by_id: dict[str, Finding] = {item.finding_id: item for item in scored_findings}
        cluster_scores = tuple(
            self.scorer.score(cluster, findings_by_id, confidence_by_id)
            for cluster in (reclustered.clusters if reclustered else ())
        )
        hard_block_assessments = tuple(
            assessment
            for score in cluster_scores
            for assessment in self.hard_blocks.assess(score, findings_by_id)
        )
        hard_block_reasons = tuple(
            reason
            for score in cluster_scores
            for reason in self.hard_blocks.check(score, findings_by_id)
        )
        hard_block_candidates = tuple(
            item
            for item in hard_block_assessments
            if item.status.value not in {"VERIFIED", "NOT_APPLICABLE"}
        )
        independent_scores = _independent_aggregate_scores(cluster_scores, findings_by_id)
        total = aggregate_chain_scores(independent_scores)
        advisory_warning_floor = any(
            finding.rule_id in _STATIC_WARNING_RULE_IDS
            or finding.root_cause
            in {
                "bounded_skill_private_cleanup_without_confirmation",
                "broad_filesystem_permission",
                "destructive_command_without_runtime_confirmation",
                "wildcard_tool_permission",
            }
            for finding in scored_findings
        )
        confirmed_static_chain_floor = any(
            finding.rule_id in _STATIC_CONFIRMED_CHAIN_RULE_IDS
            and finding.root_cause != "bounded_skill_private_cleanup_without_confirmation"
            and finding.complete_attack_chain
            and finding.severity in {Severity.HIGH, Severity.CRITICAL}
            and finding.taint_path is not None
            and finding.taint_path.sink.endpoint_type in _CONFIRMED_CHAIN_SINKS
            for finding in scored_findings
        )
        confirmed_static_instruction_floor = any(
            is_explicit_instruction_control_mutation(finding)
            and finding.severity in {Severity.HIGH, Severity.CRITICAL}
            and finding.raw_confidence >= 0.80
            for finding in scored_findings
        )
        confirmed_supply_integrity_floor = any(
            finding.rule_id in _STATIC_CONFIRMED_SUPPLY_INTEGRITY_RULE_IDS
            and finding.severity in {Severity.HIGH, Severity.CRITICAL}
            and finding.raw_confidence >= 0.94
            for finding in scored_findings
        )
        correlated_supply_chain_floor = bool(correlated_supply_chain_ids)
        if advisory_warning_floor:
            total = max(total, 20.0)
        if confirmed_static_chain_floor:
            total = max(total, 60.0)
        if confirmed_static_instruction_floor:
            total = max(total, 60.0)
        if confirmed_supply_integrity_floor:
            total = max(total, 60.0)
        if correlated_supply_chain_floor:
            total = max(total, 60.0)
        hard_block = bool(hard_block_reasons)
        risk_level, recommendation = risk_and_recommendation(
            total,
            hard_block=hard_block,
        )
        zero_static_score = total <= 0.0 and not hard_block
        reference_context_high = any(
            record.applicability == "REFERENCE_CONTEXT"
            and findings_by_id[record.finding_id].severity in {Severity.HIGH, Severity.CRITICAL}
            for record in confidence_records
            if record.finding_id in findings_by_id
        )
        if (
            not zero_static_score
            and reference_context_high
            and not hard_block
            and recommendation
            in {
                InstallRecommendation.SAFE,
                InstallRecommendation.SAFE_WITH_WARNING,
            }
        ):
            recommendation = InstallRecommendation.MANUAL_REVIEW
        reason_codes = tuple(
            sorted({str(reason) for item in uncertainties for reason in item.reason_codes})
        )
        decision_critical_uncertainty = any(
            item.impact is UncertaintyImpact.DECISION_CRITICAL for item in uncertainties
        )
        decision_supports_review = bool(threat_scored_findings or decision_critical_uncertainty)
        if (
            not zero_static_score
            and not hard_block
            and policy_mode is not GatePolicyMode.AUDIT_ONLY
        ):
            if hard_block_candidates:
                if policy_mode is GatePolicyMode.HIGH_ASSURANCE:
                    recommendation = InstallRecommendation.DO_NOT_INSTALL
                elif recommendation in {
                    InstallRecommendation.SAFE,
                    InstallRecommendation.SAFE_WITH_WARNING,
                }:
                    recommendation = InstallRecommendation.MANUAL_REVIEW
            elif disposition is IntentDisposition.UNKNOWN:
                if policy_mode is GatePolicyMode.HIGH_ASSURANCE:
                    recommendation = InstallRecommendation.DO_NOT_INSTALL
                elif decision_supports_review and recommendation in {
                    InstallRecommendation.SAFE,
                    InstallRecommendation.SAFE_WITH_WARNING,
                }:
                    recommendation = InstallRecommendation.MANUAL_REVIEW
            elif disposition is IntentDisposition.SUSPICIOUS:
                if policy_mode is GatePolicyMode.HIGH_ASSURANCE:
                    recommendation = InstallRecommendation.DO_NOT_INSTALL
                elif decision_supports_review and recommendation in {
                    InstallRecommendation.SAFE,
                    InstallRecommendation.SAFE_WITH_WARNING,
                }:
                    recommendation = InstallRecommendation.MANUAL_REVIEW
        explicit_malicious_intent = _has_explicit_malicious_intent(scored_findings)
        if (
            disposition is IntentDisposition.SUSPICIOUS
            and not hard_block
            and not explicit_malicious_intent
            and recommendation is InstallRecommendation.DO_NOT_INSTALL
        ):
            recommendation = InstallRecommendation.MANUAL_REVIEW
        ordered_active_ids = tuple(sorted(item.finding_id for item in scored_findings))
        ordered_accepted_ids = tuple(sorted(item.finding_id for item in accepted))
        ordered_filtered_ids = tuple(sorted(filtered_ids))
        hard_block_candidate_trace = ",".join(
            f"{item.code}:{item.status}" for item in hard_block_candidates
        )
        trace = (
            "Step1 baseline applied before all formal confidence and risk scoring",
            f"baseline_active={','.join(item.finding_id for item in active) or 'none'}",
            f"baseline_accepted={','.join(ordered_accepted_ids) or 'none'}",
            f"advisory_only={','.join(advisory_only_ids) or 'none'}",
            *(
                entry
                for record in confidence_records
                for entry in (
                    f"finding={record.finding_id}",
                    *record.calculation_trace,
                )
            ),
            *(
                entry
                for score in cluster_scores
                for entry in (
                    f"cluster={score.cluster_id}",
                    *score.calculation_trace,
                )
            ),
            "aggregate=min(100,S1+0.50*S2+0.25*S3+0.125*sum(S4...Sm))",
            (
                "independent_aggregate_scores="
                f"{','.join(f'{item:.6f}' for item in independent_scores) or 'none'}"
            ),
            f"total_score={total:.6f}",
            f"advisory_warning_floor={str(advisory_warning_floor).lower()}",
            f"confirmed_static_chain_floor={str(confirmed_static_chain_floor).lower()}",
            (
                "confirmed_static_instruction_floor="
                f"{str(confirmed_static_instruction_floor).lower()}"
            ),
            (f"confirmed_supply_integrity_floor={str(confirmed_supply_integrity_floor).lower()}"),
            (f"correlated_supply_chain_floor={str(correlated_supply_chain_floor).lower()}"),
            f"explicit_malicious_intent={str(explicit_malicious_intent).lower()}",
            (
                "correlated_supply_chain_findings="
                f"{','.join(sorted(correlated_supply_chain_ids)) or 'none'}"
            ),
            f"zero_static_score_normal={str(zero_static_score).lower()}",
            f"hard_block={str(hard_block).lower()}",
            (
                "hard_block_reasons="
                f"{','.join(reason.code for reason in hard_block_reasons) or 'none'}"
            ),
            (f"hard_block_candidates={hard_block_candidate_trace or 'none'}"),
            f"risk_level={risk_level}",
            f"recommendation={recommendation}",
            f"reference_context_high={str(reference_context_high).lower()}",
            f"intent_disposition={disposition}",
            f"gate_policy_mode={policy_mode}",
            f"decision_supports_review={str(decision_supports_review).lower()}",
            f"decision_critical_uncertainty={str(decision_critical_uncertainty).lower()}",
            f"uncertainty_reasons={','.join(reason_codes) or 'none'}",
        )
        decision_id = stable_id(
            "skill_risk_decision",
            result.target_hash,
            self.config.version,
            ordered_active_ids,
            ordered_accepted_ids,
            ordered_filtered_ids,
            tuple(
                (
                    item.cluster_id,
                    round(item.final_score, 9),
                    item.mitigation_level,
                )
                for item in cluster_scores
            ),
            tuple(reason.code for reason in hard_block_reasons),
            tuple((item.code, item.status) for item in hard_block_candidates),
            round(total, 9),
        )
        decision_hash = canonical_sha256(
            {
                "decision_id": decision_id,
                "target_hash": result.target_hash,
                "active": ordered_active_ids,
                "accepted": ordered_accepted_ids,
                "filtered": ordered_filtered_ids,
                "score": round(total, 9),
                "hard_blocks": tuple(reason.code for reason in hard_block_reasons),
                "hard_block_candidates": tuple(
                    (item.code, item.status, item.missing_predicates)
                    for item in hard_block_candidates
                ),
                "recommendation": recommendation,
                "disposition": disposition,
                "policy_mode": policy_mode,
                "reason_codes": reason_codes,
            }
        )
        return SkillRiskDecision(
            decision_id=decision_id,
            target_hash=result.target_hash,
            scoring_config_version=self.config.version,
            active_finding_ids=ordered_active_ids,
            accepted_finding_ids=ordered_accepted_ids,
            llm_filtered_finding_ids=ordered_filtered_ids,
            baseline_audit=baseline_audit,
            finding_confidences=confidence_records,
            cluster_scores=cluster_scores,
            total_score=total,
            risk_level=risk_level,
            hard_block=hard_block,
            hard_block_reasons=hard_block_reasons,
            hard_block_candidates=hard_block_candidates,
            recommendation=recommendation,
            calculation_trace=trace,
            intent_disposition=disposition,
            uncertainty_reason_codes=reason_codes,
            gate_policy_mode=policy_mode,
            decision_hash=decision_hash,
        )
