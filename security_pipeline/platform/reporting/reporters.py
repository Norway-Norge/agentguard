"""Generate one canonical report and render JSON, SARIF, or Markdown."""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any, cast

from agentshield.agentguard.contracts.v1 import FindingVerification, Severity
from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.common.enums import DetectionMode, IntentLabel, TaintState
from agentshield.agentguard.security_pipeline.evidence.enums import EvidenceOrigin, EvidenceTier
from agentshield.agentguard.security_pipeline.evidence.models import (
    Finding,
    SourceSymbolAttribution,
    SymbolResolution,
)
from agentshield.agentguard.security_pipeline.mcp.risk_gate.models import McpRiskDecision
from agentshield.agentguard.security_pipeline.platform.models import (
    AcceptedRisk,
    AnalysisNote,
    AttributionStatus,
    BaselineApproval,
    BlockReference,
    FindingCounts,
    ReportFormat,
    RiskFunction,
    RiskScoreBreakdown,
    ScanReport,
    StoredScanResult,
    ToolSnapshotDiff,
    TraceCoverage,
    VersionEvidence,
)
from agentshield.agentguard.security_pipeline.platform.security import sanitize_finding
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import SkillRiskDecision


def _ordered_unique(items: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


def _mcp_risk_level(score: float, hard_block: bool) -> str:
    if hard_block or score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def _snapshot_diffs(result: StoredScanResult) -> tuple[ToolSnapshotDiff, ...]:
    diffs: list[ToolSnapshotDiff] = []
    for before, after in zip(
        result.evidence.tool_snapshots,
        result.evidence.tool_snapshots[1:],
        strict=False,
    ):
        before_tools = {item.name: item.fingerprint for item in before.tools}
        after_tools = {item.name: item.fingerprint for item in after.tools}
        shared = set(before_tools).intersection(after_tools)
        changed = {name for name in shared if before_tools[name] != after_tools[name]} | {
            name
            for name in set(before.behavior_fingerprints).intersection(after.behavior_fingerprints)
            if before.behavior_fingerprints[name] != after.behavior_fingerprints[name]
        }
        diffs.append(
            ToolSnapshotDiff(
                before_stage=before.stage,
                after_stage=after.stage,
                added_tools=tuple(sorted(set(after_tools) - set(before_tools))),
                removed_tools=tuple(sorted(set(before_tools) - set(after_tools))),
                changed_tools=tuple(sorted(changed)),
            )
        )
    return tuple(diffs)


def _reachability_counts(items: Iterable[object]) -> dict[str, JsonValue]:
    counts = {"REACHABLE": 0, "UNREACHABLE": 0, "UNKNOWN": 0}
    for item in items:
        value = getattr(item, "reachable", None)
        if value is None:
            value = getattr(item, "reachability", None)
        key = str(getattr(value, "value", value) or "UNKNOWN").upper()
        counts[key if key in counts else "UNKNOWN"] += 1
    return cast(dict[str, JsonValue], counts)


def _proof_missing(finding: Finding) -> str:
    if finding.proof_assessment is None:
        return "-"
    return ",".join(item.value for item in finding.proof_assessment.missing_dimensions) or "-"


_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _risk_functions(findings: Iterable[Finding]) -> tuple[RiskFunction, ...]:
    grouped: dict[
        tuple[str, str, int],
        list[tuple[Finding, SourceSymbolAttribution]],
    ] = {}
    for finding in findings:
        if not finding.active:
            continue
        for symbol in finding.source_symbols:
            key = (symbol.relative_path, symbol.qualified_name, symbol.start_line)
            grouped.setdefault(key, []).append((finding, symbol))

    functions: list[RiskFunction] = []
    for entries in grouped.values():
        representative = entries[0][1]
        symbols = [entry[1] for entry in entries]
        related_findings = [entry[0] for entry in entries]
        functions.append(
            RiskFunction(
                qualified_name=representative.qualified_name,
                function_name=representative.function_name,
                function_kind=representative.function_kind,
                relative_path=representative.relative_path,
                start_line=representative.start_line,
                end_line=max(
                    (symbol.end_line for symbol in symbols if symbol.end_line is not None),
                    default=None,
                ),
                language=representative.language,
                roles=tuple(
                    sorted({symbol.role for symbol in symbols}, key=lambda item: item.value)
                ),
                mcp_tool_names=tuple(
                    sorted(
                        {
                            symbol.mcp_tool_name
                            for symbol in symbols
                            if symbol.mcp_tool_name is not None
                        }
                    )
                ),
                source_excerpt=next(
                    (
                        symbol.source_excerpt
                        for symbol in symbols
                        if symbol.source_excerpt is not None
                    ),
                    None,
                ),
                attribution_status=(
                    AttributionStatus.CONFIRMED
                    if any(
                        symbol.resolution
                        in {
                            SymbolResolution.EXACT_AST,
                            SymbolResolution.EXACT_HANDLER_BINDING,
                        }
                        for symbol in symbols
                    )
                    else AttributionStatus.INFERRED
                ),
                confidence=max(symbol.confidence for symbol in symbols),
                max_severity=max(
                    (finding.severity for finding in related_findings),
                    key=_SEVERITY_ORDER.__getitem__,
                ),
                finding_ids=tuple(sorted({finding.finding_id for finding in related_findings})),
                rule_ids=tuple(sorted({finding.rule_id for finding in related_findings})),
            )
        )
    return tuple(
        sorted(
            functions,
            key=lambda item: (
                -_SEVERITY_ORDER[item.max_severity],
                item.relative_path,
                item.start_line,
                item.qualified_name,
            ),
        )
    )


def _component_ledger(
    runs: tuple[dict[str, JsonValue], ...],
) -> tuple[dict[str, JsonValue], ...]:
    """Collapse repeated/scoped executions into one version-ledger row per engine."""

    grouped: dict[str, list[dict[str, JsonValue]]] = {}
    for run in runs:
        engine = str(run.get("engine") or "")
        if engine:
            grouped.setdefault(engine, []).append(run)
    ledger: list[dict[str, JsonValue]] = []

    def count(value: JsonValue | None) -> int:
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int | float | str):
            try:
                return int(value)
            except ValueError:
                return 0
        return 0

    for engine, entries in sorted(grouped.items()):
        latest = entries[-1]
        statuses = {str(item.get("status") or "unknown") for item in entries}
        ledger.append(
            {
                "engine": engine,
                "component_kind": latest.get("component_kind", "analyzer"),
                "engine_version": latest.get("engine_version", "unknown"),
                "rule_version": latest.get("rule_version", "unknown"),
                "status": next(iter(statuses)) if len(statuses) == 1 else "partial",
                "execution_count": len(entries),
                "analysis_scopes": cast(
                    JsonValue,
                    sorted(
                        {
                            str(item.get("analysis_scope"))
                            for item in entries
                            if item.get("analysis_scope")
                        }
                    ),
                ),
                "raw_hit_count": sum(count(item.get("raw_hit_count")) for item in entries),
                "normalized_finding_count": sum(
                    count(item.get("normalized_finding_count")) for item in entries
                ),
                "error_types": cast(
                    JsonValue,
                    sorted(
                        {str(item.get("error_type")) for item in entries if item.get("error_type")}
                    ),
                ),
            }
        )
    return tuple(ledger)


def _run_hit_count(run: dict[str, JsonValue]) -> int:
    value = run.get("raw_hit_count", run.get("finding_count", 0))
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _static_analysis_summary(findings: tuple[Finding, ...]) -> dict[str, JsonValue]:
    static_findings = tuple(item for item in findings if item.origin is EvidenceOrigin.STATIC)
    active = tuple(item for item in static_findings if item.active)
    confirmed = tuple(item for item in active if item.verification is FindingVerification.CONFIRMED)
    potential = tuple(
        item for item in active if item.verification is not FindingVerification.CONFIRMED
    )
    symbols = tuple(symbol for item in active for symbol in item.source_symbols)
    function_kinds = {"function", "method", "async_function", "shell_function", "handler"}
    return {
        "static_verdict": (
            "confirmed_risk"
            if confirmed
            else "potential_risk"
            if potential
            else "no_confirmed_risk"
        ),
        "static_confirmed_finding_count": len(confirmed),
        "static_potential_finding_count": len(potential),
        "static_function_source_count": sum(
            symbol.function_kind.value in function_kinds for symbol in symbols
        ),
        "static_shell_command_source_count": sum(
            symbol.function_kind.value == "shell_command" for symbol in symbols
        ),
        "static_tool_source_count": sum(symbol.function_kind.value == "tool" for symbol in symbols),
        "static_instruction_source_count": sum(
            symbol.function_kind.value == "instruction" for symbol in symbols
        ),
        "static_module_source_count": sum(
            symbol.function_kind.value == "module" for symbol in symbols
        ),
        "static_source_line_count": sum(
            symbol.function_kind.value == "source_line" for symbol in symbols
        ),
        "context_suppressed_finding_count": sum(
            bool(item.context_assessment and item.context_assessment.decision_suppressed)
            for item in static_findings
        ),
    }


class ReportGenerator:
    def generate(
        self,
        result: StoredScanResult,
        *,
        baselines: tuple[BaselineApproval, ...] = (),
    ) -> ScanReport:
        decision = result.decision
        report_findings = tuple(sanitize_finding(item) for item in result.evidence.findings)
        if decision is None:
            return self._classification_report(result, report_findings)
        block_reasons = self._block_reasons(decision)
        accepted = self._accepted_risks(decision, baselines)
        expected_trace = self._calculation_trace(decision)
        active_ids = (
            set(decision.active_finding_ids)
            if isinstance(decision, SkillRiskDecision)
            else {item.finding_id for item in result.evidence.findings if item.active}
        )
        report_findings = tuple(
            finding.model_copy(update={"active": finding.finding_id in active_ids})
            for finding in report_findings
        )
        analysis_notes = tuple(
            AnalysisNote(
                finding_id=finding.finding_id,
                completeness=finding.analysis_completeness,
                taint_state=(
                    finding.taint_path.state if finding.taint_path else TaintState.UNKNOWN
                ),
                unknown_reason=(
                    finding.truncation_reason
                    or "taint analysis is absent or concluded UNKNOWN; this is not safe"
                    if finding.taint_path is None or finding.taint_path.state is TaintState.UNKNOWN
                    else None
                ),
                truncation_reason=finding.truncation_reason,
            )
            for finding in report_findings
        )
        risk_level: str
        if isinstance(decision, SkillRiskDecision):
            risk_level = str(decision.risk_level)
            accepted_count = len(decision.accepted_finding_ids)
        else:
            risk_level = _mcp_risk_level(decision.total_score, decision.hard_block)
            accepted_count = len(accepted)
        remediations = _ordered_unique(
            remediation for finding in report_findings for remediation in finding.mitigations
        )
        if isinstance(decision, McpRiskDecision):
            remediations = _ordered_unique(
                (
                    *remediations,
                    *(
                        remediation
                        for reason in decision.hard_block_reasons
                        for remediation in reason.remediation
                    ),
                )
            )
        digest = canonical_sha256(
            {
                "task_id": result.task.task_id,
                "target_hash": result.task.target_hash,
                "recommendation": decision.recommendation,
                "trace": expected_trace,
            }
        )
        risk_functions = _risk_functions(report_findings)
        dynamic_override_applied = any(
            item == "final_result_source=confirmed_dynamic_oracle"
            for item in decision.calculation_trace
        )
        unattributed_finding_count = sum(
            finding.active and not finding.source_symbols for finding in report_findings
        )
        return ScanReport(
            report_id=f"report_{digest[:24]}",
            task_id=result.task.task_id,
            target_type=result.task.target_type,
            target_hash=result.task.target_hash,
            detection_mode=result.task.detection_mode,
            overall_score=decision.total_score,
            risk_level=risk_level,
            recommendation=decision.recommendation,
            intent_assessment=result.intent_assessment,
            hard_block=decision.hard_block,
            hard_block_reasons=block_reasons,
            hard_block_candidates=(
                decision.hard_block_candidates if isinstance(decision, SkillRiskDecision) else ()
            ),
            finding_counts=FindingCounts(
                raw=len(report_findings),
                baseline_accepted=accepted_count,
                active=len(active_ids),
                attention=sum(
                    item.evidence_tier is EvidenceTier.ATTENTION for item in report_findings
                ),
                formal=sum(item.evidence_tier is EvidenceTier.FORMAL for item in report_findings),
                candidate=sum(
                    item.evidence_tier is EvidenceTier.CANDIDATE for item in report_findings
                ),
                informational=sum(
                    item.evidence_tier is EvidenceTier.INFORMATIONAL for item in report_findings
                ),
                scored=sum(item.evidence_tier is EvidenceTier.FORMAL for item in report_findings),
            ),
            findings=report_findings,
            score_breakdown=tuple(
                RiskScoreBreakdown(
                    cluster_id=item.cluster_id,
                    attack_path_id=item.attack_path_id,
                    finding_ids=item.member_finding_ids,
                    cluster_confidence=item.cluster_confidence,
                    independent_engine_count=item.independent_engine_count,
                    dimensions={
                        "impact": item.dimensions.impact,
                        "exploitability": item.dimensions.exploitability,
                        "reachability": item.dimensions.reachability,
                        "privilege_asset": item.dimensions.privilege_asset,
                        "evidence": item.dimensions.evidence,
                        "autonomy_persistence": item.dimensions.autonomy_persistence,
                    },
                    dimension_evidence=item.dimensions.evidence_sources,
                    base_score=item.base_score,
                    mitigation_level=item.mitigation_level,
                    mitigation_evidence=item.mitigation_evidence,
                    mitigated_score=item.mitigated_score,
                    occurrence_multiplier=item.occurrence_multiplier,
                    final_score=item.final_score,
                )
                for item in decision.cluster_scores
            ),
            risk_functions=risk_functions,
            unattributed_finding_count=unattributed_finding_count,
            clusters=result.evidence.clusters,
            attack_paths=result.evidence.attack_paths,
            taint_paths=result.evidence.taint_paths,
            instruction_flows=result.evidence.instruction_flows,
            hybrid_attack_paths=result.evidence.hybrid_attack_paths,
            uncertainty_assessments=result.evidence.uncertainty_assessments,
            evidence_conflicts=result.evidence.evidence_conflicts,
            fusion_audit=result.evidence.fusion_audit,
            analysis_runs=result.evidence.analysis_runs,
            llm_detection_review=result.llm_detection_review,
            resolution_advice=result.resolution_advice,
            security_analysis=result.security_analysis,
            decision_hash=(
                result.resolution_advice.decision_hash
                if result.resolution_advice is not None
                else getattr(decision, "decision_hash", None)
            ),
            analysis_summary={
                **_static_analysis_summary(report_findings),
                "instruction_flow_count": len(result.evidence.instruction_flows),
                "hybrid_attack_path_count": len(result.evidence.hybrid_attack_paths),
                "uncertainty_count": len(result.evidence.uncertainty_assessments),
                "root_cause_cluster_count": len(result.evidence.clusters),
                "raw_engine_hit_count": sum(
                    _run_hit_count(item) for item in result.evidence.analysis_runs
                ),
                "normalized_finding_count": len(report_findings),
                "risk_function_count": len(risk_functions),
                "unattributed_finding_count": unattributed_finding_count,
                "analysis_incomplete": (
                    result.evidence.mcp_repository_report.analysis_incomplete
                    if result.evidence.mcp_repository_report is not None
                    else any(
                        str(item.get("status", "")).casefold() == "failed"
                        for item in result.evidence.analysis_runs
                    )
                ),
                "scan_result_id": (
                    result.evidence.mcp_repository_report.scan_result_id
                    if result.evidence.mcp_repository_report is not None
                    else None
                ),
                "hard_block_candidate_count": (
                    len(decision.hard_block_candidates)
                    if isinstance(decision, SkillRiskDecision)
                    else 0
                ),
                "hard_block_candidate_applicable": isinstance(
                    decision,
                    SkillRiskDecision,
                ),
                "hard_block_reason_count": len(block_reasons),
                "decision_basis": (
                    "confirmed_dynamic_oracle"
                    if dynamic_override_applied
                    else
                    "mcp_hard_block_reasons"
                    if isinstance(decision, McpRiskDecision) and decision.hard_block
                    else "static_risk_score"
                ),
                "dynamic_override_applied": dynamic_override_applied,
                "static_llm_review_scope": (
                    "pre_dynamic_static_evidence"
                    if dynamic_override_applied and result.llm_detection_review is not None
                    else None
                ),
                "risk_score_saturated": decision.total_score >= 100.0,
                "complete_attack_chain_count": sum(
                    item.complete_attack_chain for item in report_findings
                ),
                "dynamic_candidate_count": len(result.evidence.dynamic_candidates),
                "llm_review_status": (
                    result.llm_detection_review.status
                    if result.llm_detection_review is not None
                    else "DISABLED"
                ),
                "llm_advice_status": (
                    result.resolution_advice.advice_status
                    if result.resolution_advice is not None
                    else "DISABLED"
                ),
                "llm_review_coverage_ratio": (
                    result.llm_detection_review.coverage_ratio
                    if result.llm_detection_review is not None
                    else 0.0
                ),
            },
            reachability_summary={
                "attention_findings": _reachability_counts(
                    item for item in report_findings if item.evidence_tier is EvidenceTier.ATTENTION
                ),
                "formal_findings": _reachability_counts(
                    item for item in report_findings if item.evidence_tier is EvidenceTier.FORMAL
                ),
                "candidate_findings": _reachability_counts(
                    item for item in report_findings if item.evidence_tier is EvidenceTier.CANDIDATE
                ),
                "informational_findings": _reachability_counts(
                    item
                    for item in report_findings
                    if item.evidence_tier is EvidenceTier.INFORMATIONAL
                ),
                "taint_paths": _reachability_counts(result.evidence.taint_paths),
                "instruction_flows": _reachability_counts(result.evidence.instruction_flows),
                "hybrid_attack_paths": _reachability_counts(result.evidence.hybrid_attack_paths),
            },
            dynamic_candidates=result.evidence.dynamic_candidates,
            skill_dynamic_candidates=result.evidence.skill_dynamic_candidates,
            mcp_repository_report=result.evidence.mcp_repository_report,
            dynamic_invocations=result.evidence.dynamic_invocations,
            tool_snapshots=result.evidence.tool_snapshots,
            tool_snapshot_diffs=_snapshot_diffs(result),
            analysis_notes=analysis_notes,
            accepted_risks=accepted,
            remediations=remediations,
            calculation_trace=expected_trace,
            trace_coverage=TraceCoverage(
                expected_trace_ids=expected_trace,
                included_trace_ids=expected_trace,
            ),
            versions=VersionEvidence(
                rule_bundle=result.rule_bundle_version,
                scoring_config=decision.scoring_config_version,
                llm_model=result.llm_model,
                llm_review_prompt=(
                    result.llm_detection_review.prompt_version
                    if result.llm_detection_review is not None
                    else None
                ),
                llm_advice_prompt=(
                    result.resolution_advice.prompt_version
                    if result.resolution_advice is not None
                    else None
                ),
                target_hash=result.task.target_hash,
                requested_rule_bundle=result.task.rule_version,
                resolved_rule_bundle=result.rule_bundle_version,
                engine_versions={
                    str(item.get("engine")): str(item.get("engine_version"))
                    for item in _component_ledger(result.evidence.analysis_runs)
                    if item.get("engine")
                    and item.get("engine_version")
                    and str(item.get("component_kind", "analyzer")) == "analyzer"
                },
                cluster_algorithm_version=(
                    result.evidence.clusters[0].algorithm_version
                    if result.evidence.clusters
                    else None
                ),
                executed_components=_component_ledger(result.evidence.analysis_runs),
            ),
        )

    @staticmethod
    def _classification_report(
        result: StoredScanResult,
        report_findings: tuple[Finding, ...],
    ) -> ScanReport:
        assessment = result.intent_assessment
        if assessment is None:
            raise ValueError("classification-only report requires an intent assessment")
        if result.task.detection_mode is not DetectionMode.CLASSIFICATION_ONLY:
            raise ValueError("a missing decision is valid only in classification-only mode")
        confidence = float(assessment.evidence_confidence)
        malicious_probability = (
            confidence
            if assessment.label is IntentLabel.MALICIOUS
            else 1.0 - confidence
            if assessment.label is IntentLabel.BENIGN
            else 0.5
        )
        trace = (
            f"classification:{assessment.label.value}:"
            f"malicious_probability={malicious_probability:.6f}",
        )
        active_ids = {item.finding_id for item in report_findings if item.active}
        analysis_notes = tuple(
            AnalysisNote(
                finding_id=finding.finding_id,
                completeness=finding.analysis_completeness,
                taint_state=(
                    finding.taint_path.state if finding.taint_path else TaintState.UNKNOWN
                ),
                unknown_reason=(
                    finding.truncation_reason
                    or "taint analysis is absent or concluded UNKNOWN; this is not safe"
                    if finding.taint_path is None or finding.taint_path.state is TaintState.UNKNOWN
                    else None
                ),
                truncation_reason=finding.truncation_reason,
            )
            for finding in report_findings
        )
        digest = canonical_sha256(
            {
                "task_id": result.task.task_id,
                "target_hash": result.task.target_hash,
                "detection_mode": result.task.detection_mode,
                "intent_label": assessment.label,
                "trace": trace,
            }
        )
        risk_functions = _risk_functions(report_findings)
        unattributed_finding_count = sum(
            finding.active and not finding.source_symbols for finding in report_findings
        )
        return ScanReport(
            report_id=f"report_{digest[:24]}",
            task_id=result.task.task_id,
            target_type=result.task.target_type,
            target_hash=result.task.target_hash,
            detection_mode=result.task.detection_mode,
            overall_score=malicious_probability * 100,
            risk_level=assessment.label.value.upper(),
            recommendation="CLASSIFICATION_ONLY",
            intent_assessment=assessment,
            hard_block=False,
            hard_block_reasons=(),
            finding_counts=FindingCounts(
                raw=len(report_findings),
                baseline_accepted=0,
                active=len(active_ids),
                attention=sum(
                    item.evidence_tier is EvidenceTier.ATTENTION for item in report_findings
                ),
                formal=sum(item.evidence_tier is EvidenceTier.FORMAL for item in report_findings),
                candidate=sum(
                    item.evidence_tier is EvidenceTier.CANDIDATE for item in report_findings
                ),
                informational=sum(
                    item.evidence_tier is EvidenceTier.INFORMATIONAL for item in report_findings
                ),
                scored=sum(item.evidence_tier is EvidenceTier.FORMAL for item in report_findings),
            ),
            findings=report_findings,
            risk_functions=risk_functions,
            unattributed_finding_count=unattributed_finding_count,
            clusters=result.evidence.clusters,
            attack_paths=result.evidence.attack_paths,
            taint_paths=result.evidence.taint_paths,
            instruction_flows=result.evidence.instruction_flows,
            hybrid_attack_paths=result.evidence.hybrid_attack_paths,
            uncertainty_assessments=result.evidence.uncertainty_assessments,
            evidence_conflicts=result.evidence.evidence_conflicts,
            fusion_audit=result.evidence.fusion_audit,
            analysis_runs=result.evidence.analysis_runs,
            security_analysis=result.security_analysis,
            analysis_summary={
                **_static_analysis_summary(report_findings),
                "classification_only": True,
                "malicious_probability": malicious_probability,
                "analysis_status": assessment.analysis_status,
                "uncertainty_count": len(result.evidence.uncertainty_assessments),
                "root_cause_cluster_count": len(result.evidence.clusters),
                "raw_engine_hit_count": sum(
                    _run_hit_count(item) for item in result.evidence.analysis_runs
                ),
                "normalized_finding_count": len(report_findings),
                "risk_function_count": len(risk_functions),
                "unattributed_finding_count": unattributed_finding_count,
            },
            reachability_summary={
                "findings": _reachability_counts(report_findings),
                "taint_paths": _reachability_counts(result.evidence.taint_paths),
                "instruction_flows": _reachability_counts(result.evidence.instruction_flows),
                "hybrid_attack_paths": _reachability_counts(result.evidence.hybrid_attack_paths),
            },
            dynamic_candidates=result.evidence.dynamic_candidates,
            skill_dynamic_candidates=result.evidence.skill_dynamic_candidates,
            mcp_repository_report=result.evidence.mcp_repository_report,
            dynamic_invocations=result.evidence.dynamic_invocations,
            tool_snapshots=result.evidence.tool_snapshots,
            tool_snapshot_diffs=_snapshot_diffs(result),
            analysis_notes=analysis_notes,
            accepted_risks=(),
            remediations=_ordered_unique(
                remediation for finding in report_findings for remediation in finding.mitigations
            ),
            calculation_trace=trace,
            trace_coverage=TraceCoverage(
                expected_trace_ids=trace,
                included_trace_ids=trace,
            ),
            versions=VersionEvidence(
                rule_bundle=result.rule_bundle_version,
                scoring_config=result.task.scoring_version,
                target_hash=result.task.target_hash,
                requested_rule_bundle=result.task.rule_version,
                resolved_rule_bundle=result.rule_bundle_version,
                engine_versions={
                    str(item.get("engine")): str(item.get("engine_version"))
                    for item in _component_ledger(result.evidence.analysis_runs)
                    if item.get("engine")
                    and item.get("engine_version")
                    and str(item.get("component_kind", "analyzer")) == "analyzer"
                },
                executed_components=_component_ledger(result.evidence.analysis_runs),
            ),
        )

    @staticmethod
    def _calculation_trace(
        decision: SkillRiskDecision | McpRiskDecision,
    ) -> tuple[str, ...]:
        return _ordered_unique(
            (
                *decision.calculation_trace,
                *(
                    trace
                    for confidence in decision.finding_confidences
                    for trace in confidence.calculation_trace
                ),
                *(
                    trace
                    for cluster in decision.cluster_scores
                    for trace in cluster.calculation_trace
                ),
                *(
                    trace
                    for aggregation in (
                        decision.aggregations if isinstance(decision, McpRiskDecision) else ()
                    )
                    for trace in aggregation.calculation_trace
                ),
            )
        )

    @staticmethod
    def _block_reasons(
        decision: SkillRiskDecision | McpRiskDecision,
    ) -> tuple[BlockReference, ...]:
        if isinstance(decision, SkillRiskDecision):
            return tuple(
                BlockReference(
                    code=reason.code,
                    explanation=reason.explanation,
                    finding_ids=reason.finding_ids,
                )
                for reason in decision.hard_block_reasons
            )
        return tuple(
            BlockReference(
                code=reason.code,
                explanation=reason.explanation,
                finding_ids=reason.finding_ids,
                call_ids=reason.call_ids,
            )
            for reason in decision.hard_block_reasons
        )

    @staticmethod
    def _accepted_risks(
        decision: SkillRiskDecision | McpRiskDecision,
        approvals: tuple[BaselineApproval, ...],
    ) -> tuple[AcceptedRisk, ...]:
        if not isinstance(decision, SkillRiskDecision):
            return ()
        by_id = {item.baseline.baseline_id: item for item in approvals}
        result: list[AcceptedRisk] = []
        for audit in decision.baseline_audit:
            if not audit.accepted or not audit.baseline_id:
                continue
            approval = by_id.get(audit.baseline_id)
            if approval is None:
                raise ValueError("accepted risk requires its persisted approval")
            baseline = approval.baseline
            if not (baseline.approver and baseline.reason and baseline.compensating_controls):
                raise ValueError("accepted risk approval is incomplete")
            result.append(
                AcceptedRisk(
                    finding_id=audit.finding_id,
                    baseline_id=baseline.baseline_id,
                    approver=baseline.approver,
                    reason=baseline.reason,
                    compensating_controls=baseline.compensating_controls,
                    target_hash=baseline.target_hash,
                    rule_version=baseline.rule_version,
                    expires_at=baseline.expires_at,
                )
            )
        return tuple(result)


class ReportRenderer:
    def render(self, report: ScanReport, format_: ReportFormat) -> dict[str, Any] | str:
        if format_ is ReportFormat.JSON:
            return report.model_dump(mode="json")
        if format_ is ReportFormat.SARIF:
            return self._sarif(report)
        return self._markdown(report)

    @staticmethod
    def _sarif(report: ScanReport) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        for finding in report.findings:
            logical_symbols = {
                (
                    symbol.relative_path,
                    symbol.qualified_name,
                    symbol.start_line,
                ): symbol
                for symbol in finding.source_symbols
            }
            result: dict[str, Any] = {
                "ruleId": finding.rule_id,
                "level": finding.severity.lower(),
                "message": {"text": finding.impact},
                "fingerprints": {"findingId": finding.finding_id},
                "properties": {
                    "evidenceIds": [item.evidence_id for item in finding.evidence],
                    "taintState": (finding.taint_path.state if finding.taint_path else "UNKNOWN"),
                    "analysisCompleteness": finding.analysis_completeness,
                    "sourceSymbols": [
                        symbol.model_dump(mode="json") for symbol in finding.source_symbols
                    ],
                },
            }
            location: dict[str, Any] = {}
            if finding.location and finding.location.relative_path:
                location["physicalLocation"] = {
                    "artifactLocation": {"uri": finding.location.relative_path},
                    "region": {"startLine": finding.location.line or 1},
                }
            if logical_symbols:
                location["logicalLocations"] = [
                    {
                        "name": symbol.function_name,
                        "fullyQualifiedName": symbol.qualified_name,
                        "kind": "function",
                        "properties": {
                            "relativePath": symbol.relative_path,
                            "startLine": symbol.start_line,
                        },
                    }
                    for symbol in logical_symbols.values()
                ]
            if location:
                result["locations"] = [location]
            results.append(result)
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "AgentGuard plans-v2",
                            "semanticVersion": report.versions.rule_bundle,
                        }
                    },
                    "results": results,
                    "properties": {
                        "reportId": report.report_id,
                        "taskId": report.task_id,
                        "detectionMode": report.detection_mode,
                        "overallScore": report.overall_score,
                        "riskLevel": report.risk_level,
                        "recommendation": report.recommendation,
                        "hardBlock": report.hard_block,
                        "riskFunctions": [
                            item.model_dump(mode="json") for item in report.risk_functions
                        ],
                        "scoreBreakdown": [
                            item.model_dump(mode="json") for item in report.score_breakdown
                        ],
                        "unattributedFindingCount": report.unattributed_finding_count,
                        "blockReferences": [
                            reason.model_dump(mode="json") for reason in report.hard_block_reasons
                        ],
                        "calculationTrace": list(report.calculation_trace),
                        "dynamicCallIds": [
                            item.call_id for item in report.dynamic_invocations if item.call_id
                        ],
                        "toolSnapshotDiffs": [
                            item.model_dump(mode="json") for item in report.tool_snapshot_diffs
                        ],
                    },
                }
            ],
        }

    @staticmethod
    def _markdown(report: ScanReport) -> str:
        lines = [
            f"# AgentGuard report {report.report_id}",
            "",
            f"- Detection mode: {report.detection_mode}",
            f"- Overall score: {report.overall_score}",
            f"- Risk level: {report.risk_level}",
            f"- Recommendation: {report.recommendation}",
            f"- Hard block: {str(report.hard_block).lower()}",
            f"- Target hash: `{report.target_hash}`",
            "",
            "## Blocking reasons",
            "",
        ]
        if report.hard_block_reasons:
            lines.extend(
                f"- {reason.code}: {reason.explanation} "
                f"(findings={','.join(reason.finding_ids) or '-'}; "
                f"calls={','.join(reason.call_ids) or '-'})"
                for reason in report.hard_block_reasons
            )
        else:
            lines.append("- None")
        if report.security_analysis is not None:
            analysis = report.security_analysis
            lines.extend(["", "## 安全要点分析", ""])
            if analysis.status.value == "COMPLETED":
                lines.extend(
                    [
                        f"### 攻击手法：{analysis.attack_method}",
                        "",
                        "| 要素说明 |  |",
                        "| --- | --- |",
                    ]
                )
                for label, element in (
                    ("载体", analysis.carrier),
                    ("隐藏载荷", analysis.hidden_payload),
                    ("伪装", analysis.disguise),
                    ("触发方式", analysis.trigger),
                    ("目标", analysis.target),
                ):
                    if element is None:
                        continue
                    value = element.value.replace("|", "\\|").replace("\n", " ")
                    lines.append(f"| {label} | {value} |")
                lines.extend(["", f"**{analysis.summary}**", ""])
                if analysis.common_scenarios:
                    lines.extend(f"- {item}" for item in analysis.common_scenarios)
            else:
                lines.append(f"分析状态：{analysis.status.value}")
            if report.resolution_advice is not None:
                advice = report.resolution_advice
                lines.extend(["", "### LLM 修复建议", ""])
                if advice.summary:
                    lines.append(advice.summary)
                lines.extend(
                    f"- **{item.title}**：{item.rationale} 验证方法：{item.verification}"
                    for item in advice.recommended_actions
                )
                lines.extend(f"- 复核问题：{item}" for item in advice.review_questions)
                lines.extend(f"- 验证步骤：{item}" for item in advice.verification_steps)
                lines.extend(f"- 残余风险：{item}" for item in advice.residual_risks)
                lines.append(advice.disclaimer)
        lines.extend(["", "## Risk source symbols and commands", ""])
        if report.risk_functions:
            lines.extend(
                f"- `{item.relative_path}:{item.start_line}` :: "
                f"`{item.qualified_name}` ({item.function_kind}; {item.max_severity}; "
                f"roles={','.join(role.value for role in item.roles)}; "
                f"tools={','.join(item.mcp_tool_names) or '-'}; "
                f"attribution={item.attribution_status}; "
                f"findings={','.join(item.finding_ids)})"
                for item in report.risk_functions
            )
        else:
            lines.append(
                "- No source function, tool, shell command, instruction, or evidence line "
                "could be attributed."
            )
        lines.append(f"- Unattributed active findings: {report.unattributed_finding_count}")
        lines.extend(["", "## Findings", ""])
        lines.extend(
            (
                f"- `{finding.finding_id}` / `{finding.rule_id}` / "
                f"{finding.severity}: tier={finding.evidence_tier}; "
                f"scored={str(finding.evidence_tier is EvidenceTier.FORMAL).lower()}; "
                f"evidence={','.join(item.evidence_id for item in finding.evidence)}; "
                f"proof_missing={_proof_missing(finding)}; "
                "source_symbols="
                + (
                    ",".join(dict.fromkeys(item.qualified_name for item in finding.source_symbols))
                    or "-"
                )
            )
            for finding in report.findings
        )
        lines.extend(["", "## Score breakdown by risk cluster", ""])
        if report.score_breakdown:
            lines.extend(
                f"- `{item.cluster_id}`: findings={','.join(item.finding_ids)}; "
                f"dimensions={item.dimensions}; base={item.base_score:.6f}; "
                f"mitigation={item.mitigation_level}; mitigated={item.mitigated_score:.6f}; "
                f"occurrence_multiplier={item.occurrence_multiplier:.6f}; "
                f"final={item.final_score:.6f}"
                for item in report.score_breakdown
            )
        else:
            lines.append("- No scored risk clusters.")
        lines.extend(["", "## Taint paths", ""])
        for path in report.taint_paths:
            lines.append(
                f"- `{path.path_id}`: source={path.source.location}; "
                f"state={path.state}; sink={path.sink.location}; "
                f"complete={str(path.analysis_complete).lower()}"
            )
            for step in path.steps:
                lines.append(
                    f"  - {step.kind}: {step.input_state} -> {step.output_state}; "
                    f"proof={step.proof_status}; rule={step.rule_id or '-'}"
                )
        if any(path.state is TaintState.UNKNOWN for path in report.taint_paths):
            lines.append("- UNKNOWN remains unsafe/undetermined and is never rendered as safe.")
        lines.extend(["", "## Dynamic calls", ""])
        lines.extend(
            f"- `{item.call_id or item.case_id}`: tool={item.tool_name}; "
            f"parameters={item.parameter_summary}; return={item.return_summary or '-'}; "
            f"oracle={item.oracle.status}"
            for item in report.dynamic_invocations
        )
        lines.extend(["", "## Tool snapshot differences", ""])
        lines.extend(
            f"- {item.before_stage} -> {item.after_stage}: "
            f"added={','.join(item.added_tools) or '-'}; "
            f"removed={','.join(item.removed_tools) or '-'}; "
            f"changed={','.join(item.changed_tools) or '-'}"
            for item in report.tool_snapshot_diffs
        )
        lines.extend(["", "## Calculation trace", ""])
        lines.extend(f"- {item}" for item in report.calculation_trace)
        lines.extend(
            [
                "",
                "## Versions",
                "",
                f"- Rule bundle: `{report.versions.rule_bundle}`",
                f"- Scoring config: `{report.versions.scoring_config}`",
                f"- LLM model: `{report.versions.llm_model or 'not-used'}`",
                "",
            ]
        )
        return "\n".join(lines)

    @staticmethod
    def to_json(value: dict[str, Any]) -> str:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
