"""Parallel M03 orchestration with failure isolation and M02 handoff."""

from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from time import perf_counter
from typing import Protocol

from loguru import logger

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import (
    AnalysisCoverage,
    InstructionFlowContract,
    UncertaintyAssessment,
    UncertaintyReason,
)
from agentshield.agentguard.security_pipeline.common.enums import (
    AnalysisStatus,
    ExecutionProof,
    IntentDisposition,
    PathReachability,
    UncertaintyImpact,
)
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.evidence.service import EvidenceService
from agentshield.agentguard.security_pipeline.input_context.models import FileRole, UnifiedInputContext
from agentshield.agentguard.security_pipeline.intent import IntentAssessmentService
from agentshield.agentguard.security_pipeline.skill.detection.ast_engine import (
    JAVASCRIPT_TYPESCRIPT_ADAPTER,
    SHELL_ADAPTER,
    SkillAstAnalyzer,
)
from agentshield.agentguard.security_pipeline.skill.detection.base import RULE_VERSION
from agentshield.agentguard.security_pipeline.skill.detection.context import SkillContextFilter
from agentshield.agentguard.security_pipeline.skill.detection.dependency_engine import SkillDependencyAnalyzer
from agentshield.agentguard.security_pipeline.skill.detection.models import (
    EngineRun,
    EngineStatus,
    ReachabilityKind,
    SkillScanPlan,
    SkillScanResult,
)
from agentshield.agentguard.security_pipeline.skill.detection.planner import SkillScanPlanner
from agentshield.agentguard.security_pipeline.skill.detection.regex_engine import SkillRegexAnalyzer
from agentshield.agentguard.security_pipeline.skill.detection.taint_engine import SkillTaintAnalyzer
from agentshield.agentguard.security_pipeline.skill.detection.yara_engine import SkillYaraAnalyzer
from agentshield.agentguard.security_pipeline.skill.semantic_detection import SkillSemanticDetectionService


class SkillAnalyzer(Protocol):
    engine: AnalyzerEngine
    engine_version: str

    def analyze(self, root: Path, plan: SkillScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        """Analyze target text without executing it."""


class SkillDetectionService:
    def __init__(
        self,
        *,
        analyzers: Sequence[SkillAnalyzer] | None = None,
        evidence: EvidenceService | None = None,
        semantic: SkillSemanticDetectionService | None = None,
        intent: IntentAssessmentService | None = None,
    ) -> None:
        self.planner = SkillScanPlanner()
        self.analyzers = tuple(
            analyzers
            or (
                SkillRegexAnalyzer(),
                SkillAstAnalyzer(),
                SkillTaintAnalyzer(),
                SkillYaraAnalyzer(),
                SkillDependencyAnalyzer(),
            )
        )
        self.context_filter = SkillContextFilter()
        self.evidence = evidence or EvidenceService()
        self.semantic = semantic or SkillSemanticDetectionService()
        self.intent = intent or IntentAssessmentService()

    def scan(self, context: UnifiedInputContext) -> SkillScanResult:
        if context.resolved_input.isolated_root is None:
            raise ValueError("M03 only accepts an isolated local Skill root")
        root = Path(context.resolved_input.isolated_root)
        plan = self.planner.build(context)
        raw, runs = self._run_analyzers(root, plan)
        semantic_flows: tuple[InstructionFlowContract, ...] = ()
        semantic_uncertainties: tuple[UncertaintyAssessment, ...] = ()
        semantic_disposition = IntentDisposition.UNKNOWN
        try:
            semantic = self.semantic.analyze(root, plan)
            raw = (*raw, *semantic.raw_findings)
            runs = (*runs, semantic.engine_run)
            semantic_flows = semantic.instruction_flows
            semantic_uncertainties = semantic.uncertainty_assessments
            semantic_disposition = semantic.disposition
        except Exception as error:
            logger.warning("Skill semantic analyzer failed error_type={}", type(error).__name__)
            runs = (
                *runs,
                EngineRun(
                    engine="semantic",
                    engine_version=self.semantic.engine_version,
                    rule_version=self.semantic.registry.rule_version,
                    status=EngineStatus.FAILED,
                    elapsed_ms=0.0,
                    finding_count=0,
                    error_type=type(error).__name__,
                    uncertainty_count=1,
                ),
            )
            semantic_uncertainties = (
                UncertaintyAssessment(
                    assessment_id=stable_id(
                        "uncertainty", plan.target_hash, "semantic_engine_failed"
                    ),
                    target_hash=plan.target_hash,
                    disposition=IntentDisposition.UNKNOWN,
                    confidence=0.0,
                    reason_codes=(UncertaintyReason.ENGINE_FAILED,),
                    supported_scope=(),
                    unsupported_scope=("markdown_instruction_semantics",),
                    known_node_ids=(),
                    known_edge_ids=(),
                    missing_required_roles=(),
                    analysis_status=AnalysisStatus.FAILED,
                    reachability=PathReachability.UNKNOWN,
                    execution_proof=ExecutionProof.NOT_APPLICABLE,
                    impact=UncertaintyImpact.DECISION_CRITICAL,
                ),
            )
        capability_uncertainties = self._capability_uncertainties(plan, runs)
        semantic_uncertainties = (*semantic_uncertainties, *capability_uncertainties)
        filtered = self.context_filter.apply(raw, plan)
        findings = self.evidence.normalize(filtered, task_root=root)
        cluster_result = (
            self.evidence.cluster(findings) if any(item.active for item in findings) else None
        )
        coverage = self._analysis_coverage(plan, semantic_uncertainties)
        intent_assessment = self.intent.assess(
            target_hash=plan.target_hash,
            findings=findings,
            uncertainties=semantic_uncertainties,
            semantic_disposition=semantic_disposition,
            coverage=coverage,
        )
        intent_disposition: IntentDisposition = semantic_disposition
        if intent_assessment.disposition is not IntentDisposition.NO_RELEVANT_RISK_DETECTED:
            intent_disposition = intent_assessment.disposition
        return SkillScanResult(
            target_hash=plan.target_hash,
            plan=plan,
            raw_findings=filtered,
            findings=findings,
            engine_runs=tuple(
                sorted(
                    (
                        *runs,
                        *self._syntax_adapter_runs(),
                    ),
                    key=lambda item: item.engine,
                )
            ),
            cluster_result=cluster_result,
            instruction_flows=semantic_flows,
            uncertainty_assessments=semantic_uncertainties,
            semantic_disposition=semantic_disposition,
            intent_disposition=intent_disposition,
            intent_assessment=intent_assessment,
        )

    @staticmethod
    def _analysis_coverage(
        plan: SkillScanPlan,
        uncertainties: tuple[UncertaintyAssessment, ...],
    ) -> AnalysisCoverage:
        control_flow_languages = {
            "configuration",
            "json",
            "markdown",
            "python",
            "text",
            "toml",
            "yaml",
        }

        def weight(unit: object) -> int:
            if getattr(unit, "auto_triggered", False):
                return 5
            if getattr(unit, "role", None) in {
                FileRole.PRODUCTION_ENTRY,
                FileRole.INSTALL_OR_HOOK,
            }:
                return 5
            if getattr(unit, "executable", False):
                return 3
            return 1

        def ratio(selected: tuple[object, ...]) -> float:
            total = sum(weight(unit) for unit in selected)
            if not total:
                return 1.0
            supported = sum(
                weight(unit)
                for unit in selected
                if str(getattr(unit, "language", "")) in control_flow_languages
            )
            return supported / total

        units = tuple(plan.units)
        production = tuple(
            unit
            for unit in units
            if unit.role in {FileRole.PRODUCTION_ENTRY, FileRole.INSTALL_OR_HOOK} or unit.executable
        )
        automatic = tuple(unit for unit in units if unit.auto_triggered)
        documentation = tuple(
            unit
            for unit in units
            if unit.role in {FileRole.DOCUMENTATION, FileRole.TEST, FileRole.EXAMPLE}
        )
        unsupported = tuple(
            sorted({unit.language for unit in units if unit.language not in control_flow_languages})
        )
        critical = sum(item.impact is UncertaintyImpact.DECISION_CRITICAL for item in uncertainties)
        return AnalysisCoverage(
            overall=ratio(units),
            production_entry=ratio(production),
            automatic_entry=ratio(automatic),
            documentation=ratio(documentation),
            supported_units=sum(unit.language in control_flow_languages for unit in units),
            total_units=len(units),
            unsupported_languages=unsupported,
            decision_critical_unresolved_count=critical,
        )

    @staticmethod
    def _capability_uncertainties(
        plan: SkillScanPlan,
        runs: tuple[EngineRun, ...],
    ) -> tuple[UncertaintyAssessment, ...]:
        assessments: list[UncertaintyAssessment] = []
        unsupported_languages = tuple(
            sorted(
                {
                    unit.language
                    for unit in plan.units
                    if unit.language
                    not in {
                        "configuration",
                        "json",
                        "markdown",
                        "python",
                        "text",
                        "toml",
                        "yaml",
                    }
                    and (
                        unit.executable
                        or unit.role
                        in {
                            FileRole.INSTALL_OR_HOOK,
                            FileRole.PRODUCTION_ENTRY,
                            FileRole.SOURCE,
                        }
                        or unit.reachability
                        in {
                            ReachabilityKind.AUTO_TRIGGERED,
                            ReachabilityKind.USER_INVOKED,
                            ReachabilityKind.SUPPORTING,
                        }
                    )
                }
            )
        )
        for language in unsupported_languages:
            assessments.append(
                UncertaintyAssessment(
                    assessment_id=stable_id(
                        "uncertainty", plan.target_hash, "missing_cfg_provider", language
                    ),
                    target_hash=plan.target_hash,
                    disposition=IntentDisposition.UNKNOWN,
                    confidence=0.0,
                    reason_codes=(UncertaintyReason.MISSING_CFG_PROVIDER,),
                    supported_scope=(),
                    unsupported_scope=(f"control_flow:{language}",),
                    known_node_ids=(),
                    known_edge_ids=(),
                    missing_required_roles=(),
                    analysis_status=AnalysisStatus.PARTIAL,
                    reachability=PathReachability.UNKNOWN,
                    execution_proof=ExecutionProof.STATIC_UNKNOWN,
                    impact=UncertaintyImpact.DECISION_CRITICAL,
                )
            )
        for run in runs:
            if run.status is not EngineStatus.FAILED or run.engine == "semantic":
                continue
            assessments.append(
                UncertaintyAssessment(
                    assessment_id=stable_id(
                        "uncertainty", plan.target_hash, "engine_failed", run.engine
                    ),
                    target_hash=plan.target_hash,
                    disposition=IntentDisposition.UNKNOWN,
                    confidence=0.0,
                    reason_codes=(UncertaintyReason.ENGINE_FAILED,),
                    supported_scope=(),
                    unsupported_scope=(f"engine:{run.engine}",),
                    known_node_ids=(),
                    known_edge_ids=(),
                    missing_required_roles=(),
                    analysis_status=AnalysisStatus.FAILED,
                    reachability=PathReachability.UNKNOWN,
                    execution_proof=ExecutionProof.STATIC_UNKNOWN,
                    impact=UncertaintyImpact.DECISION_CRITICAL,
                )
            )
        return tuple(assessments)

    def _run_analyzers(
        self,
        root: Path,
        plan: SkillScanPlan,
    ) -> tuple[tuple[RawAnalyzerFinding, ...], tuple[EngineRun, ...]]:
        findings: list[RawAnalyzerFinding] = []
        runs: list[EngineRun] = []
        with ThreadPoolExecutor(max_workers=max(1, len(self.analyzers))) as executor:
            started = {
                executor.submit(analyzer.analyze, root, plan): (analyzer, perf_counter())
                for analyzer in self.analyzers
            }
            for future in as_completed(started):
                analyzer, start = started[future]
                elapsed = (perf_counter() - start) * 1000
                try:
                    analyzer_findings = future.result()
                except Exception as error:
                    logger.warning(
                        "M03 analyzer failed engine={} error_type={}",
                        analyzer.engine.value,
                        type(error).__name__,
                    )
                    runs.append(
                        EngineRun(
                            engine=analyzer.engine.value,
                            engine_version=analyzer.engine_version,
                            rule_version=RULE_VERSION,
                            status=EngineStatus.FAILED,
                            elapsed_ms=elapsed,
                            finding_count=0,
                            error_type=type(error).__name__,
                        )
                    )
                    continue
                findings.extend(analyzer_findings)
                runs.append(
                    EngineRun(
                        engine=analyzer.engine.value,
                        engine_version=analyzer.engine_version,
                        rule_version=RULE_VERSION,
                        status=EngineStatus.COMPLETED,
                        elapsed_ms=elapsed,
                        finding_count=len(analyzer_findings),
                    )
                )
        return (
            tuple(
                sorted(
                    findings,
                    key=lambda item: (
                        item.engine,
                        item.rule_id,
                        item.raw_location.path or "",
                        item.raw_location.line or 0,
                    ),
                )
            ),
            tuple(runs),
        )

    @staticmethod
    def _syntax_adapter_runs() -> tuple[EngineRun, ...]:
        adapters = (
            ("ast-js-ts", JAVASCRIPT_TYPESCRIPT_ADAPTER),
            ("ast-shell", SHELL_ADAPTER),
        )
        return tuple(
            EngineRun(
                engine=name,
                engine_version="adapter-interface-1.1.0",
                rule_version=RULE_VERSION,
                status=EngineStatus.SKIPPED,
                elapsed_ms=0.0,
                finding_count=0,
                skipped_reason=adapter.unavailable_reason,
            )
            for name, adapter in adapters
            if not adapter.available and adapter.unavailable_reason
        )
