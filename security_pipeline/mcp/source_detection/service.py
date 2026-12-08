"""M05 orchestration with analyzer isolation and explicit M02 handoff."""

from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from time import perf_counter
from typing import Protocol

from loguru import logger

from agentshield.agentguard.security_pipeline.common.contracts import AnalysisCoverage
from agentshield.agentguard.security_pipeline.common.enums import AnalysisOutcomeStatus, DetectionMode
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.evidence.promotion import FindingPromotionService
from agentshield.agentguard.security_pipeline.evidence.service import EvidenceService
from agentshield.agentguard.security_pipeline.input_context.models import UnifiedInputContext
from agentshield.agentguard.security_pipeline.input_context.safety import host_filesystem_path
from agentshield.agentguard.security_pipeline.intent import IntentAssessmentService
from agentshield.agentguard.security_pipeline.mcp.frameworks.adapters import McpFrameworkAdapter
from agentshield.agentguard.security_pipeline.mcp.source_detection.ast_engine import McpAstAnalyzer
from agentshield.agentguard.security_pipeline.mcp.source_detection.base import RULE_VERSION
from agentshield.agentguard.security_pipeline.mcp.source_detection.candidates import dynamic_candidates
from agentshield.agentguard.security_pipeline.mcp.source_detection.dependency_engine import McpDependencyAnalyzer
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    CandidateUpgradeAudit,
    EngineStatus,
    FrameworkSignatureSummary,
    McpEngineRun,
    McpSourceScanPlan,
    McpStaticScanResult,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.protocol_engine import McpProtocolAnalyzer
from agentshield.agentguard.security_pipeline.mcp.source_detection.regex_engine import McpRegexAnalyzer
from agentshield.agentguard.security_pipeline.mcp.source_detection.scope import artifact_manifest
from agentshield.agentguard.security_pipeline.mcp.source_detection.semantic_engine import (
    McpMetadataSemanticAnalyzer,
    semantic_flows,
    semantic_uncertainties,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.taint_engine import McpTaintAnalyzer
from agentshield.agentguard.security_pipeline.mcp.source_detection.yara_engine import McpYaraAnalyzer
from agentshield.agentguard.security_pipeline.supply_chain.registry import RegistryScanner


class McpSourceAnalyzer(Protocol):
    engine: AnalyzerEngine
    engine_version: str

    def analyze(self, root: Path, plan: McpSourceScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        """Analyze source without importing or executing it."""


class McpSourceDetectionService:
    def __init__(
        self,
        *,
        analyzers: Sequence[McpSourceAnalyzer] | None = None,
        framework_summaries: tuple[FrameworkSignatureSummary, ...] = (),
        evidence: EvidenceService | None = None,
        promotion: FindingPromotionService | None = None,
        intent: IntentAssessmentService | None = None,
        registry_scanner: RegistryScanner | None = None,
    ) -> None:
        self.frameworks = McpFrameworkAdapter(framework_summaries)
        self.semantic = McpMetadataSemanticAnalyzer()
        selected = tuple(
            analyzers
            or (
                McpRegexAnalyzer(),
                McpAstAnalyzer(),
                McpTaintAnalyzer(),
                McpYaraAnalyzer(),
                McpDependencyAnalyzer(registry_scanner=registry_scanner),
                McpProtocolAnalyzer(),
            )
        )
        self.analyzers = (
            selected
            if any(item.engine is AnalyzerEngine.SEMANTIC for item in selected)
            else (*selected, self.semantic)
        )
        self.evidence = evidence or EvidenceService()
        self.promotion = promotion or FindingPromotionService()
        self.intent = intent or IntentAssessmentService()

    def scan(self, context: UnifiedInputContext) -> McpStaticScanResult:
        plan = self.frameworks.build_plan(context)
        return self.scan_plan(plan)

    def scan_plan(self, plan: McpSourceScanPlan) -> McpStaticScanResult:
        """Scan a pre-partitioned deployment unit without rebuilding repository context."""

        root = host_filesystem_path(Path(plan.root))
        manifest = artifact_manifest(plan)
        included = {item.relative_path for item in manifest.records if item.included}
        scoped_plan = plan.model_copy(
            update={
                "units": tuple(item for item in plan.units if item.relative_path in included),
                "bindings": tuple(item for item in plan.bindings if item.source_file in included),
                "server_configurations": tuple(
                    item for item in plan.server_configurations if item.source_file in included
                ),
                "dependencies": tuple(
                    item for item in plan.dependencies if item.source_file in included
                ),
                "external_assets": tuple(
                    item for item in plan.external_assets if item.source_file in included
                ),
                "entry_points": tuple(
                    item for item in plan.entry_points if item.relative_path in included
                ),
            }
        )
        raw, runs = self._run(root, scoped_plan)
        raw = _deduplicate_protocol(raw, scoped_plan.server_id)
        raw = _deduplicate_raw_findings(raw)
        promotion_results = tuple(
            self.promotion.evaluate(
                item,
                self.evidence.adapters.adapt(item, task_root=root),
            )
            for item in raw
        )
        findings = tuple(
            sorted(
                self.evidence.attribute_source_symbols(
                    (item.finding for item in promotion_results),
                    task_root=root,
                ),
                key=lambda item: item.finding_id,
            )
        )
        attention_hints = tuple(
            sorted(
                (
                    item.attention_hint
                    for item in promotion_results
                    if item.attention_hint is not None
                ),
                key=lambda item: item.hint_id,
            )
        )
        evidence_facts = tuple(
            sorted(
                (
                    item.evidence_fact
                    for item in promotion_results
                    if item.evidence_fact is not None
                ),
                key=lambda item: item.fact_id,
            )
        )
        candidate_upgrades = tuple(
            CandidateUpgradeAudit(
                finding_id=item.finding.finding_id,
                upgrade_rule_id=f"proof-contract:{item.finding.rule_id}",
                added_evidence_ids=tuple(
                    evidence.evidence_id for evidence in item.finding.evidence
                ),
            )
            for item in promotion_results
            if item.finding.evidence_tier.value == "formal"
        )
        instruction_flows = semantic_flows(raw)
        scored_findings = tuple(
            finding for finding in findings if finding.evidence_tier.value == "formal"
        )
        cluster_result = self.evidence.cluster(scored_findings) if scored_findings else None
        uncertainties = semantic_uncertainties(instruction_flows)
        failed = any(item.status is EngineStatus.FAILED for item in runs)
        supported_languages = {
            "configuration",
            "javascript",
            "json",
            "go",
            "powershell",
            "python",
            "shell",
            "text",
            "toml",
            "typescript",
            "yaml",
        }
        total_units = len(scoped_plan.units)
        supported_units = sum(
            unit.language in supported_languages for unit in scoped_plan.units
        )
        coverage_ratio = supported_units / total_units if total_units else 1.0
        production_units = tuple(unit for unit in scoped_plan.units if unit.executable)
        production_supported = sum(
            unit.language in supported_languages for unit in production_units
        )
        production_ratio = (
            production_supported / len(production_units) if production_units else 1.0
        )
        intent_assessment = self.intent.assess(
            target_hash=scoped_plan.target_hash,
            findings=scored_findings,
            uncertainties=uncertainties,
            coverage=AnalysisCoverage(
                overall=coverage_ratio,
                production_entry=production_ratio,
                automatic_entry=production_ratio,
                documentation=coverage_ratio,
                supported_units=supported_units,
                total_units=total_units,
                unsupported_languages=tuple(
                    sorted(
                        {
                            unit.language
                            for unit in scoped_plan.units
                            if unit.language not in supported_languages
                        }
                    )
                ),
                decision_critical_unresolved_count=0,
            ),
            analysis_status=(
                AnalysisOutcomeStatus.PARTIAL if failed else AnalysisOutcomeStatus.OK
            ),
        )
        return McpStaticScanResult(
            target_hash=scoped_plan.target_hash,
            plan=scoped_plan,
            raw_findings=raw,
            findings=findings,
            dynamic_candidates=dynamic_candidates(raw),
            engine_runs=tuple(
                item.model_copy(
                    update={
                        "normalized_finding_count": sum(
                            finding.engine.value == item.engine for finding in findings
                        )
                    }
                )
                for item in sorted(runs, key=lambda item: item.engine)
            ),
            cluster_result=cluster_result,
            artifact_manifest=manifest,
            instruction_flows=instruction_flows,
            uncertainty_assessments=uncertainties,
            attention_hints=attention_hints,
            evidence_facts=evidence_facts,
            candidate_upgrades=candidate_upgrades,
            intent_assessment=intent_assessment,
        )

    def scan_repository(
        self,
        context: UnifiedInputContext,
        *,
        budget: object | None = None,
        detection_mode: DetectionMode = DetectionMode.ENFORCED_GATE,
    ) -> object:
        """Discover and scan all deployment units while keeping the legacy API intact."""

        from agentshield.agentguard.security_pipeline.mcp.source_detection.repository import (
            McpRepositoryScanCoordinator,
            RepositoryScanBudget,
        )

        plan = self.frameworks.build_plan(context)
        effective = budget if isinstance(budget, RepositoryScanBudget) else None
        return McpRepositoryScanCoordinator(self).scan_plan(
            plan,
            budget=effective,
            detection_mode=detection_mode,
        )

    def _run(
        self,
        root: Path,
        plan: McpSourceScanPlan,
    ) -> tuple[tuple[RawAnalyzerFinding, ...], tuple[McpEngineRun, ...]]:
        findings: list[RawAnalyzerFinding] = []
        runs: list[McpEngineRun] = []
        with ThreadPoolExecutor(max_workers=max(1, len(self.analyzers))) as executor:
            pending = {
                executor.submit(analyzer.analyze, root, plan): (analyzer, perf_counter())
                for analyzer in self.analyzers
            }
            for future in as_completed(pending):
                analyzer, started = pending[future]
                elapsed = (perf_counter() - started) * 1000
                try:
                    analyzer_findings = future.result()
                except Exception as error:
                    logger.warning(
                        "M05 analyzer failed engine={} error_type={}",
                        analyzer.engine.value,
                        type(error).__name__,
                    )
                    runs.append(
                        McpEngineRun(
                            engine=analyzer.engine.value,
                            engine_version=analyzer.engine_version,
                            rule_version=RULE_VERSION,
                            status=EngineStatus.FAILED,
                            elapsed_ms=elapsed,
                            finding_count=0,
                            raw_hit_count=0,
                            error_type=type(error).__name__,
                        )
                    )
                    continue
                findings.extend(analyzer_findings)
                runs.append(
                    McpEngineRun(
                        engine=analyzer.engine.value,
                        engine_version=analyzer.engine_version,
                        rule_version=RULE_VERSION,
                        status=EngineStatus.COMPLETED,
                        elapsed_ms=elapsed,
                        finding_count=len(analyzer_findings),
                        raw_hit_count=len(analyzer_findings),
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


def _deduplicate_protocol(
    findings: tuple[RawAnalyzerFinding, ...],
    server_id: str | None,
) -> tuple[RawAnalyzerFinding, ...]:
    """Merge repeated protocol facts while preserving every source coordinate."""

    grouped: dict[tuple[str, str, str, str], list[RawAnalyzerFinding]] = {}
    passthrough: list[RawAnalyzerFinding] = []
    for finding in findings:
        if finding.engine is not AnalyzerEngine.PROTOCOL:
            passthrough.append(finding)
            continue
        object_reference = finding.raw_location.object_reference or "server"
        transport = str(finding.raw_payload.get("transport_kind") or finding.external_target or "")
        key = (
            server_id or finding.target_hash,
            finding.rule_id,
            finding.root_cause,
            f"{object_reference}:{transport}",
        )
        grouped.setdefault(key, []).append(finding)
    merged: list[RawAnalyzerFinding] = []
    for entries in grouped.values():
        ordered = sorted(
            entries,
            key=lambda item: (
                item.raw_location.path or "",
                item.raw_location.line or 0,
            ),
        )
        primary = ordered[0]
        locations = [
            {
                "path": item.raw_location.path,
                "line": item.raw_location.line,
            }
            for item in ordered
        ]
        merged.append(
            primary.model_copy(
                update={
                    "raw_payload": {
                        **primary.raw_payload,
                        "evidence_locations": locations,
                        "occurrence_count": len(ordered),
                    }
                }
            )
        )
    return tuple(
        sorted(
            (*passthrough, *merged),
            key=lambda item: (
                item.engine,
                item.rule_id,
                item.raw_location.path or "",
                item.raw_location.line or 0,
            ),
        )
    )


def _deduplicate_raw_findings(
    findings: tuple[RawAnalyzerFinding, ...],
) -> tuple[RawAnalyzerFinding, ...]:
    """Collapse exact analyzer duplicates before evidence IDs and Findings are created.

    The key deliberately keeps engine, rule, object, source and sink coordinates.  It
    therefore removes repeated emission of the same fact without conflating independent
    engines or distinct attack paths.  All observed coordinates and signals remain in
    the surviving raw evidence payload for auditability.
    """

    grouped: dict[tuple[object, ...], list[RawAnalyzerFinding]] = {}
    for finding in findings:
        path = finding.taint_path
        key = (
            finding.engine,
            finding.rule_id,
            finding.root_cause,
            finding.affected_asset,
            finding.external_target or "",
            finding.entry_location or "",
            finding.raw_location.path or "",
            finding.raw_location.line or 0,
            finding.raw_location.column or 0,
            finding.raw_location.symbol or "",
            finding.raw_location.object_reference or "",
            str(finding.raw_payload.get("tool_name") or ""),
            str(finding.raw_payload.get("parameter") or ""),
            path.source.location if path is not None else "",
            path.sink.location if path is not None else "",
            path.sink.endpoint_type if path is not None else "",
        )
        grouped.setdefault(key, []).append(finding)

    merged: list[RawAnalyzerFinding] = []
    for entries in grouped.values():
        ordered = sorted(
            entries,
            key=lambda item: (
                -item.calibrated_confidence,
                -item.raw_confidence,
                item.raw_excerpt,
            ),
        )
        primary = ordered[0]
        if len(ordered) == 1:
            merged.append(primary)
            continue
        signals = tuple(
            sorted(
                {
                    str(signal)
                    for item in ordered
                    for signal in (
                        item.raw_payload.get("signals")
                        if isinstance(item.raw_payload.get("signals"), list)
                        else ()
                    )
                }
            )
        )
        payload = {
            **primary.raw_payload,
            "deduplicated_occurrence_count": len(ordered),
            "evidence_locations": [
                {
                    "path": item.raw_location.path,
                    "line": item.raw_location.line,
                    "column": item.raw_location.column,
                }
                for item in ordered
            ],
        }
        if signals:
            payload["signals"] = list(signals)
        merged.append(primary.model_copy(update={"raw_payload": payload}))

    return tuple(
        sorted(
            merged,
            key=lambda item: (
                item.engine,
                item.rule_id,
                item.raw_location.path or "",
                item.raw_location.line or 0,
            ),
        )
    )
