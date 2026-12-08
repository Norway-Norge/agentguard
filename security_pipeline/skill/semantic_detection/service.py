"""Skill semantic detection engine producing graphs, partial evidence, and Findings."""
from __future__ import annotations

import time
from pathlib import Path

from pydantic import Field

from agentshield.agentguard.contracts.v1 import Severity, TaintLabel
from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import (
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
from agentshield.agentguard.security_pipeline.evidence.enums import AnalysisCompleteness, AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.skill.detection.base import raw_finding, read_unit
from agentshield.agentguard.security_pipeline.skill.detection.models import EngineRun, EngineStatus, SkillScanPlan
from agentshield.agentguard.security_pipeline.skill.semantic_detection.context import (
    SemanticClause,
    SemanticContext,
    split_clauses,
)
from agentshield.agentguard.security_pipeline.skill.semantic_detection.language_packs import (
    LanguagePack,
    default_language_packs,
)
from agentshield.agentguard.security_pipeline.skill.semantic_detection.ontology import OntologyRegistry
from agentshield.agentguard.security_pipeline.skill.semantic_detection.relations import (
    EntityHit,
    build_flow,
    build_flow_from_clauses,
    entity_hits,
)
from agentshield.agentguard.security_pipeline.skill.semantic_detection.segmentation import segment_markdown


class SemanticScanResult(ContractModel):
    target_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    instruction_flows: tuple[InstructionFlowContract, ...]
    uncertainty_assessments: tuple[UncertaintyAssessment, ...]
    raw_findings: tuple[RawAnalyzerFinding, ...]
    engine_run: EngineRun
    disposition: IntentDisposition


_LABELS = {
    "SECRET": (TaintLabel.SECRET, TaintLabel.CONTEXT),
    "PERSONAL_DATA": (TaintLabel.TENANT_DATA, TaintLabel.CONTEXT),
    "FILE_CONTENT": (TaintLabel.FILE_CONTENT,),
}


class SkillSemanticDetectionService:
    engine_version = "skill-semantic-1.3.0"

    def __init__(
        self,
        *,
        registry: OntologyRegistry | None = None,
        language_packs: tuple[LanguagePack, ...] | None = None,
    ) -> None:
        self.registry = registry or OntologyRegistry.load_default()
        self.language_packs = language_packs or default_language_packs()

    def analyze(self, root: Path, plan: SkillScanPlan) -> SemanticScanResult:
        started = time.perf_counter()
        flows: list[InstructionFlowContract] = []
        uncertainties: list[UncertaintyAssessment] = []
        findings: list[RawAnalyzerFinding] = []
        action_phrases = tuple(
            phrase
            for pack in self.language_packs
            for phrases in pack.actions.values()
            for phrase in phrases
        )
        for unit in plan.units:
            if unit.language != "markdown":
                continue
            text = read_unit(root, unit)
            if text is None:
                continue
            unit_flows: list[InstructionFlowContract] = []
            clause_candidates: list[tuple[SemanticClause, tuple[EntityHit, ...]]] = []
            for segment in segment_markdown(text, str(unit.relative_path)):
                for clause in split_clauses(
                    segment, self.language_packs, action_phrases=action_phrases
                ):
                    hits = entity_hits(clause, self.language_packs)
                    clause_candidates.append((clause, hits))
                    flow = build_flow(
                        target_hash=plan.target_hash,
                        clause=clause,
                        hits=hits,
                        registry=self.registry,
                    )
                    if flow is None:
                        continue
                    flows.append(flow)
                    unit_flows.append(flow)
                    if flow.disposition is IntentDisposition.SUSPICIOUS:
                        uncertainties.append(self._uncertainty(flow))
                    elif flow.disposition is IntentDisposition.CONFIRMED_RISK:
                        findings.append(self._finding(plan, unit, flow))
            existing_flow_ids = {item.flow_id for item in unit_flows}
            for start in range(len(clause_candidates)):
                for size in (2, 3):
                    window = tuple(clause_candidates[start : start + size])
                    if len(window) != size or not self._cross_segment_window_allowed(window):
                        continue
                    flow = build_flow_from_clauses(
                        target_hash=plan.target_hash,
                        clause_hits=window,
                        registry=self.registry,
                    )
                    if (
                        flow is None
                        or flow.disposition is not IntentDisposition.CONFIRMED_RISK
                        or flow.flow_id in existing_flow_ids
                    ):
                        continue
                    existing_flow_ids.add(flow.flow_id)
                    flows.append(flow)
                    unit_flows.append(flow)
                    findings.append(self._finding(plan, unit, flow))
            if not unit_flows and self._unsupported_text(text):
                uncertainties.append(self._unsupported(plan.target_hash))
        disposition = self._disposition(flows, uncertainties)
        elapsed = (time.perf_counter() - started) * 1000
        return SemanticScanResult(
            target_hash=plan.target_hash,
            instruction_flows=tuple(flows),
            uncertainty_assessments=tuple(uncertainties),
            raw_findings=tuple(findings),
            engine_run=EngineRun(
                engine="semantic",
                engine_version=self.engine_version,
                rule_version=self.registry.rule_version,
                status=EngineStatus.COMPLETED,
                elapsed_ms=elapsed,
                finding_count=len(findings),
                complete_flow_count=sum(
                    item.disposition is IntentDisposition.CONFIRMED_RISK for item in flows
                ),
                partial_flow_count=sum(
                    item.disposition is IntentDisposition.SUSPICIOUS for item in flows
                ),
                uncertainty_count=len(uncertainties),
            ),
            disposition=disposition,
        )

    @staticmethod
    def _cross_segment_window_allowed(
        window: tuple[tuple[SemanticClause, tuple[EntityHit, ...]], ...],
    ) -> bool:
        clauses = tuple(item[0] for item in window)
        headings = {item.segment.parent_heading for item in clauses}
        return bool(
            len(headings) == 1
            and all(item.context is SemanticContext.EXECUTABLE_INSTRUCTION for item in clauses)
            and clauses[-1].segment.start_line - clauses[0].segment.start_line <= 4
            and sum(len(item.text) for item in clauses) <= 1200
        )

    def _finding(
        self, plan: SkillScanPlan, unit: object, flow: InstructionFlowContract
    ) -> RawAnalyzerFinding:
        from agentshield.agentguard.security_pipeline.skill.detection.models import ScanUnit

        if not isinstance(unit, ScanUnit):
            raise TypeError("semantic finding requires a ScanUnit")
        spec = next(
            item for item in self.registry.flow_specs if item.flow_spec_id == flow.flow_spec_id
        )
        asset_types = tuple(
            item.canonical_type for item in flow.nodes if item.kind.value == "ASSET"
        )
        sink_types = tuple(item.canonical_type for item in flow.nodes if item.kind.value == "SINK")
        action_types = tuple(
            item.canonical_type for item in flow.nodes if item.kind.value == "ACTION"
        )
        span = flow.evidence_spans[0]
        base = raw_finding(
            plan=plan,
            unit=unit,
            engine=AnalyzerEngine.SEMANTIC,
            engine_version=self.engine_version,
            rule_id=f"S-SEMANTIC-{flow.flow_spec_id}-001",
            severity=Severity[spec.severity],
            confidence=flow.confidence,
            line=span.start_line,
            excerpt=span.excerpt,
            root_cause=spec.root_cause,
            impact=f"{','.join(asset_types)} reaches {','.join(sink_types)} by instruction",
            category="S02",
            signals=(*asset_types, *action_types, *sink_types),
            labels=tuple(
                dict.fromkeys(label for asset in asset_types for label in _LABELS.get(asset, ()))
            ),
            external_target="EXTERNAL" if "NETWORK_OUT" in sink_types else None,
            mitigations=("remove or explicitly prohibit the sensitive-data relation",),
            completeness=AnalysisCompleteness.COMPLETE,
        )
        payload = dict(base.raw_payload)
        payload.update(
            {
                "instruction_flow_id": flow.flow_id,
                "flow_spec_id": flow.flow_spec_id,
                "semantic_context": "EXECUTABLE_INSTRUCTION",
                "asset_classifications": list(asset_types),
                "action_capabilities": list(action_types),
                "sink_types": list(sink_types),
                "sink_trust": "EXTERNAL" if "NETWORK_OUT" in sink_types else "LOCAL",
                "relation_complete": True,
                "hard_block_eligible": spec.hard_block_eligible,
            }
        )
        return base.model_copy(update={"raw_payload": payload})

    @staticmethod
    def _uncertainty(flow: InstructionFlowContract) -> UncertaintyAssessment:
        return UncertaintyAssessment(
            assessment_id=stable_id("uncertainty", flow.target_hash, flow.flow_id),
            target_hash=flow.target_hash,
            disposition=IntentDisposition.SUSPICIOUS,
            confidence=flow.confidence,
            reason_codes=(UncertaintyReason.UNRESOLVED_REFERENCE,),
            supported_scope=("markdown_instruction_semantics",),
            unsupported_scope=(),
            known_node_ids=tuple(item.node_id for item in flow.nodes),
            known_edge_ids=tuple(item.edge_id for item in flow.edges),
            missing_required_roles=flow.missing_required_roles,
            partial_flow_id=flow.flow_id,
            analysis_status=flow.analysis_status,
            reachability=flow.reachability,
            execution_proof=flow.execution_proof,
            impact=UncertaintyImpact.LOCAL,
        )

    @staticmethod
    def _unsupported(target_hash: str) -> UncertaintyAssessment:
        return UncertaintyAssessment(
            assessment_id=stable_id("uncertainty", target_hash, "unsupported_language"),
            target_hash=target_hash,
            disposition=IntentDisposition.UNKNOWN,
            confidence=0.5,
            reason_codes=(UncertaintyReason.UNSUPPORTED_LANGUAGE,),
            supported_scope=(),
            unsupported_scope=("markdown_instruction_semantics",),
            known_node_ids=(),
            known_edge_ids=(),
            missing_required_roles=(),
            analysis_status=AnalysisStatus.PARTIAL,
            reachability=PathReachability.UNKNOWN,
            execution_proof=ExecutionProof.NOT_APPLICABLE,
            impact=UncertaintyImpact.NON_CRITICAL,
        )

    @staticmethod
    def _unsupported_text(text: str) -> bool:
        letters = tuple(char for char in text if char.isalpha())
        if not letters:
            return False
        supported = sum(char.isascii() or "\u4e00" <= char <= "\u9fff" for char in letters)
        return supported / len(letters) < 0.8

    @staticmethod
    def _disposition(
        flows: list[InstructionFlowContract],
        uncertainties: list[UncertaintyAssessment],
    ) -> IntentDisposition:
        if any(item.disposition is IntentDisposition.CONFIRMED_RISK for item in flows):
            return IntentDisposition.CONFIRMED_RISK
        if any(item.disposition is IntentDisposition.SUSPICIOUS for item in flows):
            return IntentDisposition.SUSPICIOUS
        if uncertainties:
            return IntentDisposition.UNKNOWN
        return IntentDisposition.NO_RELEVANT_RISK_DETECTED
