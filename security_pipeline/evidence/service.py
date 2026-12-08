"""M02 orchestration from raw findings through clustering and evidence paths."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from agentshield.agentguard.security_pipeline.evidence.adapters import AdapterRegistry
from agentshield.agentguard.security_pipeline.evidence.cluster import RootCauseClusterer
from agentshield.agentguard.security_pipeline.evidence.fusion import StaticDynamicCorrelator
from agentshield.agentguard.security_pipeline.evidence.graph import EvidenceGraphBuilder
from agentshield.agentguard.security_pipeline.evidence.models import (
    ClusterResult,
    DynamicObservation,
    Finding,
    RawAnalyzerFinding,
)
from agentshield.agentguard.security_pipeline.evidence.symbols import (
    SourceSymbolIndex,
    attribute_finding_symbols,
)


class EvidenceService:
    def __init__(self) -> None:
        self.adapters = AdapterRegistry()
        self.clusterer = RootCauseClusterer()
        self.graph_builder = EvidenceGraphBuilder()
        self.correlator = StaticDynamicCorrelator(self.adapters)

    def normalize(
        self,
        raw_findings: Iterable[RawAnalyzerFinding],
        *,
        task_root: Path | None = None,
    ) -> tuple[Finding, ...]:
        findings = tuple(
            self.adapters.adapt(raw, task_root=task_root) for raw in raw_findings
        )
        if task_root is not None:
            findings = self.attribute_source_symbols(findings, task_root=task_root)
        return tuple(sorted(findings, key=lambda item: item.finding_id))

    @staticmethod
    def attribute_source_symbols(
        findings: Iterable[Finding],
        *,
        task_root: Path,
    ) -> tuple[Finding, ...]:
        index = SourceSymbolIndex(task_root)
        return tuple(
            attribute_finding_symbols(finding, index) for finding in findings
        )

    def fuse_dynamic(
        self,
        static_findings: Iterable[Finding],
        observations: Iterable[DynamicObservation],
        *,
        rule_version: str,
        engine_version: str,
    ) -> tuple[Finding, ...]:
        static = tuple(static_findings)
        dynamic = tuple(
            self.correlator.correlate(
                observation,
                static,
                rule_version=rule_version,
                engine_version=engine_version,
            )
            for observation in observations
        )
        return tuple(sorted((*static, *dynamic), key=lambda item: item.finding_id))

    def cluster(self, findings: Iterable[Finding]) -> ClusterResult:
        active = tuple(
            sorted((item for item in findings if item.active), key=lambda item: item.finding_id)
        )
        if not active:
            raise ValueError("at least one active Finding is required")
        clusters = self.clusterer.cluster(active)
        graph, attack_paths = self.graph_builder.build(active, clusters)
        return ClusterResult(
            target_hash=active[0].target_hash,
            active_findings=active,
            clusters=clusters,
            attack_paths=attack_paths,
            evidence_graph=graph,
            algorithm_version=self.clusterer.algorithm_version,
        )
