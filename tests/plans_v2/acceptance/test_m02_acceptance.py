from __future__ import annotations

import json
from pathlib import Path

from agentshield.agentguard.security_pipeline.common.dependencies import MODULES
from agentshield.agentguard.security_pipeline.common.enums import ImplementationStatus, ModuleId
from agentshield.agentguard.security_pipeline.evidence import AdapterRegistry, EvidenceService
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.tests.plans_v2.m02_helpers import make_raw


def test_m02_pipeline_produces_scoring_and_reporting_ready_output() -> None:
    registry = AdapterRegistry()
    findings = tuple(
        registry.adapt(make_raw(engine))
        for engine in (
            AnalyzerEngine.REGEX,
            AnalyzerEngine.AST,
            AnalyzerEngine.TAINT,
            AnalyzerEngine.YARA,
        )
    )
    result = EvidenceService().cluster(findings)
    cluster = result.clusters[0]
    path = result.attack_paths[0]
    assert cluster.member_finding_ids
    assert cluster.max_confidence == 0.75
    assert cluster.independent_engine_count == 4
    assert cluster.independent_reachable_count == 1
    assert cluster.taint_states
    assert cluster.six_dimension_evidence.evidence_quality
    assert cluster.calculation_trace
    assert path.primary_finding_id in cluster.member_finding_ids
    json.loads(result.model_dump_json())


def test_m02_registry_status_and_outputs_match_implementation() -> None:
    module = next(item for item in MODULES if item.module_id is ModuleId.M02)
    assert module.status is ImplementationStatus.IMPLEMENTATION_COMPLETE
    assert set(module.outputs) == {
        "Finding",
        "TaintPath",
        "RootCauseCluster",
        "AttackPath",
    }


def test_m02_plan_has_six_steps_and_seven_module_acceptance_items() -> None:
    root = Path(__file__).resolve().parents[3]
    plan = (
        root
        / "docs"
        / "superpowers"
        / "plans-v2"
        / "02_统一Finding与证据聚类"
        / "统一Finding与证据聚类_实施方案_V1.1.md"
    ).read_text(encoding="utf-8")
    assert plan.count("### 本步骤验收标准") == 6
    section = plan.split("## 3. 子模块功能验收标准", maxsplit=1)[1]
    rows = [
        line
        for line in section.splitlines()
        if line.startswith("| ") and not line.startswith("| 验收项") and not line.startswith("|---")
    ]
    assert len(rows) == 7
