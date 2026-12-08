from __future__ import annotations

from pathlib import Path

from agentshield.agentguard.security_pipeline.common.dependencies import (
    CAPABILITY_OWNERSHIP,
    DATA_CONTRACTS,
    MODULES,
    PIPELINES,
    topological_runtime_order,
    validate_architecture,
)
from agentshield.agentguard.security_pipeline.common.enums import ModuleId, TargetType
from agentshield.agentguard.security_pipeline.common.orchestrator import PipelinePlanner


def test_architecture_registry_is_valid() -> None:
    report = validate_architecture()
    assert report.is_valid, report.issues


def test_total_plan_sections_have_exactly_one_owner() -> None:
    ids = [item.capability_id for item in CAPABILITY_OWNERSHIP]
    expected = {
        *(f"chapter_{number}" for number in range(1, 13)),
        *(f"appendix_{letter}" for letter in "ABCD"),
    }
    assert set(ids) == expected
    assert len(ids) == len(expected)


def test_every_cross_module_contract_has_a_single_owner_and_endpoints() -> None:
    names = [contract.name for contract in DATA_CONTRACTS]
    assert len(names) == len(set(names))
    assert all(contract.producers for contract in DATA_CONTRACTS)
    assert all(contract.consumers for contract in DATA_CONTRACTS)


def test_every_module_output_is_a_registered_contract() -> None:
    contract_names = {contract.name for contract in DATA_CONTRACTS}
    for module in MODULES:
        assert set(module.outputs).issubset(contract_names), module.module_id


def test_runtime_dependencies_are_acyclic() -> None:
    order = topological_runtime_order()
    assert order
    assert order.index(ModuleId.M01) < order.index(ModuleId.M03)
    assert order.index(ModuleId.M03) < order.index(ModuleId.M02)
    assert order.index(ModuleId.M02) < order.index(ModuleId.M04)
    assert order.index(ModuleId.M04) < order.index(ModuleId.M09)


def test_detection_pipelines_cannot_bypass_finding_normalization() -> None:
    for pipeline in PIPELINES:
        for include_optional in (False, True):
            stages = pipeline.materialized_stages(include_optional=include_optional)
            gate = ModuleId.M04 if pipeline.target_type is TargetType.SKILL else ModuleId.M07
            assert stages[0] is ModuleId.M01
            assert stages.count(ModuleId.M02) == 1
            assert stages.index(ModuleId.M02) < stages.index(gate)
            assert stages[-1] is ModuleId.M09


def test_optional_mcp_dynamic_evidence_runs_before_m02() -> None:
    source_plan = PipelinePlanner().plan(
        target_type=TargetType.MCP_SOURCE,
        target_hash="d" * 64,
        rule_version="mcp-rules-1.1.0",
        include_optional=True,
    )
    assert source_plan.stages == (
        ModuleId.M01,
        ModuleId.M05,
        ModuleId.M06,
        ModuleId.M02,
        ModuleId.M07,
        ModuleId.M09,
    )

    remote_plan = PipelinePlanner().plan(
        target_type=TargetType.MCP_REMOTE,
        target_hash="e" * 64,
        rule_version="mcp-rules-1.1.0",
        include_optional=True,
    )
    assert remote_plan.stages == source_plan.stages


def test_skill_and_mcp_share_one_taint_contract() -> None:
    contracts = [contract for contract in DATA_CONTRACTS if contract.name == "TaintPath"]
    assert len(contracts) == 1
    contract = contracts[0]
    assert {ModuleId.M03, ModuleId.M05}.issubset(contract.producers)
    assert {ModuleId.M02, ModuleId.M04, ModuleId.M07, ModuleId.M09}.issubset(contract.consumers)


def test_planner_preserves_hash_rule_version_and_contract_versions() -> None:
    plan = PipelinePlanner().plan(
        target_type=TargetType.SKILL,
        target_hash="c" * 64,
        rule_version="skill-rules-1.1.0",
    )

    assert plan.trace_context.target_hash == "c" * 64
    assert plan.trace_context.rule_version == "skill-rules-1.1.0"
    assert plan.trace_context.calculation_trace
    assert plan.contract_versions["TaintPath"] == "1.1.0"


def test_failure_is_located_without_hiding_behind_total_score() -> None:
    failure = PipelinePlanner.locate_failure(
        module_id=ModuleId.M03,
        step="Step 4",
        reason_code="taint_budget_exceeded",
        interface="TaintPath",
        rule_id="S-TAINT-EXEC-001",
    )

    assert failure.module_id is ModuleId.M03
    assert failure.step == "Step 4"
    assert failure.rule_id == "S-TAINT-EXEC-001"


def test_accepted_modules_are_marked_complete() -> None:
    completed = [module.module_id for module in MODULES if module.status.value.endswith("complete")]
    assert completed == [
        ModuleId.M00,
        ModuleId.M01,
        ModuleId.M02,
        ModuleId.M03,
        ModuleId.M04,
        ModuleId.M05,
        ModuleId.M06,
        ModuleId.M07,
        ModuleId.M08,
        ModuleId.M09,
        ModuleId.M10,
    ]


def test_completed_module_directories_do_not_retain_placeholder_only_scaffolds() -> None:
    package_root = Path(__file__).parents[3] / "security_pipeline"
    completed_roots = (
        package_root / "common",
        package_root / "input_context",
        package_root / "evidence",
        package_root / "skill",
        package_root / "mcp",
        package_root / "governance",
        package_root / "rules",
        package_root / "platform",
        package_root / "acceptance",
    )
    placeholders = [
        path.relative_to(package_root)
        for root in completed_roots
        for path in root.rglob(".gitkeep")
    ]
    assert placeholders == []
    assert not (package_root.parent / "plans-v2").exists()
