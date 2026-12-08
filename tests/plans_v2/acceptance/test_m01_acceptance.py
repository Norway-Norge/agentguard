from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from agentshield.agentguard.security_pipeline.common.dependencies import MODULES
from agentshield.agentguard.security_pipeline.common.enums import ImplementationStatus, ModuleId, TargetType
from agentshield.agentguard.security_pipeline.input_context import (
    InputContextService,
    RemoteAuthorization,
    RemoteTargetRequest,
)


def test_all_three_input_modes_generate_unified_context(
    tmp_path: Path, skill_source: Path, mcp_source: Path
) -> None:
    service = InputContextService(dns_resolver=lambda _: ("203.0.113.20",))
    skill = service.prepare_local(
        skill_source, tmp_path / "skill-tasks", rule_config_version="rules-1"
    )
    source = service.prepare_local(
        mcp_source,
        tmp_path / "source-tasks",
        target_type=TargetType.MCP_SOURCE,
        rule_config_version="rules-1",
    )
    now = datetime(2026, 7, 20, tzinfo=UTC)
    remote, _ = service.prepare_remote(
        RemoteTargetRequest(
            url="https://mcp.example.test/rpc",
            transport="sse",
            authorization=RemoteAuthorization(
                authorization_id="approved",
                credential_reference="secret://mcp/token",
                allowed_hosts=("mcp.example.test",),
                valid_from=now - timedelta(minutes=1),
                valid_until=now + timedelta(minutes=1),
            ),
            threat_profile="safe",
            call_budget=2,
            execution_policy_reference="policy://minimal",
        ),
        rule_config_version="rules-1",
        now=now,
    )
    assert skill.skill is not None and skill.inventory is not None
    assert source.mcp_source is not None and source.inventory is not None
    assert remote.mcp_remote is not None and remote.inventory is None
    assert {item.resolved_input.target_type for item in (skill, source, remote)} == {
        TargetType.SKILL,
        TargetType.MCP_SOURCE,
        TargetType.MCP_REMOTE,
    }


def test_m01_registry_status_matches_accepted_implementation() -> None:
    module = next(item for item in MODULES if item.module_id is ModuleId.M01)
    assert module.status is ImplementationStatus.IMPLEMENTATION_COMPLETE
    assert set(module.outputs) == {
        "ResolvedInput",
        "AssetInventory",
        "SkillContext",
        "McpSourceContext",
        "McpRemoteContext",
    }


def test_m01_plan_contains_six_step_and_six_module_acceptance_items() -> None:
    root = Path(__file__).resolve().parents[3]
    plan = (
        root
        / "docs"
        / "superpowers"
        / "plans-v2"
        / "01_统一输入与上下文建模"
        / "统一输入与上下文建模_实施方案_V1.1.md"
    ).read_text(encoding="utf-8")
    assert plan.count("### 本步骤验收标准") == 6
    table = plan.split("## 3. 子模块功能验收标准", maxsplit=1)[1]
    acceptance_rows = [
        line
        for line in table.splitlines()
        if line.startswith("| ") and not line.startswith("| 验收项") and not line.startswith("|---")
    ]
    assert len(acceptance_rows) == 6
