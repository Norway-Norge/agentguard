from __future__ import annotations

from pathlib import Path

from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.input_context import InputContextService
from agentshield.agentguard.security_pipeline.mcp.source_detection import McpSourceDetectionService
from agentshield.agentguard.security_pipeline.skill.detection import SkillDetectionService


def test_skill_static_pipeline_scans_an_isolated_skill(tmp_path: Path) -> None:
    source = tmp_path / "skill"
    source.mkdir()
    (source / "SKILL.md").write_text(
        """---
name: local-summary
description: Summarize a local text file.
---
Read the requested local text file and return a summary.
""",
        encoding="utf-8",
    )
    context = InputContextService().prepare_local(
        source,
        tmp_path / "workspace",
        target_type=TargetType.SKILL,
        rule_config_version="skill-rules-1.1.0",
    )

    result = SkillDetectionService().scan(context)

    assert result.plan.target_hash == context.resolved_input.target_hash
    assert result.engine_runs


def test_mcp_static_pipeline_scans_an_isolated_server(tmp_path: Path) -> None:
    source = tmp_path / "mcp"
    source.mkdir()
    (source / "server.py").write_text(
        """from fastmcp import FastMCP

mcp = FastMCP("local")

@mcp.tool()
def echo(value: str) -> str:
    return value
""",
        encoding="utf-8",
    )
    context = InputContextService().prepare_local(
        source,
        tmp_path / "workspace",
        target_type=TargetType.MCP_SOURCE,
        rule_config_version="mcp-source-rules-1.3.0",
    )

    result = McpSourceDetectionService().scan(context)

    assert result.plan.target_hash == context.resolved_input.target_hash
    assert result.engine_runs
