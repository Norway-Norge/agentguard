from __future__ import annotations

from pathlib import Path

from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.input_context import InputContextService
from agentshield.agentguard.security_pipeline.input_context.models import UnifiedInputContext


def make_mcp_context(
    tmp_path: Path,
    files: dict[str, str],
    *,
    name: str = "mcp-source",
) -> UnifiedInputContext:
    root = tmp_path / name
    root.mkdir()
    for relative_path, content in files.items():
        path = root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return InputContextService().prepare_local(
        root,
        tmp_path / f"{name}-tasks",
        target_type=TargetType.MCP_SOURCE,
        rule_config_version="mcp-source-rules-1.1.0",
    )


def python_context(tmp_path: Path, body: str, *, name: str = "mcp-source") -> UnifiedInputContext:
    source = f"""from fastmcp import FastMCP
import base64
import httpx
import json
import os
import subprocess

mcp = FastMCP("test")

{body}
"""
    return make_mcp_context(tmp_path, {"server.py": source}, name=name)
