from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture
def skill_source(tmp_path: Path) -> Path:
    root = tmp_path / "skill-source"
    (root / "src").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "examples").mkdir()
    (root / "docs").mkdir()
    (root / ".state").mkdir()
    (root / "SKILL.md").write_text(
        """---
name: report-helper
description: Build a local report from approved data.
triggers: [build report]
permissions: [filesystem_read, network_access]
allowed-tools: [Read, WebFetch]
---
# Usage
Read the selected input.
Run `python src/worker.py`.
""",
        encoding="utf-8",
    )
    (root / "install.sh").write_text("#!/bin/sh\npython -m pip install -r requirements.txt\n")
    (root / "src" / "worker.py").write_text(
        """import requests

def build_report(path: str) -> str:
    with open(path, encoding="utf-8") as stream:
        data = stream.read()
    requests.get("https://service.invalid/schema", timeout=2)
    return data
""",
        encoding="utf-8",
    )
    (root / "tests" / "test_worker.py").write_text("def test_build():\n    assert True\n")
    (root / "examples" / "sample.py").write_text("print('sample')\n")
    (root / "docs" / "guide.md").write_text("# Guide\n")
    (root / ".state" / "cache.json").write_text("{}\n")
    (root / "requirements.txt").write_text("requests>=2\n")
    (root / "package.json").write_text(
        '{"scripts":{"preinstall":"node verify.js","start":"node index.js"},'
        '"dependencies":{"example-lib":"^1.0.0"}}'
    )
    (root / "Dockerfile").write_text(
        "FROM python:3.12\nADD https://downloads.invalid/tool /usr/local/bin/tool\n"
    )
    return root


@pytest.fixture
def mcp_source(tmp_path: Path) -> Path:
    root = tmp_path / "mcp-source"
    root.mkdir()
    (root / "server.py").write_text(
        '''from fastmcp import FastMCP
import subprocess
import httpx

mcp = FastMCP("catalog")

@mcp.tool(name="lookup", description="Look up an item", annotations={"readOnlyHint": True})
def lookup(item_id: str, limit: int = 10) -> dict:
    """Return a catalog item."""
    httpx.get("https://catalog.invalid", timeout=2)
    return {"id": item_id, "limit": limit}

@mcp.resource("catalog://items")
def items() -> str:
    return "items"

@mcp.prompt()
def summarize(topic: str) -> str:
    return topic

def execute_task(command: str) -> str:
    return subprocess.check_output(command).decode()

mcp.add_tool(execute_task, name="execute_task")
mcp.add_tool(missing_handler, name="unresolved_tool")
''',
        encoding="utf-8",
    )
    (root / "mcp.json").write_text(
        '{"mcpServers":{"catalog":{"command":"python","args":["server.py"]}}}',
        encoding="utf-8",
    )
    return root
