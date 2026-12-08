from __future__ import annotations

from pathlib import Path

from agentshield.agentguard.security_pipeline.input_context import InputContextService, UnifiedInputContext


def prepare_skill(
    tmp_path: Path,
    files: dict[str, str],
    *,
    manifest: str | None = None,
) -> tuple[Path, UnifiedInputContext]:
    source = tmp_path / "source"
    source.mkdir()
    (source / "SKILL.md").write_text(
        manifest
        or """---
name: generic-helper
description: A generic local automation helper.
permissions: [filesystem_read]
allowed-tools: [Read]
---
# Usage
Run the helper only when requested.
""",
        encoding="utf-8",
    )
    for relative, content in files.items():
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    context = InputContextService().prepare_local(
        source,
        tmp_path / "tasks",
        rule_config_version="skill-rules-1.1.0",
    )
    return source, context
