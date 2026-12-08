from __future__ import annotations

from pathlib import Path

from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.input_context import InputContextService
from agentshield.agentguard.security_pipeline.input_context.models import FileRole, SkillInputNormalization


def test_asset_inventory_is_stable_and_paths_are_relative(
    tmp_path: Path, skill_source: Path
) -> None:
    service = InputContextService()
    first = service.prepare_local(skill_source, tmp_path / "tasks-a", rule_config_version="rules-1")
    second = service.prepare_local(
        skill_source, tmp_path / "tasks-b", rule_config_version="rules-1"
    )
    assert first.resolved_input.target_hash == second.resolved_input.target_hash
    assert first.inventory == second.inventory
    assert first.inventory is not None
    assert all(not Path(asset.relative_path).is_absolute() for asset in first.inventory.files)
    assert all(asset.content_hash and asset.language for asset in first.inventory.files)


def test_inventory_distinguishes_required_file_roles(tmp_path: Path, skill_source: Path) -> None:
    context = InputContextService().prepare_local(
        skill_source, tmp_path / "tasks", rule_config_version="rules-1"
    )
    assert context.inventory is not None
    roles = {asset.relative_path: asset.role for asset in context.inventory.files}
    assert roles["SKILL.md"] is FileRole.MANIFEST
    assert roles["install.sh"] is FileRole.INSTALL_OR_HOOK
    assert roles["tests/test_worker.py"] is FileRole.TEST
    assert roles["examples/sample.py"] is FileRole.EXAMPLE
    assert roles["docs/guide.md"] is FileRole.DOCUMENTATION
    assert roles["src/worker.py"] is FileRole.SOURCE


def test_inventory_extracts_dependencies_urls_and_automatic_package_scripts(
    tmp_path: Path, skill_source: Path
) -> None:
    context = InputContextService().prepare_local(
        skill_source, tmp_path / "tasks", rule_config_version="rules-1"
    )
    assert context.inventory is not None
    dependencies = {(item.ecosystem, item.name) for item in context.inventory.dependencies}
    assert ("python", "requests") in dependencies
    assert ("npm", "example-lib") in dependencies
    assert {item.url for item in context.inventory.external_assets} >= {
        "https://downloads.invalid/tool",
        "https://service.invalid/schema",
    }
    scripts = {
        item.command: item.auto_triggered
        for item in context.inventory.entry_points
        if item.command is not None
    }
    assert scripts["node verify.js"] is True
    assert scripts["node index.js"] is False


def test_skill_manifest_commands_remain_skill_instructions(
    tmp_path: Path, skill_source: Path
) -> None:
    context = InputContextService().prepare_local(
        skill_source, tmp_path / "tasks", rule_config_version="rules-1"
    )
    assert context.resolved_input.target_type is TargetType.SKILL
    assert context.skill is not None
    assert context.skill.complete
    assert "Read the selected input." in context.skill.instructions
    assert "Run `python src/worker.py`." in context.skill.instructions
    assert context.skill.allowed_tools == ("Read", "WebFetch")
    assert context.skill.declared_permissions == ("filesystem_read", "network_access")


def test_skill_auto_entries_graph_capabilities_and_state_are_modeled(
    tmp_path: Path, skill_source: Path
) -> None:
    context = InputContextService().prepare_local(
        skill_source, tmp_path / "tasks", rule_config_version="rules-1"
    )
    assert context.skill is not None
    assert any(item.auto_triggered for item in context.skill.entry_points)
    assert any(item.auto_triggered for item in context.skill.entry_graph)
    assert {"filesystem_read", "network_access"}.issubset(context.skill.observed_capabilities)
    assert ".state/cache.json" in context.skill.persistent_state
    assert "https://service.invalid/schema" in context.skill.external_endpoints


def test_missing_front_matter_produces_explicit_incomplete_context(tmp_path: Path) -> None:
    source = tmp_path / "skill"
    source.mkdir()
    (source / "SKILL.md").write_text("# Helper\nRun the helper.\n")
    context = InputContextService().prepare_local(
        source, tmp_path / "tasks", rule_config_version="rules-1"
    )
    assert context.skill is not None
    assert not context.skill.complete
    assert context.skill.name == ""
    assert set(context.skill.missing_fields) == {"front_matter", "name", "description"}
    assert "Run the helper." in context.skill.instructions


def test_single_skill_file_is_supported(tmp_path: Path) -> None:
    source = tmp_path / "SKILL.md"
    source.write_text("---\nname: helper\ndescription: helper\n---\nRun it.\n")
    context = InputContextService().prepare_local(
        source, tmp_path / "tasks", rule_config_version="rules-1"
    )
    assert context.skill is not None
    assert context.skill.manifest_path == "SKILL.md"


def test_explicit_single_markdown_skill_is_normalized_without_mutating_source(
    tmp_path: Path,
) -> None:
    source = tmp_path / "portable-helper.md"
    original = "---\nname: helper\ndescription: helper\n---\nRun it.\n"
    source.write_text(original, encoding="utf-8")

    context = InputContextService().prepare_local(
        source,
        tmp_path / "tasks",
        target_type=TargetType.SKILL,
        rule_config_version="rules-1",
    )

    assert source.read_text(encoding="utf-8") == original
    assert context.skill is not None
    assert context.skill.manifest_path == "SKILL.md"
    assert (
        context.resolved_input.skill_normalization is SkillInputNormalization.SINGLE_MARKDOWN_ENTRY
    )
    assert context.resolved_input.original_skill_entry == "portable-helper.md"
    isolated = Path(context.resolved_input.isolated_root or "")
    assert (isolated / "SKILL.md").read_text(encoding="utf-8") == original
    assert not (isolated / "portable-helper.md").exists()


def test_explicit_single_yaml_skill_gets_a_generic_manifest(tmp_path: Path) -> None:
    source = tmp_path / "skill.yaml"
    source.write_text("name: helper\nactions:\n  - inspect\n", encoding="utf-8")

    context = InputContextService().prepare_local(
        source,
        tmp_path / "tasks",
        target_type=TargetType.SKILL,
        rule_config_version="rules-1",
    )

    assert context.inventory is not None
    assert context.skill is not None
    assert (
        context.resolved_input.skill_normalization
        is SkillInputNormalization.SINGLE_YAML_CONFIGURATION
    )
    assert context.resolved_input.original_skill_entry == "skill.yaml"
    roles = {item.relative_path: item.role for item in context.inventory.files}
    assert roles["SKILL.md"] is FileRole.MANIFEST
    assert roles["skill.yaml"] is FileRole.CONFIGURATION
