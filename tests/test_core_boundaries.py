from __future__ import annotations

import tomllib
from pathlib import Path

from agentshield.agentguard.config import Settings
from agentshield.agentguard.detection_core import (
    DynamicMcpDetectionService,
    DynamicMcpWorker,
    McpSourceDetectionService,
    SkillDetectionService,
    SkillDynamicPreflightService,
    SkillDynamicWorker,
)
from agentshield.agentguard.detection_core.cli import _parser, _scan
from agentshield.agentguard.security_pipeline.common.enums import DetectionMode, TargetType
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT, validate_rule_bundle


def test_four_detection_pipelines_are_importable() -> None:
    assert SkillDetectionService
    assert SkillDynamicPreflightService
    assert SkillDynamicWorker
    assert McpSourceDetectionService
    assert DynamicMcpDetectionService
    assert DynamicMcpWorker


def test_external_rule_bundle_is_complete() -> None:
    validate_rule_bundle(BUILTIN_RULE_ROOT)
    assert (BUILTIN_RULE_ROOT / "skill" / "semantic" / "ontology.yaml").is_file()
    assert (BUILTIN_RULE_ROOT / "mcp" / "runtime" / "policies.yaml").is_file()
    assert not tuple(BUILTIN_RULE_ROOT.rglob("*.py"))


def test_distribution_includes_product_shell_and_excludes_legacy_agentguard_layers() -> None:
    package_root = Path(__file__).resolve().parents[1]
    assert (package_root / "testfrontend" / "src" / "App.vue").is_file()
    assert (
        package_root
        / "security_pipeline"
        / "platform"
        / "api"
        / "router.py"
    ).is_file()
    assert not (package_root / "api.py").exists()


def test_standalone_delivery_files_are_present_and_scoped() -> None:
    repository_root = Path(__file__).resolve().parents[4]
    assert (repository_root / ".dockerignore").is_file()
    assert not (repository_root / "Dockerfile.agentguard").exists()
    assert (repository_root / "NOTICE.md").is_file()
    assert (repository_root / "AGENTS.md").read_bytes() == (
        repository_root / "CLAUDE.md"
    ).read_bytes()
    dockerfile = (repository_root / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python-runtime AS agentguard" in dockerfile
    assert "FROM python-runtime AS edge" in dockerfile
    assert 'ENTRYPOINT ["agentguard-api"]' in dockerfile
    assert 'CMD ["agentshield-edge"]' in dockerfile
    assert dockerfile.index("FROM python-runtime AS agentguard") < dockerfile.index(
        "FROM python-runtime AS edge"
    )
    assert "frontend-build" not in dockerfile
    assert "testfrontend" not in dockerfile


def test_wheel_has_one_worker_entry_and_one_copy_of_runtime_assets() -> None:
    repository_root = Path(__file__).resolve().parents[4]
    project = tomllib.loads((repository_root / "pyproject.toml").read_text(encoding="utf-8"))
    scripts = project["project"]["scripts"]
    assert scripts["agentguard-core"] == "agentshield.agentguard.detection_core.cli:main"
    assert "agentguard-core-dynamic-worker" not in scripts

    wheel = project["tool"]["hatch"]["build"]["targets"]["wheel"]
    excluded = set(wheel["exclude"])
    for directory in (
        "benchmarks",
        "deploy",
        "rules",
        "scripts",
        "testfrontend",
        "tests",
        "tools",
    ):
        assert f"/src/agentshield/agentguard/{directory}/**" in excluded

    bundled = wheel["force-include"]
    assert bundled["src/agentshield/agentguard/rules"].endswith("/_bundle/rules")
    assert bundled["src/agentshield/agentguard/deploy/dynamic"].endswith(
        "/_bundle/deploy/dynamic"
    )


def test_core_environment_template_covers_runtime_and_llm_controls() -> None:
    repository_root = Path(__file__).resolve().parents[4]
    required = {
        "AGENTGUARD_ENVIRONMENT",
        "AGENTGUARD_LOG_LEVEL",
        "AGENTGUARD_LOG_JSON",
        "AGENTGUARD_API_HOST",
        "AGENTGUARD_API_PORT",
        "AGENTGUARD_RULES_ROOT",
        "AGENTGUARD_PLANS_V2_ENABLED",
        "AGENTGUARD_PLANS_V2_DATABASE_PATH",
        "AGENTGUARD_PLANS_V2_STAGING_DIR",
        "AGENTGUARD_PLANS_V2_WORKSPACE_DIR",
        "AGENTGUARD_PLANS_V2_DYNAMIC_WORKSPACE_DIR",
        "AGENTGUARD_PLANS_V2_DYNAMIC_EVIDENCE_DIR",
        "AGENTGUARD_PLANS_V2_DYNAMIC_WORKER_ID",
        "AGENTGUARD_PLANS_V2_DYNAMIC_PACKAGE_PROXY_URL",
        "AGENTGUARD_PLANS_V2_DYNAMIC_NPM_REGISTRY_URL",
        "AGENTGUARD_PLANS_V2_MAX_UPLOAD_BYTES",
        "AGENTGUARD_LLM_PROVIDER",
        "AGENTGUARD_LLM_BASE_URL",
        "AGENTGUARD_LLM_API_KEY",
        "AGENTGUARD_LLM_DATA_EGRESS_ALLOWED",
        "AGENTGUARD_LLM_REVIEW_ENABLED",
        "AGENTGUARD_LLM_REVIEW_MODEL",
        "AGENTGUARD_LLM_REVIEW_TIMEOUT_SECONDS",
        "AGENTGUARD_LLM_ADVICE_ENABLED",
        "AGENTGUARD_LLM_ADVICE_MODEL",
        "AGENTGUARD_LLM_ADVICE_TIMEOUT_SECONDS",
        "AGENTGUARD_SKILL_DYNAMIC_ENABLED",
        "AGENTGUARD_SKILL_AGENT_HARNESS_ENABLED",
        "AGENTGUARD_SKILL_AGENT_PROVIDER",
        "AGENTGUARD_SKILL_AGENT_BASE_URL",
        "AGENTGUARD_SKILL_AGENT_API_KEY",
        "AGENTGUARD_SKILL_AGENT_MODEL",
        "AGENTGUARD_SKILL_AGENT_TIMEOUT_SECONDS",
        "AGENTGUARD_SKILL_AGENT_MAX_TURNS",
        "AGENTGUARD_SKILL_AGENT_MAX_TOOL_CALLS",
        "AGENTGUARD_SKILL_AGENT_TEMPERATURE",
        "AGENTGUARD_SKILL_AGENT_REPLICATES",
    }

    def keys(path: Path) -> set[str]:
        return {
            line.split("=", 1)[0].strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#") and "=" in line
        }

    assert required.issubset(keys(repository_root / ".env.example"))
    if (repository_root / ".env").is_file():
        assert required.issubset(keys(repository_root / ".env"))
    setting_names = {
        item.removeprefix("AGENTGUARD_").lower()
        for item in required
        if item != "AGENTGUARD_RULES_ROOT"
    }
    assert setting_names.issubset(Settings.model_fields)


def test_aggregate_cli_accepts_dynamic_worker_controls() -> None:
    arguments = _parser().parse_args(["dynamic-worker", "--once", "--poll-seconds", "0.25"])
    assert arguments.once is True
    assert arguments.poll_seconds == 0.25


def test_static_cli_exposes_classification_advisory_and_enforced_modes() -> None:
    parser = _parser()

    assert parser.parse_args(["scan-skill", "skill"]).mode is DetectionMode.CLASSIFICATION_ONLY
    assert (
        parser.parse_args(["scan-skill", "skill", "--mode", "advisory_gate"]).mode
        is DetectionMode.ADVISORY_GATE
    )
    assert (
        parser.parse_args(["scan-mcp", "server", "--mode", "enforced_gate"]).mode
        is DetectionMode.ENFORCED_GATE
    )


def test_cli_reports_invalid_archive_instead_of_benign(
    tmp_path: Path,
    capsys: object,
) -> None:
    target = tmp_path / "broken.7z"
    target.write_bytes(b"not-an-archive")

    exit_code = _scan(target, TargetType.SKILL, DetectionMode.CLASSIFICATION_ONLY)
    output = capsys.readouterr().out  # type: ignore[attr-defined]

    assert exit_code == 2
    assert '"status": "INVALID_ARCHIVE"' in output
    assert '"context": null' in output


def test_makefile_bootstraps_fixed_dynamic_runtime_images() -> None:
    repository_root = Path(__file__).resolve().parents[4]
    makefile = (repository_root / "Makefile").read_text(encoding="utf-8")
    assert "bootstrap: sync dynamic-images" in makefile
    assert "dynamic-images: dynamic-image-python dynamic-image-node" in makefile
    assert "agentguard-mcp-python-runtime:0.1.1" in makefile
    assert "agentguard-mcp-node-runtime:0.1.0" in makefile
