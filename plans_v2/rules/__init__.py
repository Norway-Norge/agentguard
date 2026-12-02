"""External governed rule-bundle location for the detection core."""

import os
from pathlib import Path

from agentshield.agentguard.plans_v2.governance.semantic import SemanticRuleRegistry
from agentshield.agentguard.plans_v2.rules.staged import (
    DetectionStage,
    RuleAuthority,
    StagedRulePolicy,
    StagedRuleRegistry,
    built_in_staged_registry,
)

_REQUIRED_RULE_FILES = (
    "common/schema/rule.schema.json",
    "common/intent-projection.yaml",
    "skill/static/regex/deterministic.yaml",
    "skill/static/ast/reachable.yaml",
    "skill/static/dependency/verified.yaml",
    "skill/semantic/ontology.yaml",
    "skill/semantic/en.yaml",
    "skill/semantic/zh.yaml",
    "skill/semantic/hardblocks.policy.yaml",
    "skill/static/taint/sources.yaml",
    "skill/static/taint/sinks.yaml",
    "skill/static/taint/transforms.yaml",
    "skill/static/taint/guards.yaml",
    "skill/static/taint/sanitizers.yaml",
    "skill/static/taint/declassifiers.yaml",
    "skill/static/taint/summaries.yaml",
    "skill/static/taint/risk_matrix.yaml",
    "skill/static/yara/supply_chain.yar",
    "mcp/regex/deterministic.yaml",
    "mcp/ast/reachable.yaml",
    "mcp/taint/sources.yaml",
    "mcp/taint/sinks.yaml",
    "mcp/taint/transforms.yaml",
    "mcp/taint/guards.yaml",
    "mcp/taint/sanitizers.yaml",
    "mcp/taint/declassifiers.yaml",
    "mcp/taint/summaries.yaml",
    "mcp/taint/risk_matrix.yaml",
    "mcp/yara/implementation.yar",
    "mcp/protocol/contract.yaml",
    "mcp/dynamic/rules.yaml",
    "mcp/dynamic/transcript.yaml",
    "mcp/config/deterministic.yaml",
    "mcp/dynamic/templates.yaml",
    "mcp/runtime/policies.yaml",
    "mcp/stages/policies.yaml",
    "scoring/skill_v2.yaml",
    "scoring/mcp_v1.yaml",
)


def _default_rule_root() -> Path:
    configured = os.getenv("AGENTGUARD_RULES_ROOT")
    if configured:
        return Path(configured).expanduser().resolve()
    package_root = Path(__file__).resolve().parents[2]
    source_bundle = (package_root / "rules").resolve()
    if source_bundle.is_dir():
        return source_bundle
    return (
        package_root
        / "detection_core"
        / "_bundle"
        / "rules"
    ).resolve()


def validate_rule_bundle(root: Path) -> None:
    resolved = root.resolve()
    missing = tuple(item for item in _REQUIRED_RULE_FILES if not (resolved / item).is_file())
    if missing:
        raise ValueError("rule bundle is incomplete: " + ", ".join(missing))
    SemanticRuleRegistry(resolved).load()


BUILTIN_RULE_ROOT = _default_rule_root()
validate_rule_bundle(BUILTIN_RULE_ROOT)

__all__ = [
    "BUILTIN_RULE_ROOT",
    "DetectionStage",
    "RuleAuthority",
    "StagedRulePolicy",
    "StagedRuleRegistry",
    "built_in_staged_registry",
    "validate_rule_bundle",
]
