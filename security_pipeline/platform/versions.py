"""Executable rule-bundle registry used by API validation and report provenance."""

from __future__ import annotations

from pydantic import Field

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.mcp.source_detection.ast_engine import McpAstAnalyzer
from agentshield.agentguard.security_pipeline.mcp.source_detection.dependency_engine import McpDependencyAnalyzer
from agentshield.agentguard.security_pipeline.mcp.source_detection.protocol_engine import McpProtocolAnalyzer
from agentshield.agentguard.security_pipeline.mcp.source_detection.regex_engine import McpRegexAnalyzer
from agentshield.agentguard.security_pipeline.mcp.source_detection.semantic_engine import (
    McpMetadataSemanticAnalyzer,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.taint_engine import McpTaintAnalyzer
from agentshield.agentguard.security_pipeline.mcp.source_detection.yara_engine import McpYaraAnalyzer


class ExecutableRuleBundle(ContractModel):
    bundle: str = Field(min_length=1)
    targets: tuple[TargetType, ...] = Field(min_length=1)
    engines: dict[str, str] = Field(min_length=1)
    scoring: dict[str, str] = Field(min_length=1)
    schema_version: str = "1.3.0"
    enabled: bool = True


_ENGINE_VERSIONS = {
    "regex": McpRegexAnalyzer.engine_version,
    "ast": McpAstAnalyzer.engine_version,
    "dependency": McpDependencyAnalyzer.engine_version,
    "taint": McpTaintAnalyzer.engine_version,
    "protocol": McpProtocolAnalyzer.engine_version,
    "yara": McpYaraAnalyzer.engine_version,
    "semantic": McpMetadataSemanticAnalyzer.engine_version,
}
_REGISTERED_SCORING_ALIASES = {
    ("rules-1.1.0", "score-1.1.0"),
}


class ExecutableRuleBundleRegistry:
    def __init__(self, bundles: tuple[ExecutableRuleBundle, ...] | None = None) -> None:
        self._bundles = {
            item.bundle: item
            for item in (
                bundles
                or (
                    ExecutableRuleBundle(
                        bundle="rules-bundle-1.1.0",
                        targets=(TargetType.SKILL, TargetType.MCP_SOURCE, TargetType.MCP_REMOTE),
                        engines=_ENGINE_VERSIONS,
                        scoring={
                            TargetType.SKILL.value: "skill-scoring-1.1.0",
                            TargetType.MCP_SOURCE.value: "mcp-scoring-1.1.0",
                            TargetType.MCP_REMOTE.value: "mcp-scoring-1.1.0",
                        },
                    ),
                    ExecutableRuleBundle(
                        bundle="rules-1.1.0",
                        targets=(TargetType.SKILL, TargetType.MCP_SOURCE, TargetType.MCP_REMOTE),
                        engines=_ENGINE_VERSIONS,
                        scoring={
                            TargetType.SKILL.value: "skill-scoring-1.1.0",
                            TargetType.MCP_SOURCE.value: "mcp-scoring-1.1.0",
                            TargetType.MCP_REMOTE.value: "mcp-scoring-1.1.0",
                        },
                    ),
                    ExecutableRuleBundle(
                        bundle="mcp-dynamic-rules-1.1.0",
                        targets=(TargetType.MCP_REMOTE,),
                        engines=_ENGINE_VERSIONS,
                        scoring={TargetType.MCP_REMOTE.value: "mcp-scoring-1.1.0"},
                    ),
                )
            )
        }

    def list(self) -> tuple[ExecutableRuleBundle, ...]:
        return tuple(
            sorted(
                (item for item in self._bundles.values() if item.enabled),
                key=lambda item: item.bundle,
            )
        )

    def resolve(
        self,
        requested: str,
        *,
        target_type: TargetType,
        scoring_version: str,
    ) -> ExecutableRuleBundle:
        bundle = self._bundles.get(requested)
        if bundle is None or not bundle.enabled:
            raise ValueError(f"rule bundle is not registered or enabled: {requested}")
        if target_type not in bundle.targets:
            raise ValueError(f"rule bundle does not support target type: {target_type}")
        expected_scoring = bundle.scoring[target_type.value]
        if (
            scoring_version != expected_scoring
            and (requested, scoring_version) not in _REGISTERED_SCORING_ALIASES
        ):
            raise ValueError(
                f"scoring version {scoring_version} is incompatible with {requested}; "
                f"expected {expected_scoring}"
            )
        return bundle
