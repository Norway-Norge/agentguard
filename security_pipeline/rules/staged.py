"""Governed stage and authority metadata for MCP detection rules."""

from __future__ import annotations

import fnmatch
import re
from enum import StrEnum
from pathlib import Path
from typing import Any, cast

import yaml  # type: ignore[import-untyped]
from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine, EvidenceTier
from agentshield.agentguard.security_pipeline.evidence.proof import ProofContract


class DetectionStage(StrEnum):
    STATIC_ATTENTION = "static_attention"
    STATIC_FACT = "static_fact"
    STATIC_PROOF = "static_proof"
    METADATA_CONTRACT = "metadata_contract"
    RUNTIME_POLICY = "runtime_policy"
    DYNAMIC_ORACLE = "dynamic_oracle"


class RuleAuthority(StrEnum):
    HINT = "hint"
    FACT = "fact"
    CANDIDATE = "candidate"
    PROOF_CAPABLE = "proof_capable"
    RUNTIME_ENFORCEMENT = "runtime_enforcement"
    ORACLE = "oracle"


class StagedRulePolicy(ContractModel):
    policy_id: str = Field(min_length=1)
    rule_pattern: str = Field(min_length=1)
    allowed_engines: tuple[AnalyzerEngine, ...] = Field(min_length=1)
    stage: DetectionStage
    authority: RuleAuthority
    initial_output: EvidenceTier
    proof_contract: ProofContract
    requested_checks: tuple[str, ...] = ()
    hard_block_eligible: bool = False
    contributes_to_score_when: EvidenceTier | None = EvidenceTier.FORMAL
    dynamic_validation_recommended: bool = False

    @model_validator(mode="after")
    def validate_authority_boundary(self) -> StagedRulePolicy:
        allowed = {
            RuleAuthority.HINT: {EvidenceTier.ATTENTION},
            RuleAuthority.FACT: {EvidenceTier.CANDIDATE},
            RuleAuthority.CANDIDATE: {EvidenceTier.CANDIDATE},
            RuleAuthority.PROOF_CAPABLE: {EvidenceTier.CANDIDATE},
            RuleAuthority.RUNTIME_ENFORCEMENT: {EvidenceTier.CANDIDATE},
            RuleAuthority.ORACLE: {EvidenceTier.CANDIDATE},
        }
        if self.initial_output not in allowed[self.authority]:
            raise ValueError("initial output exceeds the rule authority")
        if self.hard_block_eligible and self.authority not in {
            RuleAuthority.PROOF_CAPABLE,
            RuleAuthority.ORACLE,
        }:
            raise ValueError("only proof-capable or Oracle rules may be hard-block eligible")
        if self.authority in {RuleAuthority.HINT, RuleAuthority.FACT} and (
            self.contributes_to_score_when is not None or self.hard_block_eligible
        ):
            raise ValueError("hints and facts cannot score or trigger a hard block")
        if (
            self.stage is DetectionStage.STATIC_ATTENTION
            and self.authority is not RuleAuthority.HINT
        ):
            raise ValueError("static attention rules must emit hints")
        return self


_IDENTITY_PATTERNS = (
    re.compile(r"(?:^|[/\\])range(?:[/\\]|$)", re.IGNORECASE),
    re.compile(r"\bchallenge[-_ ]?\d+\b", re.IGNORECASE),
    re.compile(r"\b[a-f0-9]{64}\b", re.IGNORECASE),
    re.compile(r"\b[A-Za-z]:[/\\]"),
    re.compile(r"\b(?:fixture|sample|case|defect)[-_]?\d+\b", re.IGNORECASE),
)


def validate_generic_rule_text(text: str) -> None:
    for pattern in _IDENTITY_PATTERNS:
        if pattern.search(text):
            raise ValueError("governed rule contains target-specific identity data")


class StagedRuleRegistry:
    """Load generic rule authority metadata without changing analyzer semantics."""

    def __init__(self, path: Path) -> None:
        self.path = path.resolve()
        self._policies = self._load()

    @property
    def policies(self) -> tuple[StagedRulePolicy, ...]:
        return self._policies

    def policy_for(self, rule_id: str) -> StagedRulePolicy:
        matches = [
            policy for policy in self._policies if fnmatch.fnmatchcase(rule_id, policy.rule_pattern)
        ]
        if not matches:
            raise ValueError(f"no staged rule policy covers {rule_id}")
        return max(
            matches,
            key=lambda item: len(item.rule_pattern.replace("*", "").replace("?", "")),
        )

    def _load(self) -> tuple[StagedRulePolicy, ...]:
        try:
            text = self.path.read_text(encoding="utf-8")
            document = yaml.safe_load(text)
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            raise ValueError(f"cannot load staged rule policies: {exc}") from exc
        validate_generic_rule_text(text)
        if not isinstance(document, dict):
            raise ValueError("staged rule policy document must be a mapping")
        if document.get("registry_scope") != "staged_detection":
            raise ValueError("staged rule policy requires registry_scope=staged_detection")
        if document.get("document_type") != "staged_detection_rules":
            raise ValueError("unsupported staged rule policy document")
        items = document.get("items")
        if not isinstance(items, list) or not items:
            raise ValueError("staged rule policy requires a non-empty items list")
        policies = tuple(
            StagedRulePolicy.model_validate(cast(dict[str, Any], item)) for item in items
        )
        ids = [item.policy_id for item in policies]
        if len(ids) != len(set(ids)):
            raise ValueError("staged policy_id must be unique")
        if not any(item.rule_pattern == "M-*" for item in policies):
            raise ValueError("staged MCP policy requires an M-* fallback")
        return policies


def built_in_staged_registry() -> StagedRuleRegistry:
    from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT

    return StagedRuleRegistry(BUILTIN_RULE_ROOT / "mcp" / "stages" / "policies.yaml")


__all__ = [
    "DetectionStage",
    "RuleAuthority",
    "StagedRulePolicy",
    "StagedRuleRegistry",
    "built_in_staged_registry",
    "validate_generic_rule_text",
]
