"""**基于数据驱动的语义化硬阻止策略评估器，无策略ID分支。**."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import yaml  # type: ignore[import-untyped]

from agentshield.agentguard.security_pipeline.evidence.models import Finding
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import (
    ClusterRiskScore,
    HardBlockCode,
    HardBlockReason,
)


@dataclass(frozen=True)
class FieldPredicate:
    field: str
    any_of: tuple[str, ...] = ()
    all_of: tuple[str, ...] = ()
    equals: str | bool | int | float | None = None

    def matches(self, payload: dict[str, Any]) -> bool:
        value = payload.get(self.field)
        values = (
            {str(item) for item in value} if isinstance(value, list | tuple | set) else {str(value)}
        )
        if self.any_of and not values.intersection(self.any_of):
            return False
        if self.all_of and not set(self.all_of).issubset(values):
            return False
        return self.equals is None or value == self.equals


@dataclass(frozen=True)
class SemanticHardBlockPolicy:
    policy_id: str
    predicates: tuple[FieldPredicate, ...]
    exclusions: tuple[FieldPredicate, ...]
    recommendation: str
    priority: int


def _predicate(raw: object) -> FieldPredicate:
    if not isinstance(raw, dict) or "field" not in raw:
        raise ValueError("semantic policy predicate must contain a field")
    return FieldPredicate(
        field=str(raw["field"]),
        any_of=tuple(str(item) for item in raw.get("any_of", ())),
        all_of=tuple(str(item) for item in raw.get("all_of", ())),
        equals=raw.get("equals"),
    )


def load_semantic_hardblock_policies() -> tuple[SemanticHardBlockPolicy, ...]:
    resource = BUILTIN_RULE_ROOT / "skill" / "semantic" / "hardblocks.policy.yaml"
    raw = yaml.safe_load(resource.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("policies"), list):
        raise ValueError("semantic Hard Block policy file is invalid")
    predicate_keys = (
        "context_predicate",
        "asset_classification_predicate",
        "action_capability_predicate",
        "sink_trust_predicate",
        "relation_predicate",
    )
    return tuple(
        SemanticHardBlockPolicy(
            policy_id=str(item["policy_id"]),
            predicates=tuple(_predicate(item[key]) for key in predicate_keys),
            exclusions=tuple(_predicate(value) for value in item.get("exclusion_predicates", ())),
            recommendation=str(item["recommendation"]),
            priority=int(item["priority"]),
        )
        for item in raw["policies"]
        if isinstance(item, dict)
    )


class SemanticHardBlockPolicyEngine:
    def __init__(self, policies: tuple[SemanticHardBlockPolicy, ...] | None = None) -> None:
        self.policies = policies or load_semantic_hardblock_policies()

    def check(
        self, score: ClusterRiskScore, members: tuple[Finding, ...]
    ) -> tuple[HardBlockReason, ...]:
        reasons: list[HardBlockReason] = []
        for policy in sorted(self.policies, key=lambda item: item.priority, reverse=True):
            matched = tuple(
                (finding, evidence)
                for finding in members
                for evidence in finding.evidence
                if all(
                    predicate.matches(evidence.normalized_payload)
                    for predicate in policy.predicates
                )
                and not any(
                    exclusion.matches(evidence.normalized_payload)
                    for exclusion in policy.exclusions
                )
            )
            if not matched:
                continue
            reasons.append(
                HardBlockReason(
                    code=HardBlockCode(policy.policy_id),
                    cluster_id=score.cluster_id,
                    finding_ids=tuple(sorted({item[0].finding_id for item in matched})),
                    evidence_ids=tuple(sorted({item[1].evidence_id for item in matched})),
                    explanation=(
                        "typed semantic policy predicates establish an executable sensitive-data "
                        "relation to an external sink"
                    ),
                )
            )
        return tuple(reasons)
