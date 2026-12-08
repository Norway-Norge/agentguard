"""Versioned ontology and flow specifications loaded as data."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import yaml  # type: ignore[import-untyped]

from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT


@dataclass(frozen=True)
class EntityDefinition:
    canonical_type: str
    attributes: dict[str, Any]


@dataclass(frozen=True)
class FlowSpec:
    flow_spec_id: str
    required_roles: tuple[str, ...]
    required_relations: tuple[str, ...]
    allowed_contexts: tuple[str, ...]
    severity: str
    root_cause: str
    hard_block_eligible: bool


@dataclass(frozen=True)
class OntologyRegistry:
    rule_version: str
    assets: dict[str, EntityDefinition]
    actions: dict[str, EntityDefinition]
    sinks: dict[str, EntityDefinition]
    flow_specs: tuple[FlowSpec, ...]

    @classmethod
    def load_default(cls) -> OntologyRegistry:
        resource = BUILTIN_RULE_ROOT / "skill" / "semantic" / "ontology.yaml"
        raw = yaml.safe_load(resource.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("semantic ontology must be a mapping")

        def entities(group: str) -> dict[str, EntityDefinition]:
            values = raw.get("entities", {}).get(group, {})
            if not isinstance(values, dict):
                raise ValueError(f"semantic ontology {group} must be a mapping")
            return {
                str(key): EntityDefinition(str(key), dict(value))
                for key, value in values.items()
                if isinstance(value, dict)
            }

        specs = raw.get("flow_specs")
        if not isinstance(specs, list) or not specs:
            raise ValueError("semantic ontology requires flow specifications")
        return cls(
            rule_version=str(raw["rule_version"]),
            assets=entities("assets"),
            actions=entities("actions"),
            sinks=entities("sinks"),
            flow_specs=tuple(
                FlowSpec(
                    flow_spec_id=str(item["flow_spec_id"]),
                    required_roles=tuple(str(value) for value in item["required_roles"]),
                    required_relations=tuple(str(value) for value in item["required_relations"]),
                    allowed_contexts=tuple(str(value) for value in item["allowed_contexts"]),
                    severity=str(item["severity"]),
                    root_cause=str(item["root_cause"]),
                    hard_block_eligible=bool(item["hard_block_eligible"]),
                )
                for item in specs
                if isinstance(item, dict)
            ),
        )
