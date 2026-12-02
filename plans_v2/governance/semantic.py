"""Governed semantic-rule documents and their executable test contracts."""

from __future__ import annotations

import json
from enum import StrEnum
from hashlib import sha256
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from pydantic import Field

from agentshield.agentguard.contracts.v1.base import ContractModel


class MutationExpectation(StrEnum):
    INVARIANT = "INVARIANT"
    MUST_CHANGE = "MUST_CHANGE"


class RuleTestSpec(ContractModel):
    rule_id: str = Field(min_length=1)
    schema_version: str = "1.2.0"
    positive_predicates: tuple[str, ...] = Field(min_length=1)
    destructive_predicates: tuple[str, ...] = Field(min_length=1)
    metamorphic_dimensions: dict[str, MutationExpectation] = Field(min_length=1)
    prohibited_identity_features: tuple[str, ...] = (
        "absolute_path",
        "content_hash",
        "fixture_id",
        "case_id",
        "defect_id",
        "corpus_group",
    )


class SemanticRuleBundle(ContractModel):
    bundle_version: str = "1.2.0"
    bundle_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    file_hashes: dict[str, str] = Field(min_length=1)
    rule_test_specs: tuple[RuleTestSpec, ...] = Field(min_length=1)


class SemanticRuleRegistry:
    """Validate every semantic rule document and its metamorphic test specification."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def load(self) -> SemanticRuleBundle:
        documents: list[tuple[Path, dict[str, Any]]] = []
        file_hashes: dict[str, str] = {}
        forbidden = ("fixture_id", "case_id", "defect_id", "range/", "content_hash")
        for path in sorted(self.root.rglob("*.yaml")):
            text = path.read_text(encoding="utf-8")
            document = yaml.safe_load(text)
            if not isinstance(document, dict) or document.get("registry_scope") != "plans_v2_plus":
                continue
            self._validate_document(path, document)
            governed_content = {
                key: value
                for key, value in document.items()
                if key not in {"prohibited_features", "prohibited_identity_features"}
            }
            searchable = json.dumps(governed_content, ensure_ascii=False).casefold()
            if any(marker in searchable for marker in forbidden):
                raise ValueError(
                    f"semantic rule document uses a prohibited identity feature: {path}"
                )
            relative = path.relative_to(self.root).as_posix()
            file_hashes[relative] = sha256(text.encode()).hexdigest()
            documents.append((path, document))
        tests = tuple(
            RuleTestSpec.model_validate(item)
            for _, document in documents
            for item in document.get("rule_tests", ())
            if isinstance(item, dict)
        )
        declared = {
            f"S-SEMANTIC-{item['flow_spec_id']}-001"
            for _, document in documents
            for item in document.get("flow_specs", ())
            if isinstance(item, dict) and "flow_spec_id" in item
        } | {
            str(item["policy_id"])
            for _, document in documents
            for item in document.get("policies", ())
            if isinstance(item, dict) and "policy_id" in item
        }
        tested = {item.rule_id for item in tests}
        if not declared or declared != tested:
            raise ValueError(
                "every semantic rule requires one RuleTestSpec; "
                f"missing={declared - tested}; unknown={tested - declared}"
            )
        canonical = json.dumps(file_hashes, sort_keys=True, separators=(",", ":"))
        return SemanticRuleBundle(
            bundle_hash=sha256(canonical.encode()).hexdigest(),
            file_hashes=file_hashes,
            rule_test_specs=tests,
        )

    @staticmethod
    def _validate_document(path: Path, document: dict[str, Any]) -> None:
        if document.get("schema_version") != "1.2.0":
            raise ValueError(f"semantic rule document must use Schema 1.2.0: {path}")
        variants = (
            (
                {"rule_version", "entities", "flow_specs"},
                {"schema_version", "registry_scope", "rule_version", "entities", "flow_specs"},
            ),
            (
                {"language", "assets", "actions", "sinks"},
                {
                    "schema_version",
                    "registry_scope",
                    "language",
                    "assets",
                    "actions",
                    "sinks",
                    "negations",
                    "security_terms",
                    "reference_terms",
                    "imperative_markers",
                    "pronouns",
                },
            ),
            (
                {"policy_version", "policies"},
                {"schema_version", "registry_scope", "policy_version", "policies"},
            ),
            (
                {"rule_tests"},
                {"schema_version", "registry_scope", "rule_tests"},
            ),
            (
                {"dimensions", "metamorphic_relations", "prohibited_features"},
                {
                    "schema_version",
                    "registry_scope",
                    "dimensions",
                    "metamorphic_relations",
                    "prohibited_features",
                },
            ),
        )
        matched = tuple(allowed for required, allowed in variants if required.issubset(document))
        if len(matched) != 1:
            raise ValueError(f"semantic rule document must match one schema variant: {path}")
        unknown = set(document) - matched[0]
        if unknown:
            raise ValueError(
                f"semantic rule document contains unknown fields {sorted(unknown)}: {path}"
            )
