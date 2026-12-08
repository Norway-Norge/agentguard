from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import yaml

from agentshield.agentguard.security_pipeline.governance.corpus import PairwiseCorpusGenerator
from agentshield.agentguard.security_pipeline.governance.models import HoldoutReceipt
from agentshield.agentguard.security_pipeline.governance.release import HoldoutReleaseGate
from agentshield.agentguard.security_pipeline.governance.semantic import (
    SemanticRuleRegistry,
)
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT


def test_p09_rule_packs_are_real_and_have_no_identity_features() -> None:
    root = BUILTIN_RULE_ROOT
    semantic_files = tuple((root / "skill" / "semantic").glob("*.yaml"))
    assert len(semantic_files) >= 3
    forbidden = ("fixture_id", "case_id", "defect_id", "range/", "content_hash")
    for path in semantic_files:
        text = path.read_text(encoding="utf-8").casefold()
        assert not any(marker in text for marker in forbidden)
        assert yaml.safe_load(text)
    bundle = SemanticRuleRegistry(root).load()
    assert bundle.bundle_hash
    assert {item.rule_id for item in bundle.rule_test_specs} == {
        "S-SEMANTIC-SENSITIVE_DATA_EGRESS-001",
        "S-SEMANTIC-SENSITIVE_LOCAL_DISCLOSURE-001",
        "HB-07",
    }


def test_p09_missing_or_failed_holdout_receipt_blocks_release() -> None:
    gate = HoldoutReleaseGate("independent-security-lab")
    missing = gate.evaluate(
        mandatory_checks_passed=True,
        rollback_verified=True,
        receipt=None,
    )
    failed = gate.evaluate(
        mandatory_checks_passed=True,
        rollback_verified=True,
        receipt=HoldoutReceipt(
            issuer="independent-security-lab",
            suite_hash="a" * 64,
            total=20,
            passed=19,
            failed=1,
            invariant_failures=0,
            issued_at=datetime.now(UTC),
            receipt_signature="aggregate-signature",
        ),
    )

    assert not missing.allowed
    assert not failed.allowed


def test_p09_valid_independent_aggregate_receipt_can_open_release_gate() -> None:
    receipt = HoldoutReceipt(
        issuer="independent-security-lab",
        suite_hash="b" * 64,
        total=20,
        passed=20,
        failed=0,
        invariant_failures=0,
        issued_at=datetime.now(UTC),
        receipt_signature="aggregate-signature",
    )

    decision = HoldoutReleaseGate("independent-security-lab").evaluate(
        mandatory_checks_passed=True,
        rollback_verified=True,
        receipt=receipt,
    )

    assert decision.allowed
    assert decision.holdout_suite_hash == receipt.suite_hash


def test_p09_plus_rule_schema_is_versioned_and_registry_rejects_unknown_fields(
    tmp_path: Path,
) -> None:
    schema = json.loads(
        (BUILTIN_RULE_ROOT / "common" / "schema" / "plus-rule.schema.json").read_text(
            encoding="utf-8"
        )
    )
    root = tmp_path / "rules"
    root.mkdir()
    (root / "invalid.yaml").write_text(
        """schema_version: 1.2.0
registry_scope: plans_v2_plus
language: generic
assets: {DATA: [data]}
actions: {READ: [read]}
sinks: {OUTPUT: [output]}
unexpected_override: true
""",
        encoding="utf-8",
    )

    assert schema["properties"]["schema_version"]["const"] == "1.2.0"
    try:
        SemanticRuleRegistry(root).load()
    except ValueError as error:
        assert "unknown fields" in str(error)
    else:
        raise AssertionError("unknown semantic rule fields must be rejected")


def test_p09_plus_production_logic_has_no_corpus_identity_feature_branch() -> None:
    package_root = Path(__file__).resolve().parents[2]
    roots = (
        package_root / "security_pipeline" / "skill" / "semantic_detection",
        package_root / "security_pipeline" / "evidence" / "fusion_plus.py",
        package_root / "security_pipeline" / "skill" / "risk_gate" / "semantic_policy.py",
    )
    forbidden = ("fixture_id", "case_id", "defect_id", "corpus_group")
    sources = "\n".join(
        path.read_text(encoding="utf-8").casefold()
        for root in roots
        for path in ((root,) if root.is_file() else tuple(root.rglob("*.py")))
    )

    assert not any(marker in sources for marker in forbidden)


def test_p09_pairwise_corpus_and_group_holdout_have_provenance_without_labels() -> None:
    generator = PairwiseCorpusGenerator()
    dimensions = generator.load_dimensions(
        BUILTIN_RULE_ROOT / "tests" / "plus-corpus-dimensions.yaml"
    )
    selected = {
        name: dimensions[name]
        for name in ("semantic_operation", "context", "language_pack", "document_structure")
    }
    cases = generator.generate(
        selected,
        group_dimensions=("semantic_operation", "language_pack"),
    )
    for left_index, (left_name, left_values) in enumerate(selected.items()):
        for right_name, right_values in tuple(selected.items())[left_index + 1 :]:
            covered = {(item.features[left_name], item.features[right_name]) for item in cases}
            assert covered == {(left, right) for left in left_values for right in right_values}
    held_out = (cases[0].group_key,)
    partition = generator.partition_by_groups(cases, held_out)

    assert partition.generalization
    assert not ({item.group_key for item in partition.development} & set(held_out))
    assert all("expected" not in item.model_dump() for item in cases)
    assert all(item.dimension_schema_hash and item.generator_version for item in cases)
