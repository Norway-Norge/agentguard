from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from agentshield.agentguard.contracts.v1 import Severity
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.governance.calibration import CalibrationService
from agentshield.agentguard.security_pipeline.governance.models import CalibrationRecord, CalibrationSource, RuleKind
from agentshield.agentguard.security_pipeline.governance.registry import RuleRegistry
from agentshield.agentguard.security_pipeline.governance.workflow import (
    REVIEW_CHECKLIST,
    RULE_DEVELOPMENT_TEMPLATE,
    RuleDevelopmentGate,
)
from agentshield.agentguard.tests.plans_v2.m08_helpers import NOW, SIGNING_KEY, bundle, registry


def test_builtin_registry_loads_all_engine_rule_and_taint_families() -> None:
    loaded = bundle()
    assert {rule.engine for rule in loaded.rules} == {
        AnalyzerEngine.REGEX,
        AnalyzerEngine.AST,
        AnalyzerEngine.TAINT,
        AnalyzerEngine.YARA,
        AnalyzerEngine.DEPENDENCY,
        AnalyzerEngine.PROTOCOL,
        AnalyzerEngine.DYNAMIC,
    }
    assert {
        RuleKind.SOURCE,
        RuleKind.SINK,
        RuleKind.TRANSFORM,
        RuleKind.GUARD,
        RuleKind.SANITIZER,
        RuleKind.DECLASSIFIER,
        RuleKind.SUMMARY,
    }.issubset({rule.kind for rule in loaded.rules})
    assert len(loaded.rules) == 23
    assert len(loaded.scoring) == 2
    assert loaded.dynamic_templates
    assert {item.target for item in loaded.taint_risk_matrices} == {"skill", "mcp"}


def test_rule_ids_are_globally_unique_and_bundle_signature_verifies() -> None:
    loaded = bundle()
    ids = [rule.rule_id for rule in loaded.rules]
    assert len(ids) == len(set(ids))
    assert registry().verify(loaded)


def test_corpus_files_exist_and_digest_tampering_is_rejected(tmp_path: Path) -> None:
    copied = tmp_path / "rules"
    shutil.copytree(registry().root, copied)
    changed = copied / "corpus" / "positive" / "abstract-attack-chain.json"
    changed.write_text('{"tampered":true}', encoding="utf-8")
    copied_registry = RuleRegistry(copied, signing_key=SIGNING_KEY, signer="m08-ci")
    with pytest.raises(ValueError, match="digest mismatch"):
        copied_registry.load(
            bundle_id="tampered",
            bundle_version="1.1.0",
            corpus_version="1.1.0",
            calibration_version="1.1.0",
            created_at=NOW,
        )


def test_yara_metadata_requires_a_matching_compilable_source(tmp_path: Path) -> None:
    copied = tmp_path / "rules"
    shutil.copytree(registry().root, copied)
    yara = copied / "skill" / "static" / "yara" / "supply_chain.yar"
    yara.write_text('rule Broken { meta: rule_id = "S-YARA-GENERIC-001" }', encoding="utf-8")
    copied_registry = RuleRegistry(copied, signing_key=SIGNING_KEY, signer="m08-ci")
    with pytest.raises(ValueError, match="invalid governed YARA"):
        copied_registry.load(
            bundle_id="broken-yara",
            bundle_version="1.1.0",
            corpus_version="1.1.0",
            calibration_version="1.1.0",
            created_at=NOW,
        )


def test_duplicate_rule_id_is_rejected() -> None:
    loaded = bundle()
    with pytest.raises(ValueError, match="globally unique"):
        RuleRegistry._validate_cross_references(
            [*loaded.rules, loaded.rules[0]],
            list(loaded.scoring),
            list(loaded.dynamic_templates),
            list(loaded.taint_risk_matrices),
            list(loaded.corpus),
            list(loaded.calibrations),
        )


def test_bundle_signature_detects_rule_or_config_tampering() -> None:
    loaded = bundle()
    rule = loaded.rules[0].model_copy(update={"c_i": 0.1})
    tampered = loaded.model_copy(update={"rules": (rule, *loaded.rules[1:])})
    assert not registry().verify(tampered)


def test_every_rule_test_reference_resolves_with_matching_kind() -> None:
    loaded = bundle()
    cases = {case.test_id: case for case in loaded.corpus}
    for rule in loaded.rules:
        for reference in rule.tests:
            assert reference.test_id in cases
            assert rule.rule_id in cases[reference.test_id].rule_ids
            assert reference.kind is cases[reference.test_id].kind


def test_high_risk_and_treatment_test_matrices_are_complete() -> None:
    loaded = bundle()
    for rule in loaded.rules:
        kinds = {reference.kind.value for reference in rule.tests}
        if rule.severity in {Severity.HIGH, Severity.CRITICAL}:
            assert {"near_negative", "evasion"}.issubset(kinds)
        if rule.treatment:
            assert {
                "treatment_valid",
                "treatment_missing_precondition",
                "treatment_wrong_sink",
                "treatment_bypass",
            }.issubset(kinds)


def test_treatment_test_without_state_transition_assertion_is_rejected() -> None:
    loaded = bundle()
    corpus = list(loaded.corpus)
    index = next(index for index, case in enumerate(corpus) if case.test_id == "SANITIZER-VALID")
    corpus[index] = corpus[index].model_copy(update={"taint_assertion": None})
    with pytest.raises(ValueError, match="taint transition assertion"):
        RuleRegistry._validate_cross_references(
            list(loaded.rules),
            list(loaded.scoring),
            list(loaded.dynamic_templates),
            list(loaded.taint_risk_matrices),
            corpus,
            list(loaded.calibrations),
        )


def test_rule_development_template_and_review_checklist_cover_release_flow() -> None:
    assert {
        "source",
        "propagation",
        "sink",
        "impact",
        "runtime_oracle",
        "exclusions",
        "single_root_cause",
        "shadow_canary_production",
    }.issubset(RULE_DEVELOPMENT_TEMPLATE)
    assert {
        "owner_and_version",
        "compiled",
        "unit_tests",
        "regression_tests",
        "compatibility_and_rollback",
    }.issubset(REVIEW_CHECKLIST)


def test_merge_gate_requires_compile_unit_and_regression() -> None:
    failed = RuleDevelopmentGate.validate(
        bundle(),
        compilation_failures=("bad-yara",),
        unit_test_failures=("positive",),
        regression_failures=("history",),
    )
    assert not failed.compiled
    assert not failed.unit_tests_passed
    assert not failed.regression_tests_passed
    assert failed.errors == (
        "compile:bad-yara",
        "unit:positive",
        "regression:history",
    )


def test_parameterized_corpus_entry_reports_rule_and_case_failures() -> None:
    loaded = bundle()
    assert not RuleDevelopmentGate.run_corpus(
        loaded,
        lambda _rule, case: case.expected_match,
    )
    failures = RuleDevelopmentGate.run_corpus(loaded, lambda _rule, _case: False)
    assert "S-AST-GENERIC-001:ALL-POSITIVE" in failures
    assert "M-DYNAMIC-GENERIC-001:HIGH-EVASION" in failures


def test_each_ci_is_derived_from_labeled_data() -> None:
    loaded = bundle()
    calibration = {record.rule_id: record for record in loaded.calibrations}
    for rule in loaded.rules:
        record = calibration[rule.rule_id]
        assert record.rule_version == rule.version
        assert CalibrationService.confidence(record) == rule.c_i


def test_family_prior_is_explicit_temporary_and_smoothed() -> None:
    record = CalibrationRecord(
        rule_id="S-PRIOR-001",
        rule_version="1.1.0",
        source=CalibrationSource.FAMILY_PRIOR,
        dataset_version="1.1.0",
        true_positive=0,
        false_positive=0,
        true_negative=0,
        false_negative=0,
        family_prior=0.8,
        temporary=True,
    )
    assert CalibrationService.confidence(record) == 0.8


def test_historical_replay_compares_changed_cases_and_digests() -> None:
    replay = CalibrationService.replay(
        old_version="1.0.0",
        new_version="1.1.0",
        corpus_version="1.1.0",
        old_results={"a": "allow", "b": "block"},
        new_results={"a": "review", "b": "block"},
    )
    assert replay.changed_cases == ("a",)
    assert replay.old_digest != replay.new_digest
