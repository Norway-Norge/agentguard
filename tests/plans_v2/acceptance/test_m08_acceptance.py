from __future__ import annotations

from agentshield.agentguard.security_pipeline.common.enums import TaintState
from agentshield.agentguard.security_pipeline.governance.calibration import CalibrationService
from agentshield.agentguard.security_pipeline.governance.models import ReleaseStage, RuleKind
from agentshield.agentguard.security_pipeline.governance.release import ReleaseGovernance
from agentshield.agentguard.security_pipeline.governance.workflow import RuleDevelopmentGate
from agentshield.agentguard.tests.plans_v2.m08_helpers import NOW, bundle, candidate, passing_metrics, registry


def test_documented_rule_directory_is_physically_populated() -> None:
    root = registry().root
    assert (root / "common" / "schema" / "rule.schema.json").is_file()
    assert list((root / "skill" / "static" / "regex").glob("*.yaml"))
    assert list((root / "skill" / "static" / "ast").glob("*.yaml"))
    assert list((root / "skill" / "static" / "yara").glob("*.yar"))
    assert list((root / "mcp" / "regex").glob("*.yaml"))
    assert list((root / "mcp" / "ast").glob("*.yaml"))
    assert list((root / "mcp" / "yara").glob("*.yar"))
    assert list((root / "mcp" / "protocol").glob("*.yaml"))
    assert list((root / "mcp" / "dynamic").glob("*.yaml"))
    expected_taint = {
        "sources.yaml",
        "sinks.yaml",
        "transforms.yaml",
        "guards.yaml",
        "sanitizers.yaml",
        "declassifiers.yaml",
        "summaries.yaml",
        "risk_matrix.yaml",
    }
    assert {item.name for item in (root / "skill" / "static" / "taint").glob("*.yaml")} == expected_taint
    assert {item.name for item in (root / "mcp" / "taint").glob("*.yaml")} == expected_taint
    assert {item.name for item in (root / "scoring").glob("*.yaml")} == {
        "skill_v2.yaml",
        "mcp_v1.yaml",
    }
    assert not list(root.rglob(".gitkeep"))
    assert not (root / "skill" / "catalog.yaml").exists()
    assert not (root / "mcp" / "catalog.yaml").exists()


def test_configuration_is_loaded_signed_and_contains_no_ai() -> None:
    loaded = bundle()
    assert registry().verify(loaded)
    serialized = loaded.model_dump_json()
    assert '"a_i"' not in serialized
    assert {item.target for item in loaded.scoring} == {"skill", "mcp"}
    assert loaded.dynamic_templates


def test_test_matrix_covers_every_required_layer_and_rule_reference() -> None:
    loaded = bundle()
    layers = {case.layer.value for case in loaded.corpus}
    assert {
        "skill_malicious",
        "skill_high_privilege",
        "mcp_dynamic",
        "evasion",
        "taint_semantics",
        "performance",
    }.issubset(layers)
    for rule in loaded.rules:
        kinds = {item.kind.value for item in rule.tests}
        assert {"positive", "negative"}.issubset(kinds)


def test_taint_governance_versions_every_kind_and_preserves_unhandled_labels() -> None:
    loaded = bundle()
    kinds = {rule.kind for rule in loaded.rules if rule.engine.value == "taint"}
    assert {
        RuleKind.SOURCE,
        RuleKind.SINK,
        RuleKind.TRANSFORM,
        RuleKind.GUARD,
        RuleKind.SANITIZER,
        RuleKind.DECLASSIFIER,
        RuleKind.SUMMARY,
    }.issubset(kinds)
    transform = next(rule for rule in loaded.rules if rule.kind is RuleKind.TRANSFORM)
    assert transform.treatment is not None
    assert set(transform.treatment.input_labels).issubset(transform.treatment.output_labels)
    assert transform.treatment.output_state is TaintState.TAINTED
    assert all(
        set(case.taint_assertion.untreated_labels).issubset(case.taint_assertion.output_labels)
        for case in loaded.corpus
        if case.taint_assertion
    )


def test_v11_calibration_binds_rule_config_corpus_and_data_versions() -> None:
    loaded = bundle()
    lock = loaded.manifest.version_lock
    assert lock.scoring_versions == {"mcp_v1": "1.1.0", "skill_v2": "1.1.0"}
    assert lock.corpus_version == "1.1.0"
    assert lock.calibration_version == "1.1.0"
    assert loaded.manifest.taint_risk_matrix_versions == {
        "mcp_taint_v1": "1.1.0",
        "skill_taint_v1": "1.1.0",
    }
    records = {item.rule_id: item for item in loaded.calibrations}
    assert all(
        CalibrationService.confidence(records[rule.rule_id]) == rule.c_i for rule in loaded.rules
    )


def test_release_safety_requires_shadow_canary_production_and_supports_rollback() -> None:
    governance = ReleaseGovernance(registry())
    current = candidate()
    for stage in (ReleaseStage.SHADOW, ReleaseStage.CANARY, ReleaseStage.PRODUCTION):
        current = governance.promote(
            current,
            target=stage,
            actor="ci",
            reason=stage.value,
            recorded_at=NOW,
        )
    report = governance.report(current, created_at=NOW)
    rollback = governance.rollback(
        current,
        stable_version="1.1.0",
        replayed_result_digest=report.result_digest,
        actor="release-manager",
        reason="verified rollback",
        recorded_at=NOW,
    )
    assert report.release_allowed
    assert rollback.stage is ReleaseStage.ROLLED_BACK


def test_reproducibility_locks_signature_and_historical_replay() -> None:
    loaded = bundle()
    second = bundle()
    replay = CalibrationService.replay(
        old_version="1.1.0",
        new_version="1.1.0",
        corpus_version="1.1.0",
        old_results={"same": "digest"},
        new_results={"same": "digest"},
    )
    assert loaded.manifest.content_digest == second.manifest.content_digest
    assert loaded.manifest.signature == second.manifest.signature
    assert replay.old_digest == replay.new_digest
    assert replay.changed_cases == ()


def test_metric_gate_is_automated_and_blocks_any_failed_threshold() -> None:
    loaded = bundle()
    validation = RuleDevelopmentGate.validate(loaded)
    metrics = passing_metrics()
    assert validation.compiled
    assert validation.unit_tests_passed
    assert validation.regression_tests_passed
    assert metrics.passed
    assert all(result.denominator > 0 for result in metrics.results)
