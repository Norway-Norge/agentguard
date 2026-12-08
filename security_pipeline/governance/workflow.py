"""Rule-development template and merge gate."""

from __future__ import annotations

from collections.abc import Callable

from agentshield.agentguard.security_pipeline.governance.models import (
    CorpusCase,
    RuleBundle,
    RuleDefinition,
    ValidationResult,
)

RULE_DEVELOPMENT_TEMPLATE: tuple[str, ...] = (
    "attack_chain",
    "source",
    "propagation",
    "transform",
    "guard_sanitizer_declassifier",
    "sink",
    "impact",
    "runtime_oracle",
    "exclusions",
    "single_root_cause",
    "engine",
    "positive",
    "negative",
    "near_negative",
    "evasion",
    "performance",
    "calibration",
    "shadow_canary_production",
)

REVIEW_CHECKLIST: tuple[str, ...] = (
    "owner_and_version",
    "single_root_cause",
    "global_rule_id",
    "compiled",
    "positive_and_negative",
    "high_risk_near_negative_and_evasion",
    "treatment_sink_and_proof_semantics",
    "unit_tests",
    "regression_tests",
    "calibration_provenance",
    "compatibility_and_rollback",
)


class RuleDevelopmentGate:
    """Compile metadata and turn automated test failures into a merge decision."""

    @staticmethod
    def run_corpus(
        bundle: RuleBundle,
        evaluator: Callable[[RuleDefinition, CorpusCase], bool],
    ) -> tuple[str, ...]:
        """Execute the locked corpus through an injected engine-level evaluator."""

        cases = {case.test_id: case for case in bundle.corpus}
        failures: list[str] = []
        for rule in bundle.rules:
            for reference in rule.tests:
                case = cases[reference.test_id]
                if evaluator(rule, case) is not case.expected_match:
                    failures.append(f"{rule.rule_id}:{case.test_id}")
        return tuple(failures)

    @staticmethod
    def validate(
        bundle: RuleBundle,
        *,
        compilation_failures: tuple[str, ...] = (),
        unit_test_failures: tuple[str, ...] = (),
        regression_failures: tuple[str, ...] = (),
    ) -> ValidationResult:
        errors: list[str] = []
        errors.extend(f"compile:{item}" for item in compilation_failures)
        errors.extend(f"unit:{item}" for item in unit_test_failures)
        errors.extend(f"regression:{item}" for item in regression_failures)
        referenced = {reference.test_id for rule in bundle.rules for reference in rule.tests}
        corpus_ids = {case.test_id for case in bundle.corpus}
        if referenced != corpus_ids:
            errors.append("compile:rule tests and corpus must have exact coverage")
        return ValidationResult(
            compiled=not compilation_failures and referenced == corpus_ids,
            unit_tests_passed=not unit_test_failures,
            regression_tests_passed=not regression_failures,
            errors=tuple(errors),
        )
