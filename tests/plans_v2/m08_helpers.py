from __future__ import annotations

from datetime import UTC, datetime

from agentshield.agentguard.security_pipeline.governance.calibration import CalibrationService
from agentshield.agentguard.security_pipeline.governance.metrics import AcceptanceMetricGate
from agentshield.agentguard.security_pipeline.governance.models import (
    MetricObservation,
    PerformanceObservation,
    ReleaseCandidate,
    ReproducibilityObservation,
)
from agentshield.agentguard.security_pipeline.governance.registry import RuleRegistry
from agentshield.agentguard.security_pipeline.governance.workflow import RuleDevelopmentGate
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT

NOW = datetime(2026, 7, 20, 8, 0, tzinfo=UTC)
SIGNING_KEY = b"m08-test-signing-key"


def registry() -> RuleRegistry:
    return RuleRegistry(BUILTIN_RULE_ROOT, signing_key=SIGNING_KEY, signer="m08-ci")


def bundle():
    return registry().load(
        bundle_id="agentguard-default",
        bundle_version="1.1.0",
        corpus_version="1.1.0",
        calibration_version="1.1.0",
        created_at=NOW,
    )


def passing_metrics():
    observations = (
        MetricObservation(
            case_id="static-positive",
            metric="deterministic_static",
            expected_positive=True,
            observed_positive=True,
        ),
        MetricObservation(
            case_id="taint-positive",
            metric="complete_taint",
            expected_positive=True,
            observed_positive=True,
        ),
        MetricObservation(
            case_id="sanitizer-negative",
            metric="sanitizer_wrong_clean",
            expected_positive=False,
            observed_positive=False,
        ),
        MetricObservation(
            case_id="unknown-negative",
            metric="unknown_safe",
            expected_positive=False,
            observed_positive=False,
        ),
        MetricObservation(
            case_id="hard-block-positive",
            metric="hard_block",
            expected_positive=True,
            observed_positive=True,
        ),
        MetricObservation(
            case_id="high-privilege-negative",
            metric="high_privilege_block",
            expected_positive=False,
            observed_positive=False,
        ),
        MetricObservation(
            case_id="dynamic-negative",
            metric="dynamic_mcp",
            expected_positive=False,
            observed_positive=False,
        ),
        MetricObservation(
            case_id="enumeration-positive",
            metric="mcp_enumeration",
            expected_positive=True,
            observed_positive=True,
        ),
    )
    return AcceptanceMetricGate.calculate(
        observations=observations,
        performance=(
            PerformanceObservation(
                case_id="medium-repository",
                duration_seconds=30.0,
                completed=True,
            ),
        ),
        reproducibility=(
            ReproducibilityObservation(
                case_id="replay",
                first_digest="a" * 64,
                replay_digest="a" * 64,
                calculation_trace_complete=True,
            ),
        ),
    )


def candidate() -> ReleaseCandidate:
    loaded = bundle()
    validation = RuleDevelopmentGate.validate(loaded)
    replay = CalibrationService.replay(
        old_version="1.0.0",
        new_version="1.1.0",
        corpus_version="1.1.0",
        old_results={"case": "allow"},
        new_results={"case": "allow"},
    )
    return ReleaseCandidate(
        bundle=loaded,
        change_reason="calibrated M08 release",
        compatibility_strategy="public V1.1 contracts remain compatible",
        validation=validation,
        metrics=passing_metrics(),
        replay=replay,
    )
