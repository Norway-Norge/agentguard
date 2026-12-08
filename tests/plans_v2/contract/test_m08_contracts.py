from __future__ import annotations

import pytest
from pydantic import ValidationError

from agentshield.agentguard.security_pipeline.common.enums import TaintState
from agentshield.agentguard.security_pipeline.governance.models import (
    RuleKind,
    ScoringPolicy,
    TreatmentSemantics,
)
from agentshield.agentguard.tests.plans_v2.m08_helpers import bundle


def test_rule_contract_requires_id_version_severity_confidence_and_tests() -> None:
    with pytest.raises(ValidationError):
        type(bundle().rules[0]).model_validate(
            {
                "name": "incomplete",
                "engine": "regex",
                "targets": ["skill"],
                "kind": "detection",
            }
        )


def test_scoring_contract_forbids_analyzer_reliability_ai() -> None:
    payload = bundle().scoring[0].model_dump(mode="json")
    payload["a_i"] = 0.9
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        ScoringPolicy.model_validate(payload)


def test_treatment_contract_requires_sink_precondition_and_proof() -> None:
    treatment = (
        bundle()
        .rules[next(index for index, rule in enumerate(bundle().rules) if rule.treatment)]
        .treatment
    )
    assert treatment is not None
    payload = treatment.model_dump(mode="json")
    payload["proof_requirements"] = []
    with pytest.raises(ValidationError):
        TreatmentSemantics.model_validate(payload)


def test_transform_cannot_drop_labels_or_become_safe() -> None:
    treatment = next(rule.treatment for rule in bundle().rules if rule.kind is RuleKind.TRANSFORM)
    assert treatment is not None
    with pytest.raises(ValidationError, match="Transform"):
        treatment.model_copy(
            update={
                "output_labels": ("untrusted_text",),
                "output_state": TaintState.SANITIZED,
            }
        ).model_validate(
            {
                **treatment.model_dump(mode="json"),
                "output_labels": ["untrusted_text"],
                "output_state": "SANITIZED",
            }
        )


def test_m08_public_contracts_are_v11() -> None:
    assert bundle().model_json_schema()["properties"]["schema_version"]["default"] == "1.1.0"
