from __future__ import annotations

import pytest
from pydantic import ValidationError

from agentshield.agentguard.security_pipeline.acceptance import AcceptanceReport, MetricId
from agentshield.agentguard.security_pipeline.acceptance.models import ReleaseDecision
from agentshield.agentguard.security_pipeline.common.dependencies import DATA_CONTRACTS, MODULES
from agentshield.agentguard.security_pipeline.common.enums import ImplementationStatus, ModuleId
from agentshield.agentguard.tests.plans_v2.m10_helpers import passing_acceptance


def test_m10_public_contracts_are_registered_and_module_is_complete() -> None:
    contracts = {
        item.name: item
        for item in DATA_CONTRACTS
        if item.name in {"AcceptanceReport", "ReleaseDecision"}
    }
    assert set(contracts) == {"AcceptanceReport", "ReleaseDecision"}
    assert all(item.schema_owner is ModuleId.M10 for item in contracts.values())
    module = next(item for item in MODULES if item.module_id is ModuleId.M10)
    assert module.status is ImplementationStatus.IMPLEMENTATION_COMPLETE


def test_acceptance_report_has_all_twelve_metrics_and_m01_through_m09() -> None:
    report = passing_acceptance()
    assert {item.metric for item in report.metrics} == set(MetricId)
    assert {item.module_id for item in report.modules} == {
        item for item in ModuleId if item not in {ModuleId.M00, ModuleId.M10}
    }
    assert {item.milestone_id for item in report.milestones} == {
        "P1",
        "P2",
        "P3",
        "P4",
        "P5",
    }


def test_unknown_contract_fields_are_rejected() -> None:
    payload = passing_acceptance().model_dump(mode="json")
    payload["caller_release_override"] = True
    with pytest.raises(ValidationError, match="Extra inputs"):
        AcceptanceReport.model_validate(payload)

    decision = passing_acceptance().decision.model_dump(mode="json")
    decision["manual_allow"] = True
    with pytest.raises(ValidationError, match="Extra inputs"):
        ReleaseDecision.model_validate(decision)


def test_metric_evidence_must_be_automated() -> None:
    report = passing_acceptance()
    metric_evidence_id = report.metrics[0].evidence_ids[0]
    altered = tuple(
        item.model_copy(update={"automated": False})
        if item.evidence_id == metric_evidence_id
        else item
        for item in report.evidence
    )
    payload = report.model_dump()
    payload["evidence"] = altered
    with pytest.raises(ValidationError, match="automated evidence"):
        AcceptanceReport.model_validate(payload)


def test_reproducibility_is_locked_to_exact_commit_and_rule_version() -> None:
    report = passing_acceptance()
    replay = report.reproducibility[0].model_copy(update={"commit_sha": "d" * 40})
    payload = report.model_dump()
    payload["reproducibility"] = (replay,)
    with pytest.raises(ValidationError, match="lock the report commit"):
        AcceptanceReport.model_validate(payload)
