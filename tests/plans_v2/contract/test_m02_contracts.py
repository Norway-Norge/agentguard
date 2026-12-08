from __future__ import annotations

import pytest
from pydantic import ValidationError

from agentshield.agentguard.contracts.v1 import Severity, TaintLabel
from agentshield.agentguard.security_pipeline.common.contracts import TaintStep
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind
from agentshield.agentguard.security_pipeline.evidence import AdapterRegistry
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine, OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import (
    AttackPath,
    DynamicEvidence,
    Finding,
    RootCauseCluster,
)
from agentshield.agentguard.tests.plans_v2.m02_helpers import LABELS, make_raw


@pytest.mark.parametrize(
    "missing",
    ["applicable_sinks", "preconditions", "evidence_refs"],
)
def test_safe_treatment_requires_sink_precondition_and_proof_evidence(
    missing: str,
) -> None:
    payload = {
        "kind": TaintStepKind.SANITIZER,
        "location": "src/server.py:18",
        "input_labels": LABELS,
        "output_labels": LABELS,
        "input_state": TaintState.TAINTED,
        "output_state": TaintState.SANITIZED,
        "confidence": 0.9,
        "rule_id": "SAN-01",
        "evidence_refs": ("ev",),
        "applicable_sinks": ("sql",),
        "preconditions": ("string input",),
        "proof_status": ProofStatus.PROVEN,
    }
    payload[missing] = ()
    with pytest.raises(ValidationError):
        TaintStep.model_validate(payload)


def test_transform_cannot_claim_sanitized_state() -> None:
    with pytest.raises(ValidationError, match="cannot produce a safer"):
        TaintStep(
            kind=TaintStepKind.TRANSFORM,
            location="src/server.py:15",
            input_labels=(TaintLabel.UNTRUSTED_EXTERNAL,),
            output_labels=(TaintLabel.UNTRUSTED_EXTERNAL,),
            input_state=TaintState.TAINTED,
            output_state=TaintState.SANITIZED,
            confidence=0.8,
            rule_id="FORMAT-01",
            evidence_refs=("ev",),
        )


def test_confirmed_dynamic_oracle_requires_observed_result() -> None:
    with pytest.raises(ValidationError, match="real return or system side effect"):
        DynamicEvidence(
            call_id="call-1",
            tool="lookup",
            parameter_summary="[SUMMARY:sha256:0123456789ab]",
            oracle_status=OracleStatus.CONFIRMED,
            source_available=True,
        )


def test_dynamic_evidence_contract_rejects_raw_parameter_values() -> None:
    with pytest.raises(ValidationError):
        DynamicEvidence(
            call_id="call-1",
            tool="lookup",
            parameter_summary="raw attack parameter",
            return_summary="[SUMMARY:sha256:0123456789ab]",
            oracle_status=OracleStatus.CONFIRMED,
            source_available=True,
        )


def test_public_m02_contracts_publish_json_schema() -> None:
    for contract, field in (
        (Finding, "evidence"),
        (RootCauseCluster, "calculation_trace"),
        (AttackPath, "ordered_node_ids"),
    ):
        assert field in contract.model_json_schema()["properties"]


def test_finding_contract_rejects_changed_stable_id() -> None:
    finding = AdapterRegistry().adapt(make_raw(AnalyzerEngine.AST))
    with pytest.raises(ValidationError, match="finding_id must be stable"):
        Finding.model_validate(
            {
                **finding.model_dump(),
                "finding_id": "finding_changed",
            }
        )


def test_high_supporting_finding_remains_incomplete_not_fabricated() -> None:
    finding = AdapterRegistry().adapt(make_raw(AnalyzerEngine.REGEX))
    assert finding.severity is Severity.HIGH
    assert not finding.complete_attack_chain
