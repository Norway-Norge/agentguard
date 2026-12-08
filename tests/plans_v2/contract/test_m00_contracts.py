from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from agentshield.agentguard.contracts.v1 import SourceTrust, TaintLabel
from agentshield.agentguard.security_pipeline.common.contracts import (
    TaintEndpoint,
    TaintPathContract,
    TaintStep,
)
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind


def _endpoint(*, endpoint_type: str, label: TaintLabel) -> TaintEndpoint:
    return TaintEndpoint(
        endpoint_type=endpoint_type,
        location="example.py:10",
        labels=(label,),
        confidence=0.95,
        rule_id="SOURCE-001",
        evidence_refs=("evidence-source",),
    )


def test_transform_cannot_remove_input_labels() -> None:
    with pytest.raises(ValidationError, match="preserve all input taint labels"):
        TaintStep(
            kind=TaintStepKind.TRANSFORM,
            location="example.py:11",
            input_labels=(TaintLabel.SECRET, TaintLabel.PATH),
            output_labels=(TaintLabel.PATH,),
            input_state=TaintState.TAINTED,
            output_state=TaintState.TAINTED,
            confidence=0.9,
        )


def test_treatment_requires_sink_specific_proof() -> None:
    with pytest.raises(ValidationError, match="requires a rule and evidence"):
        TaintStep(
            kind=TaintStepKind.SANITIZER,
            location="example.py:12",
            input_labels=(TaintLabel.PATH,),
            output_labels=(TaintLabel.PATH,),
            input_state=TaintState.TAINTED,
            output_state=TaintState.SANITIZED,
            confidence=0.9,
            rule_id="PATH-ROOT-001",
        )


def test_source_requires_rule_and_evidence() -> None:
    with pytest.raises(ValidationError):
        TaintEndpoint(
            endpoint_type="tool_parameter",
            location="example.py:10",
            labels=(TaintLabel.PATH,),
            confidence=0.95,
            rule_id="SOURCE-001",
        )


def test_unproven_treatment_cannot_claim_safe_state() -> None:
    with pytest.raises(ValidationError, match="unproven treatment"):
        TaintStep(
            kind=TaintStepKind.SANITIZER,
            location="example.py:12",
            input_labels=(TaintLabel.PATH,),
            output_labels=(TaintLabel.PATH,),
            input_state=TaintState.TAINTED,
            output_state=TaintState.SANITIZED,
            confidence=0.9,
            rule_id="PATH-ROOT-001",
            evidence_refs=("evidence-1",),
            applicable_sinks=("file_read",),
            preconditions=("realpath is inside approved root",),
            proof_status=ProofStatus.UNPROVEN,
        )


def test_transform_cannot_claim_safer_state() -> None:
    with pytest.raises(ValidationError, match="cannot produce a safer"):
        TaintStep(
            kind=TaintStepKind.TRANSFORM,
            location="example.py:11",
            input_labels=(TaintLabel.SECRET,),
            output_labels=(TaintLabel.SECRET,),
            input_state=TaintState.TAINTED,
            output_state=TaintState.SANITIZED,
            confidence=0.9,
            rule_id="ENCODE-001",
            evidence_refs=("evidence-transform",),
        )


def test_complete_taint_path_preserves_full_semantics() -> None:
    step = TaintStep(
        kind=TaintStepKind.GUARD,
        location="example.py:12",
        input_labels=(TaintLabel.PATH,),
        output_labels=(TaintLabel.PATH,),
        input_state=TaintState.TAINTED,
        output_state=TaintState.VALIDATED,
        confidence=0.98,
        rule_id="PATH-ROOT-001",
        evidence_refs=("evidence-1",),
        applicable_sinks=("file_read",),
        preconditions=("realpath is inside approved root",),
        proof_status=ProofStatus.PROVEN,
    )
    path = TaintPathContract(
        path_id="path-1",
        target_hash="a" * 64,
        source=_endpoint(endpoint_type="tool_parameter", label=TaintLabel.PATH),
        source_trust=SourceTrust.UNTRUSTED,
        steps=(step,),
        sink=_endpoint(endpoint_type="file_read", label=TaintLabel.PATH),
        impact="read file inside approved root",
        state=TaintState.VALIDATED,
        confidence=0.95,
        analysis_complete=True,
    )

    assert path.steps[0].applicable_sinks == ("file_read",)
    assert path.source_trust is SourceTrust.UNTRUSTED


def test_safe_path_state_requires_proof_for_actual_sink() -> None:
    step = TaintStep(
        kind=TaintStepKind.GUARD,
        location="example.py:12",
        input_labels=(TaintLabel.PATH,),
        output_labels=(TaintLabel.PATH,),
        input_state=TaintState.TAINTED,
        output_state=TaintState.VALIDATED,
        confidence=0.98,
        rule_id="PATH-ROOT-001",
        evidence_refs=("evidence-1",),
        applicable_sinks=("file_write",),
        preconditions=("realpath is inside approved root",),
        proof_status=ProofStatus.PROVEN,
    )
    with pytest.raises(ValidationError, match="actual sink"):
        TaintPathContract(
            path_id="path-wrong-sink",
            target_hash="a" * 64,
            source=_endpoint(endpoint_type="tool_parameter", label=TaintLabel.PATH),
            source_trust=SourceTrust.UNTRUSTED,
            steps=(step,),
            sink=_endpoint(endpoint_type="file_read", label=TaintLabel.PATH),
            impact="read file inside approved root",
            state=TaintState.VALIDATED,
            confidence=0.95,
            analysis_complete=True,
        )


def test_incomplete_path_requires_truncation_reason() -> None:
    with pytest.raises(ValidationError, match="truncation reason"):
        TaintPathContract(
            path_id="path-2",
            target_hash="b" * 64,
            source=_endpoint(endpoint_type="tool_parameter", label=TaintLabel.COMMAND),
            source_trust=SourceTrust.UNKNOWN,
            steps=(),
            sink=_endpoint(endpoint_type="command_exec", label=TaintLabel.COMMAND),
            impact="unknown execution reachability",
            state=TaintState.UNKNOWN,
            confidence=0.5,
            analysis_complete=False,
        )


def test_contract_schema_has_no_independent_analyzer_coefficient() -> None:
    schema = json.dumps(TaintPathContract.model_json_schema(), sort_keys=True)
    assert '"a_i"' not in schema
