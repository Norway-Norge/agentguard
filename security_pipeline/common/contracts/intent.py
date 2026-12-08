"""Intent classification contracts kept independent from the operational Gate."""

from __future__ import annotations

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import Confidence, ContractModel
from agentshield.agentguard.security_pipeline.common.enums import (
    AnalysisOutcomeStatus,
    IntentDisposition,
    IntentLabel,
)
from agentshield.agentguard.security_pipeline.input_context.models import Sha256


class AnalysisCoverage(ContractModel):
    """Weighted detector coverage, not a claim that uncovered code is safe."""

    overall: Confidence
    production_entry: Confidence
    automatic_entry: Confidence
    documentation: Confidence
    supported_units: int = Field(ge=0)
    total_units: int = Field(ge=0)
    unsupported_languages: tuple[str, ...] = ()
    decision_critical_unresolved_count: int = Field(ge=0)

    @model_validator(mode="after")
    def validate_unit_counts(self) -> AnalysisCoverage:
        if self.supported_units > self.total_units:
            raise ValueError("supported units cannot exceed total units")
        return self


class IntentAssessment(ContractModel):
    """Evidence-backed malicious-intent classification, separate from deployment policy."""

    schema_version: str = "1.4.0"
    target_hash: Sha256
    label: IntentLabel
    evidence_confidence: Confidence
    disposition: IntentDisposition
    reason_codes: tuple[str, ...]
    supporting_finding_ids: tuple[str, ...]
    contradicting_finding_ids: tuple[str, ...] = ()
    analysis_coverage: AnalysisCoverage
    decision_critical_uncertainties: tuple[str, ...] = ()
    analysis_status: AnalysisOutcomeStatus = AnalysisOutcomeStatus.OK

    @model_validator(mode="after")
    def validate_label_disposition(self) -> IntentAssessment:
        if self.label is IntentLabel.MALICIOUS and (
            self.disposition is not IntentDisposition.CONFIRMED_RISK
        ):
            raise ValueError("malicious intent requires CONFIRMED_RISK disposition")
        if self.label is IntentLabel.BENIGN and (
            self.disposition is not IntentDisposition.NO_RELEVANT_RISK_DETECTED
        ):
            raise ValueError("benign intent requires NO_RELEVANT_RISK_DETECTED")
        if self.label is IntentLabel.UNKNOWN and self.disposition not in {
            IntentDisposition.UNKNOWN,
            IntentDisposition.SUSPICIOUS,
        }:
            raise ValueError("unknown intent requires UNKNOWN or SUSPICIOUS disposition")
        return self
