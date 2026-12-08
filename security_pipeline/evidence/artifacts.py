"""Non-Finding detection artifacts used by staged MCP analysis."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from agentshield.agentguard.contracts.v1.base import Confidence, ContractModel
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import FindingLocation
from agentshield.agentguard.security_pipeline.input_context.models import Sha256


class AttentionStatus(StrEnum):
    OPEN = "open"
    CORROBORATED = "corroborated"
    DISMISSED = "dismissed"
    UNRESOLVED = "unresolved"


class AttentionHint(ContractModel):
    hint_id: str = Field(min_length=1)
    target_hash: Sha256
    rule_id: str = Field(min_length=1)
    engine: AnalyzerEngine
    location: FindingLocation | None = None
    matched_signals: tuple[str, ...] = Field(min_length=1)
    scope: str = Field(min_length=1)
    requested_checks: tuple[str, ...] = Field(min_length=1)
    related_object: str | None = None
    confidence: Confidence
    status: AttentionStatus = AttentionStatus.OPEN

    @classmethod
    def create(
        cls,
        *,
        target_hash: str,
        rule_id: str,
        engine: AnalyzerEngine,
        location: FindingLocation | None,
        matched_signals: tuple[str, ...],
        scope: str,
        requested_checks: tuple[str, ...],
        related_object: str | None,
        confidence: float,
    ) -> AttentionHint:
        return cls(
            hint_id=stable_id(
                "attention",
                target_hash,
                rule_id,
                location.model_dump(mode="json", exclude_none=True) if location else None,
                matched_signals,
            ),
            target_hash=target_hash,
            rule_id=rule_id,
            engine=engine,
            location=location,
            matched_signals=matched_signals,
            scope=scope,
            requested_checks=requested_checks,
            related_object=related_object,
            confidence=confidence,
        )


class EvidenceFact(ContractModel):
    fact_id: str = Field(min_length=1)
    target_hash: Sha256
    rule_id: str = Field(min_length=1)
    engine: AnalyzerEngine
    fact_type: str = Field(min_length=1)
    location: FindingLocation | None = None
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    confidence: Confidence
    explanation: str = Field(min_length=1)

    @classmethod
    def create(
        cls,
        *,
        target_hash: str,
        rule_id: str,
        engine: AnalyzerEngine,
        fact_type: str,
        location: FindingLocation | None,
        evidence_refs: tuple[str, ...],
        confidence: float,
        explanation: str,
    ) -> EvidenceFact:
        return cls(
            fact_id=stable_id(
                "fact",
                target_hash,
                rule_id,
                fact_type,
                location.model_dump(mode="json", exclude_none=True) if location else None,
                evidence_refs,
            ),
            target_hash=target_hash,
            rule_id=rule_id,
            engine=engine,
            fact_type=fact_type,
            location=location,
            evidence_refs=evidence_refs,
            confidence=confidence,
            explanation=explanation,
        )
