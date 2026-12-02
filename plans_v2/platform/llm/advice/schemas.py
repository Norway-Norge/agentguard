"""Strict, non-executable personalized resolution-advice contracts."""

from __future__ import annotations

from enum import StrEnum

from pydantic import ConfigDict, Field, model_validator

from agentshield.agentguard.contracts.v1.base import Confidence, ContractModel, JsonValue


class LlmAdviceStatus(StrEnum):
    DISABLED = "DISABLED"
    NOT_CONFIGURED = "NOT_CONFIGURED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class AdviceActionType(StrEnum):
    REQUEST_CONTEXT = "REQUEST_CONTEXT"
    ENABLE_ANALYZER = "ENABLE_ANALYZER"
    ADD_LANGUAGE_PACK = "ADD_LANGUAGE_PACK"
    ADD_CFG_PROVIDER = "ADD_CFG_PROVIDER"
    ADD_FUNCTION_SUMMARY = "ADD_FUNCTION_SUMMARY"
    CLASSIFY_ASSET_OR_TARGET = "CLASSIFY_ASSET_OR_TARGET"
    RUN_AUTHORIZED_DYNAMIC_VALIDATION = "RUN_AUTHORIZED_DYNAMIC_VALIDATION"
    REVIEW_CONFLICT = "REVIEW_CONFLICT"
    REDUCE_PRIVILEGE = "REDUCE_PRIVILEGE"
    RESTRICT_NETWORK = "RESTRICT_NETWORK"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    KEEP_BLOCKED = "KEEP_BLOCKED"
    RESCAN = "RESCAN"


class RecommendedAction(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    action_type: AdviceActionType
    title: str = Field(min_length=1)
    rationale: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    server_ids: tuple[str, ...] = ()
    cluster_ids: tuple[str, ...] = ()
    verification: str = Field(min_length=1)
    automatically_executed: bool = False

    @model_validator(mode="after")
    def prohibit_execution(self) -> RecommendedAction:
        if self.automatically_executed:
            raise ValueError("resolution advice cannot be automatically executed")
        return self


class LlmResolutionAdvice(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    advice_id: str = Field(min_length=1)
    target_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    decision_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    summary: str
    recommended_actions: tuple[RecommendedAction, ...]
    review_questions: tuple[str, ...]
    verification_steps: tuple[str, ...]
    residual_risks: tuple[str, ...]
    based_on_finding_ids: tuple[str, ...]
    based_on_cluster_ids: tuple[str, ...] = ()
    based_on_server_ids: tuple[str, ...] = ()
    based_on_flow_ids: tuple[str, ...]
    based_on_reason_codes: tuple[str, ...]
    model: str | None = None
    prompt_version: str = Field(min_length=1)
    confidence: Confidence
    advice_status: LlmAdviceStatus
    latency_ms: float = Field(ge=0.0)
    request_hash: str | None = None
    output_hash: str | None = None
    call_count: int = Field(ge=0)
    disclaimer: str = "AI-generated, not executed, and not used by the security Gate"
    audit: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_status(self) -> LlmResolutionAdvice:
        if self.advice_status in {LlmAdviceStatus.DISABLED, LlmAdviceStatus.NOT_CONFIGURED} and (
            self.call_count or self.recommended_actions
        ):
            raise ValueError("inactive advice cannot contain calls or actions")
        return self
