"""Strict output contract for generated security key-point analysis."""

from __future__ import annotations

from enum import StrEnum

from pydantic import ConfigDict, Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel, JsonValue


class SecurityAnalysisStatus(StrEnum):
    DISABLED = "DISABLED"
    NOT_CONFIGURED = "NOT_CONFIGURED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class SecurityAnalysisElement(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    value: str = Field(min_length=1, max_length=1_200)
    evidence_refs: tuple[str, ...] = ()


class SecurityKeyPointsAnalysis(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    status: SecurityAnalysisStatus
    target_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    target_type: str = Field(pattern=r"^(skill|mcp_source|mcp_remote)$")
    attack_method: str = ""
    carrier: SecurityAnalysisElement | None = None
    hidden_payload: SecurityAnalysisElement | None = None
    disguise: SecurityAnalysisElement | None = None
    trigger: SecurityAnalysisElement | None = None
    target: SecurityAnalysisElement | None = None
    summary: str = ""
    common_scenarios: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    model: str | None = None
    prompt_version: str = Field(min_length=1)
    latency_ms: float = Field(ge=0.0)
    request_hash: str | None = None
    output_hash: str | None = None
    call_count: int = Field(ge=0)
    disclaimer: str = "AI 生成的证据摘要；不改变检测结论或 Gate 决策。"
    audit: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_status(self) -> SecurityKeyPointsAnalysis:
        if self.status in {
            SecurityAnalysisStatus.DISABLED,
            SecurityAnalysisStatus.NOT_CONFIGURED,
        } and self.call_count:
            raise ValueError("inactive security analysis cannot contain an LLM call")
        if self.status is SecurityAnalysisStatus.COMPLETED and self.call_count != 1:
            raise ValueError("completed security analysis requires exactly one LLM call")
        if self.status is SecurityAnalysisStatus.FAILED and not self.audit.get("error_type"):
            raise ValueError("failed security analysis requires an error type")
        return self
