"""Strict M09 API request contracts."""

from __future__ import annotations

from typing import Any

from pydantic import AnyHttpUrl, Field, model_validator

from agentshield.agentguard.contracts.v1.base import UtcDatetime
from agentshield.agentguard.security_pipeline.common.enums import DetectionMode
from agentshield.agentguard.security_pipeline.input_context.models import Sha256
from agentshield.agentguard.security_pipeline.platform.models import (
    BaselineApproval,
    PlatformModel,
    ScanTask,
    TaskBudget,
)
from agentshield.agentguard.security_pipeline.platform.security import contains_plaintext_secret


class SourceInput(PlatformModel):
    archive_reference: str | None = Field(default=None, pattern=r"^archive-ref://[A-Za-z0-9._/-]+$")
    git_url: AnyHttpUrl | None = None

    @model_validator(mode="after")
    def exactly_one_controlled_source(self) -> SourceInput:
        if bool(self.archive_reference) is bool(self.git_url):
            raise ValueError("provide exactly one archive reference or controlled git URL")
        if self.git_url and (
            self.git_url.scheme != "https"
            or self.git_url.username is not None
            or self.git_url.password is not None
        ):
            raise ValueError("git source must use credential-free HTTPS")
        return self


class StaticScanRequest(PlatformModel):
    source: SourceInput
    target_hash: Sha256
    rule_version: str = Field(min_length=1)
    scoring_version: str = Field(min_length=1)
    detection_mode: DetectionMode = DetectionMode.ENFORCED_GATE
    budget: TaskBudget = Field(default_factory=TaskBudget)


class SkillDynamicAuthorizationRequest(PlatformModel):
    static_task_id: str = Field(pattern=r"^task_[a-f0-9]{24}$")
    valid_for_seconds: int = Field(default=900, ge=60, le=3600)


class SkillBatchScanItem(PlatformModel):
    index: int = Field(ge=0)
    filename: str = Field(min_length=1)
    upload_hash: Sha256
    accepted: bool
    task: ScanTask | None = None
    error_code: str | None = Field(default=None, min_length=1)
    error_message: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def result_matches_acceptance(self) -> SkillBatchScanItem:
        if self.accepted is (self.task is None):
            raise ValueError("accepted batch items require a task")
        if self.accepted and (self.error_code or self.error_message):
            raise ValueError("accepted batch items cannot contain an error")
        if not self.accepted and not (self.error_code and self.error_message):
            raise ValueError("rejected batch items require an error code and message")
        return self


class SkillBatchScanResponse(PlatformModel):
    batch_id: str = Field(pattern=r"^batch_[a-f0-9]{24}$")
    total_count: int = Field(ge=1, le=50)
    accepted_count: int = Field(ge=0, le=50)
    rejected_count: int = Field(ge=0, le=50)
    items: tuple[SkillBatchScanItem, ...] = Field(min_length=1, max_length=50)

    @model_validator(mode="after")
    def counts_match_items(self) -> SkillBatchScanResponse:
        accepted = sum(item.accepted for item in self.items)
        if self.total_count != len(self.items):
            raise ValueError("batch total must match its items")
        if self.accepted_count != accepted:
            raise ValueError("batch accepted count must match its items")
        if self.rejected_count != self.total_count - accepted:
            raise ValueError("batch rejected count must match its items")
        return self


class RemoteScanRequest(PlatformModel):
    url: AnyHttpUrl
    transport: str = Field(pattern=r"^(stdio|sse|streamable-http|websocket)$")
    header_references: dict[str, str] = Field(default_factory=dict)
    threat_profile: str = Field(min_length=1)
    authorization_id: str = Field(min_length=1)
    target_hash: Sha256
    rule_version: str = Field(min_length=1)
    scoring_version: str = Field(min_length=1)
    budget: TaskBudget = Field(default_factory=lambda: TaskBudget(max_calls=50))

    @model_validator(mode="after")
    def references_only(self) -> RemoteScanRequest:
        if any(not value.startswith("secret-ref://") for value in self.header_references.values()):
            raise ValueError("remote headers must be secret references, never raw values")
        payload: Any = {
            "transport": self.transport,
            "threat_profile": self.threat_profile,
        }
        if contains_plaintext_secret(payload):
            raise ValueError("remote scan request contains plaintext secret material")
        return self


class RemoteAuthorizationRequest(PlatformModel):
    url: AnyHttpUrl
    transport: str = Field(pattern=r"^streamable-http$")
    threat_profile: str = Field(min_length=1)
    valid_for_seconds: int = Field(default=900, ge=60, le=3600)
    header_references: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def secure_remote_authorization(self) -> RemoteAuthorizationRequest:
        if (
            self.url.scheme != "https"
            or self.url.username is not None
            or self.url.password is not None
        ):
            raise ValueError("remote authorization target must be credential-free HTTPS")
        if any(
            not reference.startswith("secret-ref://")
            for reference in self.header_references.values()
        ):
            raise ValueError("remote authorization headers must use secret references")
        if self.header_references:
            raise ValueError(
                "remote Header references require a configured secret resolver; "
                "the built-in test runtime is credential-free"
            )
        return self


class RemoteAuthorizationResponse(PlatformModel):
    authorization_id: str = Field(min_length=1)
    target_hash: Sha256
    normalized_url: str = Field(pattern=r"^https://")
    transport: str = Field(pattern=r"^streamable-http$")
    threat_profile: str = Field(min_length=1)
    expires_at: UtcDatetime


class BaselineApprovalRequest(PlatformModel):
    approval: BaselineApproval
    current_target_hash: Sha256
    current_rule_version: str = Field(min_length=1)
