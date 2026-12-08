"""M09 authorization, redaction, retention, and audit helpers."""

from __future__ import annotations

from datetime import timedelta

from pydantic import Field

from agentshield.agentguard.contracts.v1.base import UtcDatetime
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.core.redaction import (
    contains_plaintext_secret as contains_plaintext_secret,
)
from agentshield.agentguard.core.redaction import (
    redact_secret_payload as redact_payload,
)
from agentshield.agentguard.core.redaction import (
    redact_secret_text as redact_text,
)
from agentshield.agentguard.security_pipeline.evidence.models import Finding
from agentshield.agentguard.security_pipeline.input_context.models import Sha256
from agentshield.agentguard.security_pipeline.platform.models import (
    Actor,
    AuditAction,
    AuditEvent,
    HeaderReference,
    PlatformModel,
    Role,
    utc_now,
)


class PermissionDeniedError(PermissionError):
    """Raised when an actor lacks the narrowly scoped M09 role."""


class AuthorizationNotFoundError(PermissionError):
    """Raised before remote task creation when authorization is absent or mismatched."""


class RetentionPolicy(PlatformModel):
    task_days: int = Field(default=90, ge=1)
    report_days: int = Field(default=365, ge=1)
    dynamic_evidence_days: int = Field(default=30, ge=1)
    audit_days: int = Field(default=730, ge=1)
    redact_before_persist: bool = True

    def duration_for(self, record_type: str) -> timedelta:
        days = {
            "task": self.task_days,
            "report": self.report_days,
            "dynamic_evidence": self.dynamic_evidence_days,
            "audit": self.audit_days,
        }[record_type]
        return timedelta(days=days)


class RemoteAuthorization(PlatformModel):
    authorization_id: str = Field(min_length=1)
    target_hash: Sha256
    target_url_digest: Sha256
    approved_by: str = Field(min_length=1)
    expires_at: UtcDatetime
    threat_profile: str = Field(min_length=1)
    allowed_header_references: tuple[str, ...] = ()


class AuthorizationRegistry:
    def __init__(self) -> None:
        self._items: dict[str, RemoteAuthorization] = {}

    def register(self, authorization: RemoteAuthorization) -> None:
        self._items[authorization.authorization_id] = authorization

    def require(
        self,
        authorization_id: str,
        *,
        target_hash: str,
        target_url: str,
        threat_profile: str,
        header_references: tuple[HeaderReference, ...],
    ) -> RemoteAuthorization:
        authorization = self._items.get(authorization_id)
        if authorization is None:
            raise AuthorizationNotFoundError("remote authorization does not exist")
        if authorization.expires_at <= utc_now():
            raise AuthorizationNotFoundError("remote authorization is expired")
        if authorization.target_hash != target_hash:
            raise AuthorizationNotFoundError("authorization target hash mismatch")
        if authorization.target_url_digest != canonical_sha256(target_url):
            raise AuthorizationNotFoundError("authorization URL mismatch")
        if authorization.threat_profile != threat_profile:
            raise AuthorizationNotFoundError("authorization threat profile mismatch")
        supplied = {item.reference for item in header_references}
        if not supplied.issubset(authorization.allowed_header_references):
            raise AuthorizationNotFoundError("header reference is outside authorization scope")
        return authorization


def require_role(actor: Actor, role: Role) -> None:
    if not actor.has_role(role):
        raise PermissionDeniedError(f"{role.value} role is required")


def sanitize_finding(finding: Finding) -> Finding:
    evidence = tuple(
        item.model_copy(
            update={
                "raw_excerpt": redact_text(item.raw_excerpt),
                "normalized_excerpt": redact_text(item.normalized_excerpt),
                "raw_payload": redact_payload(item.raw_payload),
                "normalized_payload": redact_payload(item.normalized_payload),
            }
        )
        for item in finding.evidence
    )
    sanitized = finding.model_copy(update={"evidence": evidence})
    return Finding.model_validate(sanitized.model_dump(mode="json"))


def audit_event_digest(event: AuditEvent) -> str:
    return canonical_sha256(
        {
            "action": event.action,
            "actor": event.actor,
            "task_id": event.task_id,
            "authorization_id": event.authorization_id,
            "target_hash": event.target_hash,
            "rule_version": event.rule_version,
            "details": event.details,
            "occurred_at": event.occurred_at.isoformat(),
            "previous_hash": event.previous_hash,
        }
    )


def verify_audit_chain(events: tuple[AuditEvent, ...]) -> bool:
    previous: str | None = None
    for event in events:
        if event.previous_hash != previous or event.event_hash != audit_event_digest(event):
            return False
        previous = event.event_hash
    return True


def build_audit_event(
    *,
    action: AuditAction,
    actor: str,
    previous_hash: str | None,
    task_id: str | None = None,
    authorization_id: str | None = None,
    target_hash: str | None = None,
    rule_version: str | None = None,
    details: dict[str, str] | None = None,
) -> AuditEvent:
    occurred_at = utc_now()
    body = {
        "action": action,
        "actor": actor,
        "task_id": task_id,
        "authorization_id": authorization_id,
        "target_hash": target_hash,
        "rule_version": rule_version,
        "details": details or {},
        "occurred_at": occurred_at.isoformat(),
        "previous_hash": previous_hash,
    }
    event_hash = canonical_sha256(body)
    return AuditEvent(
        event_id=stable_id("audit", event_hash)[:30],
        action=action,
        actor=actor,
        task_id=task_id,
        authorization_id=authorization_id,
        target_hash=target_hash,
        rule_version=rule_version,
        details=details or {},
        occurred_at=occurred_at,
        previous_hash=previous_hash,
        event_hash=event_hash,
    )
