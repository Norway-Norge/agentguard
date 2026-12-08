"""Fail-closed authorization and isolation policy construction."""

from __future__ import annotations

from datetime import UTC, datetime

from agentshield.agentguard.security_pipeline.input_context.models import AuthorizationStatus, McpRemoteContext
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import (
    AuthorizationCheck,
    ExecutionAuthorization,
    IsolationPolicy,
)


def check_authorization(
    context: McpRemoteContext,
    execution: ExecutionAuthorization,
    *,
    now: datetime | None = None,
) -> AuthorizationCheck:
    checked_at = (now or datetime.now(UTC)).astimezone(UTC)
    if context.authorization_status is not AuthorizationStatus.AUTHORIZED:
        return AuthorizationCheck(
            authorized=False, checked_at=checked_at, reason="M01 authorization is denied"
        )
    if execution.authorization_id != context.authorization_id:
        return AuthorizationCheck(
            authorized=False, checked_at=checked_at, reason="authorization ID mismatch"
        )
    if execution.execution_policy_reference != context.execution_policy_reference:
        return AuthorizationCheck(
            authorized=False, checked_at=checked_at, reason="execution policy mismatch"
        )
    if not context.test_window_start <= checked_at <= context.test_window_end:
        return AuthorizationCheck(
            authorized=False, checked_at=checked_at, reason="test window is closed"
        )
    if context.transport not in {"streamable_http", "sse"}:
        return AuthorizationCheck(
            authorized=False, checked_at=checked_at, reason="transport is not allowed"
        )
    return AuthorizationCheck(authorized=True, checked_at=checked_at, reason="authorized")


def isolation_policy(context: McpRemoteContext) -> IsolationPolicy:
    authority = f"{context.host}:{context.port}"
    return IsolationPolicy(allowed_endpoints=(authority, "m06-canary.invalid:443"))
