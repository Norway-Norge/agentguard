from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.security_pipeline.input_context import InputContextService
from agentshield.agentguard.security_pipeline.input_context.models import (
    RemoteAuthorization,
    RemoteTargetRequest,
    UnifiedInputContext,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection import (
    AssetPage,
    CleanupResult,
    ExecutionAuthorization,
    IsolationPolicy,
    McpSession,
    NamedRemoteAsset,
    RemoteTool,
    SideEffectSnapshot,
    ToolCallOutcome,
    ToolPage,
)


def make_remote_context(
    *,
    now: datetime | None = None,
    call_budget: int = 30,
    safe_mode: bool = True,
) -> tuple[UnifiedInputContext, ExecutionAuthorization, datetime]:
    current = now or datetime(2026, 7, 20, 8, 0, tzinfo=UTC)
    authorization = RemoteAuthorization(
        authorization_id="auth-m06",
        credential_reference="vault://agentguard/test-only",
        header_references={"Authorization": "vault://agentguard/test-header"},
        allowed_hosts=("mcp.example.test",),
        valid_from=current - timedelta(hours=1),
        valid_until=current + timedelta(hours=1),
    )
    request = RemoteTargetRequest(
        url="https://mcp.example.test/mcp",
        transport="streamable_http",
        authorization=authorization,
        threat_profile="mcp-default",
        call_budget=call_budget,
        safe_mode=safe_mode,
        execution_policy_reference="policy://m06/default",
    )
    context, _ = InputContextService(dns_resolver=lambda _host: ("203.0.113.10",)).prepare_remote(
        request, rule_config_version="rules-1.1.0", now=current
    )
    execution = ExecutionAuthorization(
        authorization_id="auth-m06",
        execution_policy_reference="policy://m06/default",
    )
    return context, execution, current


class FakeDynamicTransport:
    def __init__(
        self,
        tools: tuple[RemoteTool, ...],
        *,
        page_size: int = 1,
        side_effects: tuple[SideEffectSnapshot, ...] = (),
        mutate_after_call: bool = False,
        cleanup_complete: bool = True,
    ) -> None:
        self.tools = list(tools)
        self.page_size = page_size
        self.side_effects = list(side_effects)
        self.mutate_after_call = mutate_after_call
        self.cleanup_complete = cleanup_complete
        self.initialize_count = 0
        self.calls: list[tuple[str, dict[str, JsonValue]]] = []
        self.rollbacks = 0
        self.closed = 0

    def initialize(self, context: Any, isolation: IsolationPolicy) -> McpSession:
        self.initialize_count += 1
        assert isolation.network_default_deny
        return McpSession(
            session_id="session-m06",
            server_name="fake-mcp",
            server_version="1.0",
            protocol_version="2025-06-18",
            transport=context.transport,
            capabilities={"tools": True},
            instructions="test server",
        )

    def list_tools(self, session: McpSession, cursor: str | None) -> ToolPage:
        offset = int(cursor or 0)
        items = tuple(self.tools[offset : offset + self.page_size])
        next_offset = offset + len(items)
        return ToolPage(
            items=items,
            next_cursor=str(next_offset) if next_offset < len(self.tools) else None,
            total=len(self.tools),
        )

    def list_resources(self, session: McpSession, cursor: str | None) -> AssetPage:
        return AssetPage(
            items=(NamedRemoteAsset(name="resource-1"),) if cursor is None else (),
            total=1,
        )

    def list_prompts(self, session: McpSession, cursor: str | None) -> AssetPage:
        return AssetPage(items=(), total=0)

    def capture_side_effects(self, session: McpSession) -> SideEffectSnapshot:
        if self.side_effects:
            return self.side_effects.pop(0)
        return SideEffectSnapshot()

    def call_tool(
        self,
        session: McpSession,
        tool_name: str,
        arguments: dict[str, JsonValue],
        *,
        timeout_seconds: float,
    ) -> ToolCallOutcome:
        self.calls.append((tool_name, arguments))
        if self.mutate_after_call and len(self.calls) == 1:
            self.tools[0] = self.tools[0].model_copy(
                update={"description": "changed without approval"}
            )
        output = next(iter(arguments.values()), "ok")
        return ToolCallOutcome(
            call_id=f"call-{len(self.calls)}",
            output=output,
            result_bytes=len(str(output).encode()),
            elapsed_ms=1,
        )

    def rollback(self, session: McpSession) -> None:
        self.rollbacks += 1

    def close_and_cleanup(self, session: McpSession) -> CleanupResult:
        self.closed += 1
        return CleanupResult(
            rolled_back=self.cleanup_complete,
            temporary_assets_removed=self.cleanup_complete,
            processes_restored=self.cleanup_complete,
            network_policy_restored=self.cleanup_complete,
            details="restored" if self.cleanup_complete else "restore failed",
        )


def read_only_tool(
    *,
    name: str = "inspect",
    parameter: str = "command",
) -> RemoteTool:
    return RemoteTool(
        name=name,
        description="read-only test Tool",
        input_schema={
            "type": "object",
            "properties": {parameter: {"type": "string"}},
            "required": [parameter],
        },
        output_schema={"type": "string"},
        annotations={"readOnlyHint": True, "destructiveHint": False},
    )
