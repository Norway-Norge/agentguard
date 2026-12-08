"""Injectable boundary for real MCP and isolation operations.

The production adapter can use Streamable HTTP or SSE. Tests use an in-memory
adapter, ensuring the detection logic never depends on a cyber-range target.
"""

from __future__ import annotations

from typing import Protocol

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.security_pipeline.input_context.models import McpRemoteContext
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import (
    AssetPage,
    CleanupResult,
    IsolationPolicy,
    McpSession,
    SideEffectSnapshot,
    ToolCallOutcome,
    ToolPage,
)


class DynamicMcpTransport(Protocol):
    def initialize(self, context: McpRemoteContext, isolation: IsolationPolicy) -> McpSession: ...

    def list_tools(self, session: McpSession, cursor: str | None) -> ToolPage: ...

    def list_resources(self, session: McpSession, cursor: str | None) -> AssetPage: ...

    def list_prompts(self, session: McpSession, cursor: str | None) -> AssetPage: ...

    def capture_side_effects(self, session: McpSession) -> SideEffectSnapshot: ...

    def call_tool(
        self,
        session: McpSession,
        tool_name: str,
        arguments: dict[str, JsonValue],
        *,
        timeout_seconds: float,
    ) -> ToolCallOutcome: ...

    def rollback(self, session: McpSession) -> None: ...

    def close_and_cleanup(self, session: McpSession) -> CleanupResult: ...
