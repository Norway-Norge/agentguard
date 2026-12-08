from __future__ import annotations

from datetime import timedelta

import pytest

from agentshield.agentguard.security_pipeline.mcp.dynamic_detection import (
    DynamicMcpDetectionService,
    ExecutionAuthorization,
    McpSession,
    ScanTermination,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.enumeration import enumerate_inventory
from agentshield.agentguard.tests.plans_v2.m06_helpers import (
    FakeDynamicTransport,
    make_remote_context,
    read_only_tool,
)


def test_unauthorized_target_performs_zero_transport_operations() -> None:
    context, _, now = make_remote_context()
    transport = FakeDynamicTransport((read_only_tool(),))
    mismatched = ExecutionAuthorization(
        authorization_id="different-authorization",
        execution_policy_reference="policy://m06/default",
    )

    result = DynamicMcpDetectionService(transport).scan(context, mismatched, now=now)

    assert not result.authorization.authorized
    assert result.summary.termination is ScanTermination.AUTHORIZATION_DENIED
    assert result.summary.calls_used == 0
    assert transport.initialize_count == 0
    assert transport.calls == []


def test_closed_test_window_fails_before_session_creation() -> None:
    context, execution, now = make_remote_context()
    transport = FakeDynamicTransport((read_only_tool(),))

    result = DynamicMcpDetectionService(transport).scan(
        context, execution, now=now + timedelta(hours=2)
    )

    assert result.summary.termination is ScanTermination.TEST_WINDOW_CLOSED
    assert transport.initialize_count == 0


def test_tools_list_exhausts_every_page_and_keeps_protocol_metadata() -> None:
    transport = FakeDynamicTransport(
        (
            read_only_tool(name="one"),
            read_only_tool(name="two"),
            read_only_tool(name="three"),
        ),
        page_size=1,
    )
    session = McpSession(
        session_id="s",
        server_name="server",
        server_version="1",
        protocol_version="2025-06-18",
        transport="streamable_http",
    )

    inventory = enumerate_inventory(transport, session)

    assert tuple(tool.name for tool in inventory.tools) == ("one", "three", "two")
    assert inventory.tools_enumeration_complete
    assert inventory.session.protocol_version == "2025-06-18"
    assert len(inventory.resources) == 1


def test_incomplete_pagination_is_rejected() -> None:
    transport = FakeDynamicTransport((read_only_tool(),))
    session = McpSession(
        session_id="s",
        server_name="server",
        server_version="1",
        protocol_version="1",
        transport="sse",
    )
    original = transport.list_tools

    def incomplete(session: McpSession, cursor: str | None):
        page = original(session, cursor)
        return page.model_copy(update={"total": page.total + 1})

    transport.list_tools = incomplete  # type: ignore[method-assign]

    with pytest.raises(ValueError, match="pagination incomplete"):
        enumerate_inventory(transport, session)
