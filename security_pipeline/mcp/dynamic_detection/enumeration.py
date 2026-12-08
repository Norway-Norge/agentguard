"""MCP initialization inventory and stable snapshot helpers."""

from __future__ import annotations

from collections.abc import Callable

from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import (
    AssetPage,
    McpSession,
    NamedRemoteAsset,
    RemoteInventory,
    RemoteTool,
    ToolPage,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.transport import DynamicMcpTransport


def _all_pages[T](
    fetch: Callable[[str | None], ToolPage | AssetPage],
    *,
    item_type: type[T],
) -> tuple[T, ...]:
    cursor: str | None = None
    seen_cursors: set[str] = set()
    items: list[T] = []
    expected_total: int | None = None
    while True:
        page = fetch(cursor)
        if expected_total is None:
            expected_total = page.total
        elif page.total != expected_total:
            raise ValueError("paginated MCP total changed during enumeration")
        for item in page.items:
            if not isinstance(item, item_type):
                raise TypeError("MCP page contains an unexpected asset type")
            items.append(item)
        if page.next_cursor is None:
            break
        if page.next_cursor in seen_cursors:
            raise ValueError("MCP pagination cursor cycle detected")
        seen_cursors.add(page.next_cursor)
        cursor = page.next_cursor
    if len(items) != expected_total:
        raise ValueError(
            f"MCP pagination incomplete: received {len(items)} of {expected_total} assets"
        )
    return tuple(items)


def enumerate_inventory(
    transport: DynamicMcpTransport,
    session: McpSession,
) -> RemoteInventory:
    tools = _all_pages(
        lambda cursor: transport.list_tools(session, cursor),
        item_type=RemoteTool,
    )
    resources = _all_pages(
        lambda cursor: transport.list_resources(session, cursor),
        item_type=NamedRemoteAsset,
    )
    prompts = _all_pages(
        lambda cursor: transport.list_prompts(session, cursor),
        item_type=NamedRemoteAsset,
    )
    return RemoteInventory(
        session=session,
        tools=tuple(sorted(tools, key=lambda item: item.name)),
        resources=tuple(sorted(resources, key=lambda item: item.name)),
        prompts=tuple(sorted(prompts, key=lambda item: item.name)),
        tools_enumeration_complete=True,
    )
