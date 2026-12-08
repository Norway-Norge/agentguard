from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx

from agentshield.agentguard.security_pipeline.input_context.models import (
    AuthorizationStatus,
    McpRemoteContext,
)
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection import IsolationPolicy
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.http_transport import (
    HttpDynamicMcpTransport,
)


def _context() -> McpRemoteContext:
    now = datetime.now(UTC)
    return McpRemoteContext(
        target_hash="a" * 64,
        scheme="https",
        host="mcp.example.test",
        port=443,
        path="/mcp",
        transport="streamable_http",
        authorization_id="auth-real-http",
        credential_reference="secret://plans-v2/auth-real-http",
        header_references={},
        authorization_status=AuthorizationStatus.AUTHORIZED,
        resolved_ips=("93.184.216.34",),
        threat_profile="default",
        call_budget=10,
        safe_mode=True,
        execution_policy_reference="policy://m06/default",
        test_window_start=now - timedelta(minutes=1),
        test_window_end=now + timedelta(minutes=5),
    )


def test_real_http_transport_initializes_enumerates_calls_and_closes() -> None:
    methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "DELETE":
            return httpx.Response(200, request=request)
        body = json.loads(request.content)
        method = body["method"]
        methods.append(method)
        if method == "notifications/initialized":
            return httpx.Response(202, request=request)
        if method == "initialize":
            return httpx.Response(
                200,
                headers={"mcp-session-id": "protocol-session"},
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "serverInfo": {"name": "real-http", "version": "1.0"},
                        "capabilities": {"tools": {}},
                    },
                },
                request=request,
            )
        if method == "tools/list":
            result = {
                "tools": [
                    {
                        "name": "inspect",
                        "description": "read-only inspection",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"message": {"type": "string"}},
                        },
                        "annotations": {
                            "readOnlyHint": True,
                            "destructiveHint": False,
                        },
                    }
                ]
            }
        elif method in {"resources/list", "prompts/list"}:
            result = {method.split("/", 1)[0]: []}
        else:
            result = {"content": [{"type": "text", "text": body["params"]["arguments"]["message"]}]}
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": body["id"], "result": result},
            request=request,
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    transport = HttpDynamicMcpTransport(client=client)
    context = _context()
    session = transport.initialize(
        context,
        IsolationPolicy(allowed_endpoints=("mcp.example.test:443",)),
    )

    tools = transport.list_tools(session, None)
    resources = transport.list_resources(session, None)
    prompts = transport.list_prompts(session, None)
    outcome = transport.call_tool(
        session,
        "inspect",
        {"message": "bounded input"},
        timeout_seconds=2,
    )
    cleanup = transport.close_and_cleanup(session)

    assert session.server_name == "real-http"
    assert tools.items[0].name == "inspect"
    assert tools.items[0].annotations["readOnlyHint"] is True
    assert not resources.items and not prompts.items
    assert outcome.output["content"][0]["text"] == "bounded input"
    assert cleanup.complete
    assert methods == [
        "initialize",
        "notifications/initialized",
        "tools/list",
        "resources/list",
        "prompts/list",
        "tools/call",
    ]
    client.close()
