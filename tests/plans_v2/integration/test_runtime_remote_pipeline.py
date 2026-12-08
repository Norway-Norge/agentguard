from __future__ import annotations

import json
from pathlib import Path

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentshield.agentguard.security_pipeline.input_context import InputContextService
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.http_transport import (
    HttpDynamicMcpTransport,
)
from agentshield.agentguard.security_pipeline.platform.api import create_router
from agentshield.agentguard.security_pipeline.platform.application import ScanApplicationService
from agentshield.agentguard.security_pipeline.platform.executors import DynamicScanExecutor
from agentshield.agentguard.security_pipeline.platform.security import AuthorizationRegistry
from agentshield.agentguard.security_pipeline.platform.storage import InMemoryPlatformRepository


def _mcp_handler(request: httpx.Request) -> httpx.Response:
    if request.method == "DELETE":
        return httpx.Response(200, request=request)
    body = json.loads(request.content)
    method = body["method"]
    if method == "notifications/initialized":
        return httpx.Response(202, request=request)
    if method == "initialize":
        result = {
            "protocolVersion": "2025-06-18",
            "serverInfo": {"name": "integration-mcp", "version": "1.0"},
            "capabilities": {"tools": {}},
        }
        headers = {"mcp-session-id": "integration-session"}
    elif method == "tools/list":
        result = {
            "tools": [
                {
                    "name": "inspect",
                    "description": "read-only text inspection",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"message": {"type": "string"}},
                        "required": ["message"],
                    },
                    "annotations": {
                        "readOnlyHint": True,
                        "destructiveHint": False,
                    },
                }
            ]
        }
        headers = {}
    elif method in {"resources/list", "prompts/list"}:
        result = {method.split("/", 1)[0]: []}
        headers = {}
    else:
        result = {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(body["params"]["arguments"], sort_keys=True),
                }
            ]
        }
        headers = {}
    return httpx.Response(
        200,
        headers=headers,
        json={"jsonrpc": "2.0", "id": body.get("id"), "result": result},
        request=request,
    )


def test_admin_authorization_runs_real_remote_mcp_transport_and_report(
    tmp_path: Path,
) -> None:
    del tmp_path
    contexts = InputContextService(dns_resolver=lambda _host: ("93.184.216.34",))
    registry = AuthorizationRegistry()
    http_client = httpx.Client(transport=httpx.MockTransport(_mcp_handler))
    transport = HttpDynamicMcpTransport(client=http_client)
    executor = DynamicScanExecutor(
        registry,
        contexts=contexts,
        transport=transport,
    )
    service = ScanApplicationService(
        repository=InMemoryPlatformRepository(),
        authorizations=registry,
        dynamic_executor=executor,
    )
    app = FastAPI()
    app.include_router(create_router(service, auto_run=True, contexts=contexts))
    client = TestClient(app)
    url = "https://mcp.example.test/mcp"

    approved = client.post(
        "/api/v1/authorizations/remote",
        headers={"X-Actor": "security@example.test", "X-Roles": "admin"},
        json={
            "url": url,
            "transport": "streamable-http",
            "threat_profile": "default",
            "valid_for_seconds": 300,
        },
    )

    assert approved.status_code == 201, approved.text
    authorization = approved.json()
    created = client.post(
        "/api/v1/scan/mcp/remote",
        headers={"X-Actor": "scanner@example.test", "X-Roles": "remote_scanner"},
        json={
            "url": authorization["normalized_url"],
            "transport": authorization["transport"],
            "header_references": {},
            "threat_profile": authorization["threat_profile"],
            "authorization_id": authorization["authorization_id"],
            "target_hash": authorization["target_hash"],
            "rule_version": "mcp-dynamic-rules-1.1.0",
            "scoring_version": "mcp-scoring-1.1.0",
            "budget": {"max_seconds": 60, "max_calls": 20, "max_bytes": 1_000_000},
        },
    )

    assert created.status_code == 202, created.text
    task_id = created.json()["task_id"]
    status = client.get(
        f"/api/v1/tasks/{task_id}",
        headers={"X-Actor": "reader", "X-Roles": "report_reader"},
    )
    assert status.json()["status"] == "completed", status.text
    report = client.get(
        f"/api/v1/tasks/{task_id}/report?format=json",
        headers={"X-Actor": "reader", "X-Roles": "report_reader"},
    )
    assert report.status_code == 200, report.text
    payload = report.json()
    assert payload["target_type"] == "mcp_remote"
    assert payload["dynamic_invocations"]
    assert payload["tool_snapshots"]
    assert payload["calculation_trace"]
    assert any(
        invocation["oracle"]["status"] == "confirmed"
        for invocation in payload["dynamic_invocations"]
    )
    executor.close()
    http_client.close()
