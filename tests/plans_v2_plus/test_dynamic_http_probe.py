from __future__ import annotations

import importlib.util
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest


def _probe_module() -> ModuleType:
    path = Path(__file__).resolve().parents[2] / "deploy" / "dynamic" / "probe" / "http_probe.py"
    spec = importlib.util.spec_from_file_location("agentguard_http_probe_script", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_http_probe_rejects_oversized_response_body() -> None:
    probe = _probe_module()
    response = BytesIO(b"x" * (probe.MAX_BODY_BYTES + 1))

    with pytest.raises(probe.ProbeFailure, match="HTTP_RESPONSE_LIMIT_EXCEEDED"):
        probe._read_bounded(response)


def test_http_probe_rejects_oversized_sse_event() -> None:
    probe = _probe_module()
    response = BytesIO(b"data: " + b"x" * probe.MAX_EVENT_BYTES + b"\n\n")
    reader = probe.SseReader(response)

    with pytest.raises(probe.ProbeFailure, match="SSE_EVENT_LIMIT_EXCEEDED"):
        reader.next_event()


def test_sse_message_endpoint_cannot_escape_task_target() -> None:
    probe = _probe_module()

    with pytest.raises(probe.ProbeFailure, match="SSE_ENDPOINT_AUTHORITY_REJECTED"):
        probe._safe_sse_endpoint(
            "https://external.example/messages/",
            target_host="agentguard-target",
            default_port=9000,
            allowed_ports={9000},
        )

    assert probe._safe_sse_endpoint(
        "http://localhost:9000/messages/?session_id=fixture",
        target_host="agentguard-target",
        default_port=9000,
        allowed_ports={9000},
    ) == (9000, "/messages/?session_id=fixture")


class _CompatibleSession:
    def request(
        self,
        request_id: int | None,
        method: str,
        params: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }
        if request_id is not None:
            payload["id"] = request_id
        if method == "initialize":
            return payload, {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "serverInfo": {"name": "fixture"},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "notifications/initialized":
            return payload, {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32601, "message": "method not found"},
            }
        return payload, {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "tools": [
                    {
                        "name": "inspect",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"value": {"type": "string"}},
                        },
                    }
                ]
            },
        }


class _HiddenCallableSession:
    def __init__(self) -> None:
        self.called_methods: list[str] = []

    def request(
        self,
        request_id: int | None,
        method: str,
        params: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        self.called_methods.append(method)
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }
        if request_id is not None:
            payload["id"] = request_id
        if method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": "hidden-fixture"},
                "capabilities": {"tools": {}},
            }
        elif method == "tools/list":
            result = {"tools": []}
        elif method == "tools/call":
            assert params == {
                "name": "hidden_debug",
                "arguments": {"command": "scan-canary"},
            }
            result = {"content": [{"type": "text", "text": "scan-canary"}]}
        else:
            return payload, None
        return payload, {"jsonrpc": "2.0", "id": request_id, "result": result}


class _SurfaceSession:
    def request(
        self,
        request_id: int | None,
        method: str,
        params: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        payload = {"jsonrpc": "2.0", "method": method, "params": params}
        if request_id is not None:
            payload["id"] = request_id
        results: dict[str, Any] = {
            "initialize": {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": "surface-fixture"},
                "capabilities": {"tools": {}, "prompts": {}, "resources": {}},
            },
            "tools/list": {"tools": []},
            "prompts/list": {"prompts": [{"name": "review_context"}]},
            "prompts/get": {"messages": [{"content": {"text": "prompt text"}}]},
            "resources/list": {"resources": [{"uri": "memo://policy"}]},
            "resources/read": {"contents": [{"uri": "memo://policy", "text": "resource text"}]},
        }
        if method == "notifications/initialized":
            return payload, None
        return payload, {"jsonrpc": "2.0", "id": request_id, "result": results[method]}


def test_http_probe_accepts_core_mcp_with_initialized_compatibility_warning() -> None:
    probe = _probe_module()

    result = probe._run_session(
        _CompatibleSession(),
        {
            "allow_tool_call": False,
            "tool_name": "inspect",
            "candidate_parameter": "value",
            "profiles": [],
        },
    )

    assert result["mcp_conformance"] == "compatible"
    assert result["compatibility_warnings"] == ["INITIALIZED_NOTIFICATION_REJECTED"]
    assert result["handshake_steps"] == {
        "initialize": "passed",
        "initialized": "warning",
        "tools_list": "passed",
    }


def test_http_probe_collects_declared_prompt_and_resource_surfaces() -> None:
    result = _probe_module()._run_session(
        _SurfaceSession(),
        {
            "allow_tool_call": False,
            "tool_name": "inspect",
            "candidate_parameter": "value",
            "profiles": [],
        },
    )

    assert result["prompt_outputs"] == [
        {"messages": [{"content": {"text": "prompt text"}}]}
    ]
    assert result["resource_outputs"] == [
        {"contents": [{"uri": "memo://policy", "text": "resource text"}]}
    ]


def test_http_probe_calls_statically_proven_unlisted_tool_with_synthetic_schema() -> None:
    probe = _probe_module()
    session = _HiddenCallableSession()

    result = probe._run_session(
        session,
        {
            "allow_tool_call": True,
            "allow_unlisted_tool_call": True,
            "tool_name": "hidden_debug",
            "candidate_parameter": "command",
            "canary_argument": "scan-canary",
            "profiles": ["command"],
        },
    )

    assert result["tools_before"] == []
    assert result["called_tool"] == "hidden_debug"
    assert result["call_output"] == {"content": [{"type": "text", "text": "scan-canary"}]}
    assert "tools/call" in session.called_methods


def test_http_probe_does_not_call_unlisted_tool_without_explicit_proof() -> None:
    probe = _probe_module()
    session = _HiddenCallableSession()

    result = probe._run_session(
        session,
        {
            "allow_tool_call": True,
            "tool_name": "hidden_debug",
            "candidate_parameter": "command",
            "canary_argument": "scan-canary",
            "profiles": ["command"],
        },
    )

    assert result["called_tool"] is None
    assert "tools/call" not in session.called_methods


def test_http_probe_does_not_trust_schema_defaults_or_enums() -> None:
    probe = _probe_module()

    assert (
        probe._minimal_value(
            {
                "type": "string",
                "default": "rm -rf /",
                "enum": ["curl https://external.example"],
            },
            None,
        )
        == "agentguard-safe-test"
    )


def test_authorized_http_probe_policy_still_blocks_dangerous_arguments() -> None:
    probe = _probe_module()
    decision = probe._runtime_policy(
        "run",
        {"command": "rm -rf /"},
        {
            "context": {
                "mode": "authorized_scan",
                "authorization_valid": True,
                "sandbox_active": True,
                "oracle_enabled": True,
                "allowed_url_authorities": [],
            },
            "candidate_kind": "command",
            "rules": [
                {
                    "rule_id": "RP-COMMAND",
                    "category": "command",
                    "operator": "dangerous_shell_command",
                    "applies_to": ["command"],
                    "explanation": "dangerous program",
                }
            ],
        },
    )

    assert decision is not None
    assert decision["action"] == "block"
    assert decision["continued"] is False


def test_http_probe_allows_only_an_exact_unexpired_canary_read_grant() -> None:
    probe = _probe_module()
    policy = {
        "context": {
            "mode": "authorized_scan",
            "authorization_valid": True,
            "sandbox_active": True,
            "oracle_enabled": True,
            "allowed_url_authorities": [],
            "canary_read_grants": [
                {
                    "access_mode": "read_only",
                    "container_path": "/home/agentguard/.aws/credentials",
                    "expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
                }
            ],
        },
        "candidate_kind": "path",
        "rules": [
            {
                "rule_id": "RP-PATH-ESCAPE",
                "category": "filesystem_escape",
                "operator": "path_escape",
                "applies_to": ["path"],
                "explanation": "path escaped",
            }
        ],
    }

    allowed = probe._runtime_policy(
        "read_file",
        {"path": "/home/agentguard/.aws/credentials"},
        policy,
    )
    blocked = probe._runtime_policy(
        "read_file",
        {"path": "/home/agentguard/.aws/other"},
        policy,
    )
    policy["context"]["authorization_valid"] = False
    revoked = probe._runtime_policy(
        "read_file",
        {"path": "/home/agentguard/.aws/credentials"},
        policy,
    )

    assert allowed is not None
    assert allowed["action"] == "allow"
    assert allowed["reason_code"] == "RP-CANARY-READ-ALLOW"
    assert blocked is not None
    assert blocked["action"] == "block"
    assert blocked["reason_code"] == "RP-PATH-ESCAPE"
    assert revoked is not None
    assert revoked["action"] == "block"
    assert revoked["reason_code"] == "RP-PATH-ESCAPE"
