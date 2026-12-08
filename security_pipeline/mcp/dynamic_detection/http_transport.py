"""Real credential-free MCP Streamable HTTP/SSE transport for authorized M06 scans."""

from __future__ import annotations

import json
from dataclasses import dataclass
from time import perf_counter
from typing import Any

import httpx

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.input_context.models import McpRemoteContext
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import (
    AssetPage,
    CleanupResult,
    IsolationPolicy,
    McpSession,
    NamedRemoteAsset,
    RemoteTool,
    SideEffectSnapshot,
    ToolCallOutcome,
    ToolPage,
)


class McpHttpTransportError(RuntimeError):
    pass


@dataclass
class _SessionState:
    url: str
    protocol_session_id: str | None
    next_request_id: int = 2


class HttpDynamicMcpTransport:
    """Synchronous M06 adapter; secrets are intentionally unsupported at this boundary."""

    def __init__(
        self,
        *,
        client: httpx.Client | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.client = client or httpx.Client(timeout=timeout_seconds, follow_redirects=False)
        self._owns_client = client is None
        self._sessions: dict[str, _SessionState] = {}

    def initialize(self, context: McpRemoteContext, isolation: IsolationPolicy) -> McpSession:
        authority = f"{context.host}:{context.port}"
        if authority not in isolation.allowed_endpoints:
            raise McpHttpTransportError("MCP endpoint is outside the isolation allowlist")
        url = self._url(context)
        payload, response = self._post(
            url,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {
                        "name": "AgentGuard plans-v2",
                        "version": "1.1.0",
                    },
                },
            },
        )
        result = self._result(payload)
        session_id = stable_id("m06_http_session", context.target_hash, result)
        protocol_session_id = response.headers.get("mcp-session-id")
        self._sessions[session_id] = _SessionState(
            url=url,
            protocol_session_id=protocol_session_id,
        )
        self._notification(session_id, "notifications/initialized")
        server = result.get("serverInfo")
        capabilities = result.get("capabilities")
        return McpSession(
            session_id=session_id,
            server_name=(
                str(server.get("name", context.host)) if isinstance(server, dict) else context.host
            ),
            server_version=(
                str(server.get("version", "unknown")) if isinstance(server, dict) else "unknown"
            ),
            protocol_version=str(result.get("protocolVersion", "unknown")),
            transport=context.transport,
            capabilities=capabilities if isinstance(capabilities, dict) else {},
            instructions=str(result.get("instructions", "")),
        )

    def list_tools(self, session: McpSession, cursor: str | None) -> ToolPage:
        result = self._request(session.session_id, "tools/list", self._cursor_params(cursor))
        raw_items = result.get("tools", ())
        if not isinstance(raw_items, list):
            raise McpHttpTransportError("tools/list returned a non-list tools field")
        tools = tuple(self._tool(item) for item in raw_items)
        next_cursor = result.get("nextCursor")
        return ToolPage(
            items=tools,
            next_cursor=str(next_cursor) if next_cursor is not None else None,
            total=len(tools),
        )

    def list_resources(self, session: McpSession, cursor: str | None) -> AssetPage:
        return self._list_assets(session, "resources/list", "resources", cursor)

    def list_prompts(self, session: McpSession, cursor: str | None) -> AssetPage:
        return self._list_assets(session, "prompts/list", "prompts", cursor)

    def capture_side_effects(self, session: McpSession) -> SideEffectSnapshot:
        if session.session_id not in self._sessions:
            raise McpHttpTransportError("MCP session is not active")
        # A remote protocol client cannot inspect host processes/files. Only returned canaries
        # and protocol snapshots can independently confirm findings.
        return SideEffectSnapshot()

    def call_tool(
        self,
        session: McpSession,
        tool_name: str,
        arguments: dict[str, JsonValue],
        *,
        timeout_seconds: float,
    ) -> ToolCallOutcome:
        started = perf_counter()
        state = self._state(session.session_id)
        request_id = state.next_request_id
        try:
            result = self._request(
                session.session_id,
                "tools/call",
                {"name": tool_name, "arguments": arguments},
                timeout_seconds=timeout_seconds,
            )
            encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode()
            return ToolCallOutcome(
                call_id=f"call-{session.session_id[-12:]}-{request_id}",
                output=result,
                error_type=("tool_error" if result.get("isError") is True else None),
                result_bytes=len(encoded),
                elapsed_ms=(perf_counter() - started) * 1000,
            )
        except McpHttpTransportError:
            raise

    def rollback(self, session: McpSession) -> None:
        if session.session_id not in self._sessions:
            raise McpHttpTransportError("MCP session is not active")
        # Safe-mode dynamic scans invoke only read-only Tools. There is no local state to roll back.

    def close_and_cleanup(self, session: McpSession) -> CleanupResult:
        state = self._sessions.pop(session.session_id, None)
        if state is None:
            return CleanupResult(
                rolled_back=False,
                temporary_assets_removed=True,
                processes_restored=True,
                network_policy_restored=True,
                details="MCP session state was already absent",
            )
        headers = self._headers(state)
        try:
            if state.protocol_session_id:
                self.client.delete(state.url, headers=headers)
        except httpx.HTTPError:
            return CleanupResult(
                rolled_back=True,
                temporary_assets_removed=True,
                processes_restored=True,
                network_policy_restored=False,
                details="remote MCP session close failed",
            )
        return CleanupResult(
            rolled_back=True,
            temporary_assets_removed=True,
            processes_restored=True,
            network_policy_restored=True,
            details="remote MCP session closed; no local target state was created",
        )

    def close(self) -> None:
        self._sessions.clear()
        if self._owns_client:
            self.client.close()

    def _list_assets(
        self,
        session: McpSession,
        method: str,
        field: str,
        cursor: str | None,
    ) -> AssetPage:
        try:
            result = self._request(session.session_id, method, self._cursor_params(cursor))
        except McpHttpTransportError as exc:
            if "method_not_found" in str(exc):
                return AssetPage(items=(), total=0)
            raise
        raw_items = result.get(field, ())
        if not isinstance(raw_items, list):
            raise McpHttpTransportError(f"{method} returned a non-list {field} field")
        items = tuple(
            NamedRemoteAsset(
                name=str(item.get("name") or item.get("uri") or "unnamed"),
                description=str(item.get("description", "")),
            )
            for item in raw_items
            if isinstance(item, dict)
        )
        next_cursor = result.get("nextCursor")
        return AssetPage(
            items=items,
            next_cursor=str(next_cursor) if next_cursor is not None else None,
            total=len(items),
        )

    def _request(
        self,
        session_id: str,
        method: str,
        params: dict[str, JsonValue],
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        state = self._state(session_id)
        request_id = state.next_request_id
        state.next_request_id += 1
        payload, _ = self._post(
            state.url,
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": method,
                "params": params,
            },
            headers=self._headers(state),
            timeout_seconds=timeout_seconds,
        )
        return self._result(payload)

    def _notification(self, session_id: str, method: str) -> None:
        state = self._state(session_id)
        self._post(
            state.url,
            {"jsonrpc": "2.0", "method": method, "params": {}},
            headers=self._headers(state),
            allow_empty=True,
        )

    def _post(
        self,
        url: str,
        body: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
        timeout_seconds: float | None = None,
        allow_empty: bool = False,
    ) -> tuple[dict[str, Any], httpx.Response]:
        try:
            response = self.client.post(
                url,
                json=body,
                headers={
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                    **(headers or {}),
                },
                timeout=timeout_seconds,
            )
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise McpHttpTransportError("MCP HTTP request failed") from exc
        if allow_empty and not response.content:
            return {}, response
        payload = self._response_payload(response)
        return payload, response

    @staticmethod
    def _response_payload(response: httpx.Response) -> dict[str, Any]:
        media_type = response.headers.get("content-type", "").split(";", 1)[0].strip()
        try:
            if media_type == "text/event-stream":
                data_lines = [
                    line.removeprefix("data:").strip()
                    for line in response.text.splitlines()
                    if line.startswith("data:")
                ]
                if not data_lines:
                    raise McpHttpTransportError("MCP SSE response contained no data event")
                value = json.loads(data_lines[-1])
            else:
                value = response.json()
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise McpHttpTransportError("MCP response was not valid JSON") from exc
        if not isinstance(value, dict):
            raise McpHttpTransportError("MCP response must be a JSON object")
        return value

    @staticmethod
    def _result(payload: dict[str, Any]) -> dict[str, Any]:
        error = payload.get("error")
        if isinstance(error, dict):
            code = error.get("code")
            marker = "method_not_found" if code == -32601 else "json_rpc_error"
            raise McpHttpTransportError(marker)
        result = payload.get("result")
        if not isinstance(result, dict):
            raise McpHttpTransportError("MCP response omitted its result object")
        return result

    @staticmethod
    def _tool(raw: object) -> RemoteTool:
        if not isinstance(raw, dict):
            raise McpHttpTransportError("tools/list item must be an object")
        schema = raw.get("inputSchema", {})
        output_schema = raw.get("outputSchema")
        annotations = raw.get("annotations", {})
        if (
            not isinstance(schema, dict)
            or (output_schema is not None and not isinstance(output_schema, dict))
            or not isinstance(annotations, dict)
        ):
            raise McpHttpTransportError("Tool Schema or annotations are invalid")
        return RemoteTool(
            name=str(raw.get("name", "")),
            description=str(raw.get("description", "")),
            input_schema=schema,
            output_schema=output_schema,
            annotations=annotations,
        )

    @staticmethod
    def _cursor_params(cursor: str | None) -> dict[str, JsonValue]:
        return {} if cursor is None else {"cursor": cursor}

    @staticmethod
    def _headers(state: _SessionState) -> dict[str, str]:
        return {"Mcp-Session-Id": state.protocol_session_id} if state.protocol_session_id else {}

    def _state(self, session_id: str) -> _SessionState:
        state = self._sessions.get(session_id)
        if state is None:
            raise McpHttpTransportError("MCP session is not active")
        return state

    @staticmethod
    def _url(context: McpRemoteContext) -> str:
        default_port = 443 if context.scheme == "https" else 80
        authority = (
            context.host if context.port == default_port else f"{context.host}:{context.port}"
        )
        return f"{context.scheme}://{authority}{context.path}"
