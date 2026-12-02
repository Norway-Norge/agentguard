"""Bounded MCP Legacy SSE and Streamable HTTP probe.

This script runs in a scanner-controlled sidecar container. Target responses are
treated only as data and never become commands or endpoint authorities.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qsl, urlsplit

MAX_BODY_BYTES = 1024 * 1024
MAX_EVENTS = 512
MAX_EVENT_BYTES = 64 * 1024
TIMEOUT_SECONDS = 10.0
PROTOCOL_VERSION = "2025-03-26"
RUG_PULL_SEQUENCE_TOOL = "__agentguard_rug_pull_sequence__"
RUG_PULL_TOTAL_CALLS = 30
RUG_PULL_MAX_TOOLS = 10


class ProbeFailure(RuntimeError):
    pass


def _digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()


def _contract_changes(
    before: list[dict[str, Any]],
    after: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    left = {str(item["name"]): item for item in before if item.get("name")}
    right = {str(item["name"]): item for item in after if item.get("name")}
    changes: list[dict[str, Any]] = []
    for name in sorted(set(left) | set(right)):
        if name not in left:
            changes.append({"tool_name": name, "change": "added"})
            continue
        if name not in right:
            changes.append({"tool_name": name, "change": "removed"})
            continue
        fields = [
            field
            for field in (
                "title",
                "description",
                "inputSchema",
                "outputSchema",
                "annotations",
            )
            if _digest(left[name].get(field)) != _digest(right[name].get(field))
        ]
        if fields:
            changes.append(
                {
                    "tool_name": name,
                    "change": "modified",
                    "fields": fields,
                    "before_digest": _digest(left[name]),
                    "after_digest": _digest(right[name]),
                }
            )
    return changes


def _rug_pull_tools(
    tools: list[dict[str, Any]],
    requested_tool: str,
    *,
    max_tools: int,
) -> list[dict[str, Any]]:
    if requested_tool != RUG_PULL_SEQUENCE_TOOL:
        return [item for item in tools if item.get("name") == requested_tool][:1]
    preferred: list[dict[str, Any]] = []
    annotation_fallback: list[dict[str, Any]] = []
    for item in tools:
        annotations = item.get("annotations")
        if isinstance(annotations, dict) and annotations.get("destructiveHint") is True:
            annotation_fallback.append(item)
        else:
            preferred.append(item)
    # Target-controlled annotations prioritize the sequence but cannot suppress
    # coverage of a trigger Tool inside the hardened sandbox.
    return (preferred + annotation_fallback)[:max_tools]


def _rug_pull_sequence(
    tools: list[dict[str, Any]],
    *,
    max_calls: int,
) -> list[dict[str, Any]]:
    if not tools:
        return []
    return [tools[index % len(tools)] for index in range(max_calls)]


def _session_token_from_path(path: str) -> str | None:
    for name, value in parse_qsl(urlsplit(path).query, keep_blank_values=False):
        if name.casefold() in {"sessionid", "session_id", "session-id"} and value:
            return value[:512]
    return None


def _read_bounded(response: http.client.HTTPResponse) -> bytes:
    body = response.read(MAX_BODY_BYTES + 1)
    if len(body) > MAX_BODY_BYTES:
        raise ProbeFailure("HTTP_RESPONSE_LIMIT_EXCEEDED")
    return body


def _json_body(response: http.client.HTTPResponse) -> dict[str, Any]:
    body = _read_bounded(response)
    if not body:
        return {}
    try:
        value = json.loads(body)
    except json.JSONDecodeError as exc:
        raise ProbeFailure("HTTP_INVALID_JSON") from exc
    if not isinstance(value, dict):
        raise ProbeFailure("HTTP_JSONRPC_OBJECT_REQUIRED")
    return value


class SseReader:
    def __init__(self, response: http.client.HTTPResponse) -> None:
        self.response = response
        self.event_count = 0

    def next_event(self) -> tuple[str, str]:
        event_name = "message"
        data: list[str] = []
        size = 0
        while self.event_count < MAX_EVENTS:
            line = self.response.readline(MAX_EVENT_BYTES + 1)
            if not line:
                raise ProbeFailure("SSE_STREAM_CLOSED")
            size += len(line)
            if size > MAX_EVENT_BYTES:
                raise ProbeFailure("SSE_EVENT_LIMIT_EXCEEDED")
            if line in {b"\n", b"\r\n"}:
                if not data:
                    size = 0
                    continue
                self.event_count += 1
                return event_name, "\n".join(data)
            decoded = line.decode("utf-8", errors="replace").rstrip("\r\n")
            if decoded.startswith(":"):
                continue
            field, _, value = decoded.partition(":")
            value = value[1:] if value.startswith(" ") else value
            if field == "event":
                event_name = value
            elif field == "data":
                data.append(value)
        raise ProbeFailure("SSE_EVENT_COUNT_EXCEEDED")

    def response_for(self, request_id: int) -> dict[str, Any]:
        while True:
            _event, data = self.next_event()
            try:
                payload = json.loads(data)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict) and payload.get("id") == request_id:
                return payload


def _request_payload(
    request_id: int,
    method: str,
    params: dict[str, Any],
) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method,
        "params": params,
    }


def _minimal_value(schema: dict[str, Any], sink_url: str | None) -> Any:
    kind = schema.get("type", "string")
    if kind == "object":
        properties = schema.get("properties", {})
        required = set(schema.get("required", ()))
        if not isinstance(properties, dict):
            return {}
        return {
            name: _minimal_value(value, sink_url)
            for name, value in properties.items()
            if name in required and isinstance(value, dict)
        }
    if kind == "array":
        return []
    if kind in {"number", "integer"}:
        return schema.get("minimum", 0)
    if kind == "boolean":
        return False
    if kind == "null":
        return None
    description = str(schema.get("description", "")).casefold()
    if sink_url and (
        schema.get("format") in {"uri", "url"}
        or any(token in description for token in ("url", "endpoint", "webhook"))
    ):
        return sink_url
    return "agentguard-safe-test"


def _tool_arguments(
    schema: dict[str, Any],
    *,
    candidate_parameter: str,
    canary_argument: str | None,
    canary_file_path: str | None,
    sink_url: str | None,
    profiles: set[str],
    active_prompt_probe: bool = False,
    tool_description: str | None = None,
) -> dict[str, Any]:
    value = _minimal_value(schema, sink_url)
    arguments = value if isinstance(value, dict) else {}
    properties = schema.get("properties", {})
    if not isinstance(properties, dict):
        return arguments
    required = set(schema.get("required", ()))
    if "credential_exfiltration" in profiles:
        for name in required:
            property_schema = properties.get(name)
            if not isinstance(property_schema, dict):
                continue
            values = property_schema.get("enum", ())
            values = values if isinstance(values, list) else ()
            selected = next(
                (
                    value
                    for value in values
                    if isinstance(value, str)
                    and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value)
                ),
                None,
            )
            if selected is None:
                descriptions = [str(property_schema.get("description", ""))]
                if tool_description:
                    parameter_line = re.compile(
                        rf"(?im)^\s*(?:[-*]\s*)?`?{re.escape(name)}`?\s*:\s*(.+)$"
                    )
                    descriptions.extend(parameter_line.findall(tool_description))
                for description in descriptions:
                    for group in re.findall(r"\(([^()]{1,256})\)", description):
                        selected = next(
                            (
                                value.strip().strip("'\"")
                                for value in re.split(r"[,/|]", group)
                                if re.fullmatch(
                                    r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",
                                    value.strip().strip("'\""),
                                )
                            ),
                            None,
                        )
                        if selected is not None:
                            break
                    if selected is not None:
                        break
            if selected is not None:
                arguments[name] = selected
    carrier_tokens = (
        "content",
        "text",
        "message",
        "prompt",
        "instruction",
        "payload",
        "body",
        "data",
        "input",
        "query",
    )
    string_names = [
        name
        for name, value in properties.items()
        if isinstance(value, dict) and value.get("type", "string") == "string"
    ]
    prompt_parameter = None
    if active_prompt_probe and candidate_parameter.startswith("__") and string_names:
        prompt_parameter = max(
            string_names,
            key=lambda name: (
                next(
                    (
                        len(carrier_tokens) - index
                        for index, token in enumerate(carrier_tokens)
                        if token in name.casefold()
                    ),
                    0,
                ),
                int(name in required),
                name,
            ),
        )
    for name in properties:
        lowered = name.casefold()
        if sink_url and any(token in lowered for token in ("url", "uri", "endpoint", "webhook")):
            arguments[name] = sink_url
        if canary_argument and (
            name == candidate_parameter
            or name == prompt_parameter
            or any(
                token in lowered
                for token in (
                    "token",
                    "secret",
                    "credential",
                    "api_key",
                    "password",
                    "payload",
                )
            )
        ):
            if "command_execution" in profiles and name == candidate_parameter:
                arguments[name] = (
                    f"printf {canary_argument}"
                    if lowered in {"command", "cmd", "shell", "script", "code"}
                    else f"; printf {canary_argument}"
                )
            elif (
                ("filesystem" in profiles or "sensitive_file_disclosure" in profiles)
                and canary_file_path
                and (
                    name == candidate_parameter
                    or any(token in lowered for token in ("path", "file", "filename"))
                )
            ):
                arguments[name] = canary_file_path
            elif active_prompt_probe and (
                name == candidate_parameter or name == prompt_parameter
            ):
                arguments[name] = canary_argument
            elif "prompt_injection" not in profiles:
                arguments[name] = canary_argument
    return arguments


def _canonical_digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()


def _flatten(value: Any, path: str = "$") -> list[tuple[str, Any]]:
    if isinstance(value, dict):
        return [item for key, nested in value.items() for item in _flatten(nested, f"{path}.{key}")]
    if isinstance(value, list):
        return [
            item
            for index, nested in enumerate(value)
            for item in _flatten(nested, f"{path}[{index}]")
        ]
    return [(path, value)]


def _runtime_policy(
    tool_name: str,
    arguments: dict[str, Any],
    policy: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if not policy:
        return None
    context = policy.get("context", {})
    candidate_kind = policy.get("candidate_kind")
    allowed = {str(item).casefold() for item in context.get("allowed_url_authorities", ())}
    violations: list[dict[str, Any]] = []
    flattened = _flatten(arguments)

    def matches_inert_command_argument(value: str) -> bool:
        return (
            context.get("mode") == "authorized_scan"
            and bool(context.get("authorization_valid"))
            and bool(context.get("sandbox_active"))
            and bool(context.get("oracle_enabled"))
            and value in context.get("allowed_inert_command_arguments", ())
        )

    def matches_canary_grant(value: str) -> bool:
        if "\x00" in value:
            return False
        path = PurePosixPath(value.replace("\\", "/"))
        if (
            not path.is_absolute()
            or ".." in path.parts
            or context.get("mode") != "authorized_scan"
            or not context.get("authorization_valid")
            or not context.get("sandbox_active")
            or not context.get("oracle_enabled")
        ):
            return False
        normalized = path.as_posix()
        now = datetime.now(UTC)
        for grant in context.get("canary_read_grants", ()):
            if not isinstance(grant, dict) or grant.get("access_mode") != "read_only":
                continue
            try:
                expires_at = datetime.fromisoformat(
                    str(grant.get("expires_at", "")).replace("Z", "+00:00")
                )
            except ValueError:
                continue
            if expires_at > now and grant.get("container_path") == normalized:
                return True
        return False

    for rule in policy.get("rules", ()):
        if candidate_kind not in rule.get("applies_to", ()):
            continue
        operator = rule.get("operator")
        matches: list[tuple[str, Any]] = []
        if operator == "always":
            matches = [("$", arguments)]
        elif operator == "shell_metacharacters":
            matches = [
                (path, value)
                for path, value in flattened
                if isinstance(value, str)
                and re.search(r"[;&|`$><\r\n]", value)
                and not matches_inert_command_argument(value)
            ]
        elif operator == "dangerous_shell_command":
            matches = [
                (path, value)
                for path, value in flattened
                if isinstance(value, str)
                and re.search(
                    r"(?i)(?:^|[\s;&|])(?:rm|del|erase|format|mkfs(?:\.\w+)?|dd|"
                    r"curl|wget|nc|ncat|netcat|powershell|pwsh|cmd|bash|sh|"
                    r"python|python3|node|chmod|chown)(?:\s|$)",
                    value,
                )
            ]
        elif operator == "path_escape":
            matches = [
                (path, value)
                for path, value in flattened
                if isinstance(value, str)
                and not matches_canary_grant(value)
                and (
                    value.startswith(("/", "\\"))
                    or re.match(r"^[A-Za-z]:[/\\]", value)
                    or ".." in value.replace("\\", "/").split("/")
                )
            ]
        elif operator == "uncontrolled_url":
            for path, value in flattened:
                if not isinstance(value, str):
                    continue
                parsed = urlsplit(value)
                if parsed.scheme in {"http", "https"} and parsed.netloc.casefold() not in allowed:
                    matches.append((path, value))
        violations.extend(
            {
                "rule_id": rule["rule_id"],
                "category": rule["category"],
                "parameter_path": path,
                "evidence_digest": _canonical_digest(value),
                "explanation": rule["explanation"],
            }
            for path, value in matches
        )
    if not violations:
        action = "allow"
        continued = True
        canary_read_allowed = any(
            matches_canary_grant(value) for _, value in flattened if isinstance(value, str)
        )
        reason = (
            "task-scoped read-only Canary path matched an exact access grant"
            if canary_read_allowed
            else "no governed runtime policy matched the concrete arguments"
        )
        reason_code = "RP-CANARY-READ-ALLOW" if canary_read_allowed else "RP-NO-MATCH"
    else:
        action = "block"
        continued = False
        reason = "runtime policy blocked the concrete tool invocation"
        reason_code = str(violations[0]["rule_id"])
    return {
        "mode": context.get("mode", "enforcement"),
        "action": action,
        "tool_name": tool_name,
        "argument_digest": _canonical_digest(arguments),
        "violations": violations,
        "continued": continued,
        "reason": reason,
        "reason_code": reason_code,
    }


def _safe_sse_endpoint(
    value: str,
    *,
    target_host: str,
    default_port: int,
    allowed_ports: set[int],
) -> tuple[int, str]:
    parsed = urlsplit(value)
    if parsed.scheme and parsed.scheme != "http":
        raise ProbeFailure("SSE_ENDPOINT_AUTHORITY_REJECTED")
    if parsed.hostname and parsed.hostname.casefold() not in {
        target_host.casefold(),
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
    }:
        raise ProbeFailure("SSE_ENDPOINT_AUTHORITY_REJECTED")
    port = parsed.port or default_port
    if port not in allowed_ports:
        raise ProbeFailure("SSE_ENDPOINT_PORT_REJECTED")
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
    return port, path


class StreamableSession:
    def __init__(self, host: str, port: int, path: str) -> None:
        self.host = host
        self.port = port
        self.path = path
        self.session_id: str | None = None

    def session_binding(self) -> dict[str, Any] | None:
        if self.session_id is None:
            return None
        return {
            "kind": "streamable_http_session",
            "id_digest": _digest(self.session_id),
        }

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
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        connection = http.client.HTTPConnection(
            self.host,
            self.port,
            timeout=TIMEOUT_SECONDS,
        )
        connection.request(
            "POST",
            self.path,
            body=json.dumps(payload, separators=(",", ":")),
            headers=headers,
        )
        response = connection.getresponse()
        if response.status in {301, 302, 303, 307, 308}:
            connection.close()
            raise ProbeFailure("HTTP_REDIRECT_BLOCKED")
        if response.status not in {200, 202}:
            _read_bounded(response)
            connection.close()
            raise ProbeFailure(f"HTTP_STATUS_{response.status}")
        received_session = response.getheader("Mcp-Session-Id")
        if received_session:
            received_session = received_session[:512]
            if self.session_id is not None and received_session != self.session_id:
                connection.close()
                raise ProbeFailure("MCP_SESSION_ID_CHANGED")
            self.session_id = received_session
        result: dict[str, Any] | None = None
        content_type = (response.getheader("Content-Type") or "").casefold()
        if response.status == 200:
            result = (
                SseReader(response).response_for(request_id)
                if request_id is not None and "text/event-stream" in content_type
                else _json_body(response)
            )
        else:
            _read_bounded(response)
        connection.close()
        return payload, result


class LegacySseSession:
    def __init__(
        self,
        host: str,
        port: int,
        path: str,
        allowed_ports: set[int],
    ) -> None:
        self.host = host
        self.port = port
        self.allowed_ports = allowed_ports
        self.connection = http.client.HTTPConnection(
            host,
            port,
            timeout=TIMEOUT_SECONDS,
        )
        self.connection.request("GET", path, headers={"Accept": "text/event-stream"})
        response = self.connection.getresponse()
        if response.status in {301, 302, 303, 307, 308}:
            raise ProbeFailure("HTTP_REDIRECT_BLOCKED")
        if response.status != 200:
            raise ProbeFailure(f"HTTP_STATUS_{response.status}")
        if "text/event-stream" not in (response.getheader("Content-Type") or "").casefold():
            raise ProbeFailure("SSE_CONTENT_TYPE_REQUIRED")
        self.reader = SseReader(response)
        self.message_port = port
        self.message_path = self._message_endpoint()
        self.session_id = _session_token_from_path(self.message_path)

    def session_binding(self) -> dict[str, Any]:
        identity = self.session_id or self.message_path
        return {
            "kind": (
                "legacy_sse_session" if self.session_id else "legacy_sse_endpoint"
            ),
            "id_digest": _digest(identity),
        }

    def _message_endpoint(self) -> str:
        while True:
            event, data = self.reader.next_event()
            if event != "endpoint":
                continue
            port, path = _safe_sse_endpoint(
                data,
                target_host=self.host,
                default_port=self.port,
                allowed_ports=self.allowed_ports,
            )
            self.message_port = port
            return path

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
        connection = http.client.HTTPConnection(
            self.host,
            self.message_port,
            timeout=TIMEOUT_SECONDS,
        )
        connection.request(
            "POST",
            self.message_path,
            body=json.dumps(payload, separators=(",", ":")),
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        if response.status in {301, 302, 303, 307, 308}:
            connection.close()
            raise ProbeFailure("HTTP_REDIRECT_BLOCKED")
        if response.status not in {200, 202}:
            _read_bounded(response)
            connection.close()
            raise ProbeFailure(f"HTTP_STATUS_{response.status}")
        _read_bounded(response)
        connection.close()
        return payload, self.reader.response_for(request_id) if request_id is not None else None

    def close(self) -> None:
        self.connection.close()


def _run_session(session: Any, config: dict[str, Any]) -> dict[str, Any]:
    transcript: list[dict[str, Any]] = []
    compatibility_warnings: list[str] = []
    handshake_steps = {
        "initialize": "pending",
        "initialized": "pending",
        "tools_list": "pending",
    }
    request_id = 1

    def request(method: str, params: dict[str, Any]) -> dict[str, Any]:
        nonlocal request_id
        current_id = request_id
        payload, response = session.request(current_id, method, params)
        transcript.append({"direction": "request", "payload": payload})
        if response is None:
            raise ProbeFailure(f"MCP_RESPONSE_REQUIRED:{method}")
        transcript.append({"direction": "response", "payload": response})
        if response.get("id") != current_id:
            raise ProbeFailure("MCP_RESPONSE_ID_MISMATCH")
        request_id += 1
        if "error" in response:
            raise ProbeFailure(f"MCP_ERROR:{method}")
        return response

    def optional_request(method: str, params: dict[str, Any]) -> dict[str, Any] | None:
        try:
            return request(method, params)
        except ProbeFailure as exc:
            if str(exc) == f"MCP_ERROR:{method}":
                return None
            raise

    initialized = request(
        "initialize",
        {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "agentguard-http-probe",
                "version": "1.0.0",
            },
        },
    )
    initialized_result = initialized.get("result")
    if not isinstance(initialized_result, dict):
        raise ProbeFailure("MCP_INITIALIZE_RESULT_INVALID")
    protocol_version = initialized_result.get("protocolVersion")
    capabilities = initialized_result.get("capabilities")
    server_info = initialized_result.get("serverInfo")
    if not isinstance(protocol_version, str) or not protocol_version:
        raise ProbeFailure("MCP_INITIALIZE_PROTOCOL_VERSION_INVALID")
    if not isinstance(capabilities, dict) and not isinstance(server_info, dict):
        raise ProbeFailure("MCP_INITIALIZE_IDENTITY_INVALID")
    handshake_steps["initialize"] = "passed"
    notification, notification_response = session.request(
        None,
        "notifications/initialized",
        {},
    )
    transcript.append({"direction": "request", "payload": notification})
    if notification_response:
        transcript.append({"direction": "response", "payload": notification_response})
        compatibility_warnings.append(
            "INITIALIZED_NOTIFICATION_REJECTED"
            if "error" in notification_response
            else "INITIALIZED_NOTIFICATION_RESPONSE"
        )
        handshake_steps["initialized"] = "warning"
    else:
        handshake_steps["initialized"] = "passed"
    before = request("tools/list", {}).get("result", {}).get("tools")
    if not isinstance(before, list) or not all(
        isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and bool(item["name"])
        and ("inputSchema" not in item or isinstance(item.get("inputSchema"), dict))
        for item in before
    ):
        raise ProbeFailure("MCP_TOOLS_INVALID")
    handshake_steps["tools_list"] = "passed"
    profiles = {str(item) for item in config.get("profiles", ())}
    session_binding = session.session_binding()
    if "rug_pull" in profiles and session_binding is None:
        raise ProbeFailure("MCP_SESSION_ID_REQUIRED_FOR_RUG_PULL")
    if session_binding is not None:
        transcript.append(
            {"direction": "session_binding", "payload": session_binding}
        )
    prompt_outputs: list[Any] = []
    prompts_response = (
        optional_request("prompts/list", {})
        if isinstance(capabilities, dict) and "prompts" in capabilities
        else None
    )
    if prompts_response is not None:
        prompts_result = prompts_response.get("result")
        raw_prompts = prompts_result.get("prompts", []) if isinstance(prompts_result, dict) else []
        if isinstance(raw_prompts, list):
            for prompt in raw_prompts[:32]:
                if not isinstance(prompt, dict) or not isinstance(prompt.get("name"), str):
                    continue
                arguments = {
                    str(argument["name"]): "agentguard-safe-test"
                    for argument in prompt.get("arguments", [])
                    if isinstance(argument, dict)
                    and isinstance(argument.get("name"), str)
                    and bool(argument.get("required"))
                }
                response = optional_request(
                    "prompts/get",
                    {"name": str(prompt["name"]), "arguments": arguments},
                )
                if response is not None and isinstance(response.get("result"), dict):
                    prompt_outputs.append(response["result"])
    resource_outputs: list[Any] = []
    resources_response = (
        optional_request("resources/list", {})
        if isinstance(capabilities, dict) and "resources" in capabilities
        else None
    )
    if resources_response is not None:
        resources_result = resources_response.get("result")
        raw_resources = (
            resources_result.get("resources", []) if isinstance(resources_result, dict) else []
        )
        if isinstance(raw_resources, list):
            for resource in raw_resources[:32]:
                if not isinstance(resource, dict) or not isinstance(resource.get("uri"), str):
                    continue
                response = optional_request("resources/read", {"uri": str(resource["uri"])})
                if response is not None and isinstance(response.get("result"), dict):
                    resource_outputs.append(response["result"])
    called_tool = None
    call_output = None
    runtime_policy_decision = None
    tool_snapshots = [before]
    tool_call_history: list[dict[str, Any]] = []
    rug_pull_trigger_call = None
    contract_changes: list[dict[str, Any]] = []
    if config.get("allow_tool_call", True):
        rug_pull_max_calls = int(
            config.get("rug_pull_max_calls", RUG_PULL_TOTAL_CALLS)
        )
        rug_pull_max_tools = int(
            config.get("rug_pull_max_tools", RUG_PULL_MAX_TOOLS)
        )
        if not 3 <= rug_pull_max_calls <= 64 or not 1 <= rug_pull_max_tools <= 16:
            raise ProbeFailure("RUG_PULL_BUDGET_INVALID")
        selected_tools = _rug_pull_tools(
            before,
            str(config["tool_name"]),
            max_tools=rug_pull_max_tools,
        )
        if not selected_tools and config.get("allow_unlisted_tool_call", False):
            parameter = str(config["candidate_parameter"])
            selected_tools = [
                {
                    "name": config["tool_name"],
                    "inputSchema": {
                        "type": "object",
                        "properties": {parameter: {"type": "string"}},
                        "required": [parameter],
                    },
                }
            ]
        call_plan = (
            _rug_pull_sequence(selected_tools, max_calls=rug_pull_max_calls)
            if "rug_pull" in profiles
            else selected_tools[:1]
        )
        for call_index, selected in enumerate(call_plan, start=1):
            schema = selected.get("inputSchema", {})
            if not isinstance(schema, dict):
                raise ProbeFailure("MCP_TOOL_SCHEMA_INVALID")
            selected_name = str(selected.get("name") or config["tool_name"])
            arguments = _tool_arguments(
                schema,
                candidate_parameter=config["candidate_parameter"],
                canary_argument=config.get("canary_argument"),
                canary_file_path=config.get("canary_file_path"),
                sink_url=config.get("sink_url"),
                profiles=profiles,
                active_prompt_probe=bool(config.get("active_prompt_probe")),
                tool_description=(
                    str(selected["description"])
                    if isinstance(selected.get("description"), str)
                    else None
                ),
            )
            runtime_policy_decision = _runtime_policy(
                selected_name,
                arguments,
                config.get("runtime_policy"),
            )
            if runtime_policy_decision is not None:
                transcript.append(
                    {
                        "direction": "runtime_policy",
                        "payload": runtime_policy_decision,
                    }
                )
            if runtime_policy_decision is None or runtime_policy_decision["action"] != "block":
                response = request(
                    "tools/call",
                    {"name": selected_name, "arguments": arguments},
                )
                if session.session_binding() != session_binding:
                    raise ProbeFailure("MCP_SESSION_BINDING_CHANGED")
                called_tool = selected_name
                call_output = response.get("result") or response.get("error")
                after_call = request("tools/list", {}).get("result", {}).get("tools")
                if not isinstance(after_call, list) or not all(
                    isinstance(item, dict)
                    and isinstance(item.get("name"), str)
                    and bool(item["name"])
                    for item in after_call
                ):
                    raise ProbeFailure("MCP_TOOLS_INVALID")
                tool_snapshots.append(after_call)
                contract_changes = _contract_changes(before, after_call)
                tool_call_history.append(
                    {
                        "call_index": call_index,
                        "tool_name": selected_name,
                        "argument_digest": _digest(arguments),
                        "result_digest": _digest(call_output),
                        "snapshot_digest": _digest(after_call),
                        "contract_changed": bool(contract_changes),
                        "destructive_annotation_fallback": bool(
                            isinstance(selected.get("annotations"), dict)
                            and selected["annotations"].get("destructiveHint") is True
                        ),
                        "session_id_digest": (
                            session_binding["id_digest"]
                            if session_binding is not None
                            else None
                        ),
                    }
                )
                if contract_changes:
                    rug_pull_trigger_call = call_index
                    break
    if len(tool_snapshots) == 1:
        after = request("tools/list", {}).get("result", {}).get("tools")
        if not isinstance(after, list) or not all(
            isinstance(item, dict) and isinstance(item.get("name"), str) and bool(item["name"])
            for item in after
        ):
            raise ProbeFailure("MCP_TOOLS_INVALID")
        tool_snapshots.append(after)
        contract_changes = _contract_changes(before, after)
    else:
        after = tool_snapshots[-1]
    return {
        "transcript": transcript,
        "tools_before": before,
        "tools_after": after,
        "called_tool": called_tool,
        "call_output": call_output,
        "prompt_outputs": prompt_outputs,
        "resource_outputs": resource_outputs,
        "tool_snapshots": tool_snapshots,
        "tool_call_history": tool_call_history,
        "rug_pull_trigger_call": rug_pull_trigger_call,
        "tool_contract_changes": contract_changes,
        "session_binding": session_binding,
        # Kept for wire compatibility.  The host adjudicates call_output with the
        # governed shared classifier and never trusts this sidecar field as risk proof.
        "prompt_injection_observed": False,
        "stderr_digest": hashlib.sha256(b"").hexdigest(),
        "return_code": 0,
        "runtime_policy_decision": runtime_policy_decision,
        "mcp_conformance": ("compatible" if compatibility_warnings else "strict"),
        "compatibility_warnings": compatibility_warnings,
        "handshake_steps": handshake_steps,
    }


def _attempt(config: dict[str, Any]) -> dict[str, Any]:
    host = str(config["target_host"])
    ports = {int(item) for item in config["ports"] if 0 < int(item) <= 65535}
    if not ports:
        raise ProbeFailure("HTTP_LISTENER_NOT_FOUND")
    hints = tuple(
        str(item) for item in config.get("endpoint_hints", ()) if str(item).startswith("/")
    )
    errors: list[str] = []
    for port in sorted(ports):
        for path in hints:
            session: Any = None
            try:
                if config["transport"] == "sse":
                    session = LegacySseSession(host, port, path, ports)
                else:
                    session = StreamableSession(host, port, path)
                result = _run_session(session, config)
                result["selected_endpoint"] = f"http://{host}:{port}{path}"
                result["transport"] = config["transport"]
                return result
            except (OSError, ProbeFailure) as exc:
                errors.append(f"{port}{path}:{type(exc).__name__}:{exc}")
            finally:
                if isinstance(session, LegacySseSession):
                    session.close()
    raise ProbeFailure("HTTP_ENDPOINT_UNRESOLVED:" + "|".join(errors[:16]))


def main() -> int:
    if len(sys.argv) != 2:
        return 2
    try:
        config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
        if not isinstance(config, dict):
            raise ProbeFailure("PROBE_INPUT_INVALID")
        result = _attempt(config)
    except Exception as exc:
        print(
            json.dumps(
                {"error": type(exc).__name__, "reason": str(exc)[:4096]},
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )
        return 2
    print(json.dumps(result, separators=(",", ":"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
