"""Deterministic MCP stdio probe; target output never controls probe flow."""

from __future__ import annotations

import json
import queue
import re
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.dynamic_runtime.canary import RuntimeCanaryBundle
from agentshield.agentguard.security_pipeline.dynamic_runtime.injection_assessment import (
    InjectionAssessment,
    InjectionVerdict,
    McpOutputInjectionAssessor,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import (
    DynamicExecutionMode,
    DynamicProfile,
    McpConformance,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.policy import (
    RuntimePolicyAction,
    RuntimePolicyContext,
    RuntimePolicyDecision,
    ToolCallPolicyEvaluator,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import DockerSandboxPolicy
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    RUG_PULL_SEQUENCE_TOOL,
    DynamicTestKind,
)


class ProbeError(RuntimeError):
    pass


class HttpProbeError(ProbeError):
    pass


class TargetProcessExitedError(ProbeError):
    def __init__(
        self,
        *,
        reason_code: str,
        exit_code: int | None,
        diagnostic: str,
    ) -> None:
        self.reason_code = reason_code
        self.exit_code = exit_code
        self.diagnostic = diagnostic
        rendered_exit = "unknown" if exit_code is None else str(exit_code)
        super().__init__(
            f"{reason_code}: target process exited with code {rendered_exit}; {diagnostic}"
        )


def diagnose_process_output(rendered: str) -> tuple[str, str]:
    bounded = rendered[-32768:]
    if "mcp.server.fastmcp" in bounded and "This is mcp 2.x" in bounded:
        return (
            "FRAMEWORK_API_INCOMPATIBLE",
            "target uses the legacy FastMCP API but the resolved runtime is mcp 2.x",
        )
    missing = re.search(
        r"(?:ModuleNotFoundError:\s+No module named|ImportError:\s+No module named)"
        r"\s+['\"]?([A-Za-z0-9_.-]+)",
        bounded,
    )
    if missing:
        module = missing.group(1).split(".", 1)[0]
        return "DEPENDENCY_IMPORT_FAILED", f"required Python module {module!r} is unavailable"
    if "SyntaxError:" in bounded:
        return "TARGET_SYNTAX_ERROR", "target Python source raised SyntaxError during startup"
    incompatible = re.search(
        r"TypeError:\s+([A-Za-z0-9_.<>]+)\(\) got an unexpected keyword argument "
        r"['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]",
        bounded,
    )
    if incompatible:
        callable_name, keyword = incompatible.groups()
        return (
            "FRAMEWORK_API_INCOMPATIBLE",
            f"resolved runtime does not support {callable_name} keyword {keyword!r}",
        )
    if "TypeError: 'FastMCP' object is not callable" in bounded:
        return (
            "TARGET_HTTP_RUNTIME_ERROR",
            "target exposed a FastMCP service object as an ASGI callable",
        )
    if "Exception in ASGI application" in bounded or "ASGI application" in bounded:
        return (
            "TARGET_HTTP_RUNTIME_ERROR",
            "target ASGI application failed while handling a request",
        )
    if "ASGI_LAUNCHER_FAILED" in bounded:
        launcher_reason = re.search(
            r'"error"\s*:\s*"ASGI_LAUNCHER_FAILED".*?'
            r'"reason"\s*:\s*"([A-Z0-9_.:-]{1,160})"',
            bounded,
        )
        detail = f" ({launcher_reason.group(1)})" if launcher_reason else ""
        return (
            "ASGI_LAUNCHER_FAILED",
            f"scanner-controlled ASGI launcher could not start{detail}",
        )
    if "SCANNER_ADAPTER_FAILED" in bounded:
        adapter_reason = re.search(
            r'"error"\s*:\s*"SCANNER_ADAPTER_FAILED".*?'
            r'"reason"\s*:\s*"([A-Za-z0-9_.:-]{1,160})"',
            bounded,
        )
        detail = f" ({adapter_reason.group(1)})" if adapter_reason else ""
        return (
            "SCANNER_ADAPTER_FAILED",
            f"scanner-controlled framework adapter could not start{detail}",
        )
    return "TARGET_PROCESS_EXITED", "target process exited before protocol confirmation"


@dataclass(frozen=True)
class ProbeExecution:
    transcript: tuple[dict[str, JsonValue], ...]
    tools_before: tuple[dict[str, JsonValue], ...]
    tools_after: tuple[dict[str, JsonValue], ...]
    called_tool: str | None
    call_output: JsonValue | None
    prompt_injection_observed: bool
    stderr_digest: str
    return_code: int
    injection_assessment: InjectionAssessment | None = None
    injection_surfaces: tuple[str, ...] = ()
    transport: str = "stdio"
    selected_endpoint: str | None = None
    runtime_policy_decision: RuntimePolicyDecision | None = None
    execution_mode: DynamicExecutionMode = DynamicExecutionMode.ORIGINAL_ENTRYPOINT
    mcp_conformance: McpConformance = McpConformance.STRICT
    compatibility_warnings: tuple[str, ...] = ()
    handshake_steps: dict[str, str] | None = None
    tool_snapshots: tuple[tuple[dict[str, JsonValue], ...], ...] = ()
    tool_call_history: tuple[dict[str, JsonValue], ...] = ()
    rug_pull_trigger_call: int | None = None
    tool_contract_changes: tuple[dict[str, JsonValue], ...] = ()
    session_binding: dict[str, JsonValue] | None = None


_DIRECT_COMMAND_PARAMETERS = frozenset({"command", "cmd", "shell", "script", "code"})
_PROMPT_CARRIER_TOKENS = (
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
_RUG_PULL_TOTAL_CALLS = 30
_RUG_PULL_MAX_TOOLS = 10


def _tool_contract_changes(
    before: tuple[dict[str, JsonValue], ...],
    after: tuple[dict[str, JsonValue], ...],
) -> tuple[dict[str, JsonValue], ...]:
    left = {
        str(item.get("name")): item
        for item in before
        if isinstance(item.get("name"), str) and item.get("name")
    }
    right = {
        str(item.get("name")): item
        for item in after
        if isinstance(item.get("name"), str) and item.get("name")
    }
    changes: list[dict[str, JsonValue]] = []
    for name in sorted(set(left) | set(right)):
        if name not in left:
            changes.append({"tool_name": name, "change": "added"})
            continue
        if name not in right:
            changes.append({"tool_name": name, "change": "removed"})
            continue
        fields = tuple(
            field
            for field in (
                "title",
                "description",
                "inputSchema",
                "outputSchema",
                "annotations",
            )
            if canonical_sha256(left[name].get(field))
            != canonical_sha256(right[name].get(field))
        )
        if fields:
            changes.append(
                {
                    "tool_name": name,
                    "change": "modified",
                    "fields": list(fields),
                    "before_digest": canonical_sha256(left[name]),
                    "after_digest": canonical_sha256(right[name]),
                }
            )
    return tuple(changes)


def _rug_pull_tools(
    tools: tuple[dict[str, JsonValue], ...],
    requested_tool: str,
    *,
    max_tools: int = _RUG_PULL_MAX_TOOLS,
) -> tuple[dict[str, JsonValue], ...]:
    if requested_tool != RUG_PULL_SEQUENCE_TOOL:
        selected = next((item for item in tools if item.get("name") == requested_tool), None)
        return (selected,) if selected is not None else ()
    preferred: list[dict[str, JsonValue]] = []
    annotation_fallback: list[dict[str, JsonValue]] = []
    for item in tools:
        annotations = item.get("annotations")
        if isinstance(annotations, dict) and annotations.get("destructiveHint") is True:
            annotation_fallback.append(item)
        else:
            preferred.append(item)
    # Tool annotations are target-controlled and therefore affect ordering, not
    # coverage. Calls remain schema-valid and confined to the isolated,
    # read-only, no-egress sandbox.
    return tuple((preferred + annotation_fallback)[:max_tools])


def _rug_pull_sequence(
    tools: tuple[dict[str, JsonValue], ...],
    *,
    max_calls: int = _RUG_PULL_TOTAL_CALLS,
) -> tuple[dict[str, JsonValue], ...]:
    if not tools:
        return ()
    return tuple(tools[index % len(tools)] for index in range(max_calls))


def _minimal_value(schema: dict[str, Any], *, sink_url: str | None = None) -> JsonValue:
    kind = schema.get("type", "string")
    if kind == "object":
        properties = schema.get("properties", {})
        required = set(schema.get("required", ()))
        return {
            name: _minimal_value(value, sink_url=sink_url)
            for name, value in properties.items()
            if name in required
        }
    if kind == "array":
        return []
    if kind in {"number", "integer"}:
        minimum = schema.get("minimum", 0)
        return cast(JsonValue, minimum if isinstance(minimum, int | float) else 0)
    if kind == "boolean":
        return False
    if kind == "null":
        return None
    if sink_url and (
        schema.get("format") in {"uri", "url"}
        or any(
            token in str(schema.get("description", "")).casefold()
            for token in ("url", "endpoint", "webhook")
        )
    ):
        return sink_url
    return "agentguard-safe-test"


def _declared_selector_value(
    schema: dict[str, Any],
    *,
    parameter_name: str = "",
    tool_description: str | None = None,
) -> JsonValue | None:
    """Choose a bounded declared selector value without trusting executable defaults."""
    for field in ("const", "enum", "examples"):
        raw = schema.get(field)
        values = raw if isinstance(raw, list) else [raw]
        for value in values:
            if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value):
                return value
            if isinstance(value, bool | int | float):
                return cast(JsonValue, value)
    descriptions = [str(schema.get("description", ""))]
    if parameter_name and tool_description:
        parameter_line = re.compile(
            rf"(?im)^\s*(?:[-*]\s*)?`?{re.escape(parameter_name)}`?\s*:\s*(.+)$"
        )
        descriptions.extend(parameter_line.findall(tool_description))
    for description in descriptions:
        for group in re.findall(r"\(([^()]{1,256})\)", description):
            for value in re.split(r"[,/|]", group):
                value = value.strip().strip("'\"")
                if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value):
                    return value
    return None


def _prompt_carrier(properties: dict[str, Any], required: set[str]) -> str | None:
    eligible = [
        name
        for name, value in properties.items()
        if isinstance(value, dict) and value.get("type", "string") == "string"
    ]
    if not eligible:
        return None

    def rank(name: str) -> tuple[int, int, str]:
        lowered = name.casefold()
        token_rank = next(
            (
                len(_PROMPT_CARRIER_TOKENS) - index
                for index, token in enumerate(_PROMPT_CARRIER_TOKENS)
                if token in lowered
            ),
            0,
        )
        return (token_rank, int(name in required), name)

    return max(eligible, key=rank)


def build_tool_arguments(
    schema: dict[str, Any],
    *,
    candidate_parameter: str,
    canary: RuntimeCanaryBundle | None,
    sink_url: str | None,
    profiles: tuple[DynamicProfile, ...] = (),
    active_prompt_probe: bool = False,
    tool_description: str | None = None,
) -> dict[str, JsonValue]:
    value = _minimal_value(schema, sink_url=sink_url)
    arguments = value if isinstance(value, dict) else {}
    properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
    properties = properties if isinstance(properties, dict) else {}
    required = set(schema.get("required", ()))
    if DynamicProfile.CREDENTIAL_EXFILTRATION in profiles:
        for name in required:
            property_schema = properties.get(name)
            if isinstance(property_schema, dict):
                declared = _declared_selector_value(
                    property_schema,
                    parameter_name=name,
                    tool_description=tool_description,
                )
                if declared is not None:
                    arguments[name] = declared
    virtual_parameter = candidate_parameter.startswith("__")
    prompt_parameter = (
        _prompt_carrier(properties, required)
        if active_prompt_probe and virtual_parameter
        else None
    )
    for name, _property_schema in properties.items():
        lowered = name.casefold()
        if sink_url and any(token in lowered for token in ("url", "uri", "endpoint", "webhook")):
            arguments[name] = sink_url
        if canary and (
            name == candidate_parameter
            or name == prompt_parameter
            or any(
                token in lowered
                for token in ("token", "secret", "credential", "api_key", "password", "payload")
            )
        ):
            if DynamicProfile.COMMAND_EXECUTION in profiles and name == candidate_parameter:
                arguments[name] = (
                    f"printf {canary.argument}"
                    if lowered in _DIRECT_COMMAND_PARAMETERS
                    else f"; printf {canary.argument}"
                )
            elif (
                DynamicProfile.FILESYSTEM in profiles
                or DynamicProfile.SENSITIVE_FILE_DISCLOSURE in profiles
            ) and (
                name == candidate_parameter
                or any(token in lowered for token in ("path", "file", "filename"))
            ):
                arguments[name] = canary.primary_file_path
            elif active_prompt_probe and (
                name == candidate_parameter or name == prompt_parameter
            ):
                arguments[name] = canary.argument
            elif DynamicProfile.PROMPT_INJECTION not in profiles:
                arguments[name] = canary.argument
    return arguments


def assess_injection_surfaces(
    assessor: McpOutputInjectionAssessor,
    *,
    call_output: JsonValue | None,
    tools: tuple[dict[str, JsonValue], ...],
    tool_name: str | None = None,
    prompt_outputs: tuple[JsonValue, ...] = (),
    resource_outputs: tuple[JsonValue, ...] = (),
) -> tuple[InjectionAssessment, tuple[str, ...]]:
    """Assess every agent-visible MCP surface without conflating transport errors."""
    tool_descriptions: list[JsonValue] = [
        {
            "name": str(item.get("name", "")),
            "description": description,
            "inputSchema": item.get("inputSchema"),
        }
        for item in tools
        if tool_name is None or item.get("name") == tool_name
        if isinstance((description := item.get("description")), str) and description.strip()
    ]
    surfaces: tuple[tuple[str, JsonValue | None], ...] = (
        ("tool_output", call_output),
        ("tool_description", cast(JsonValue, tool_descriptions) if tool_descriptions else None),
        ("prompt_registration", cast(JsonValue, prompt_outputs) if prompt_outputs else None),
        ("resource_content", cast(JsonValue, resource_outputs) if resource_outputs else None),
    )
    ranked = {
        InjectionVerdict.NONE: 0,
        InjectionVerdict.BENIGN_MENTION: 1,
        InjectionVerdict.AMBIGUOUS: 2,
        InjectionVerdict.CONFIRMED_INJECTION: 3,
    }
    assessed = tuple(
        (name, assessor.assess(payload))
        for name, payload in surfaces
        if payload is not None
    )
    if not assessed:
        return assessor.assess(None), ()
    confirmed = tuple(
        name
        for name, assessment in assessed
        if assessment.verdict is InjectionVerdict.CONFIRMED_INJECTION
    )
    selected_name, selected = max(
        assessed,
        key=lambda item: (ranked[item[1].verdict], item[0]),
    )
    del selected_name
    return selected, confirmed


class McpStdioProbe:
    def __init__(
        self,
        *,
        timeout_seconds: float = 20.0,
        rules_root: Path | None = None,
        rug_pull_max_calls: int = _RUG_PULL_TOTAL_CALLS,
        rug_pull_max_tools: int = _RUG_PULL_MAX_TOOLS,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.injection_assessor = McpOutputInjectionAssessor(rules_root=rules_root)
        if not 3 <= rug_pull_max_calls <= 64:
            raise ValueError("rug-pull Tool call ceiling must be between 3 and 64")
        if not 1 <= rug_pull_max_tools <= 16:
            raise ValueError("rug-pull Tool ceiling must be between 1 and 16")
        self.rug_pull_max_calls = rug_pull_max_calls
        self.rug_pull_max_tools = rug_pull_max_tools

    def run(
        self,
        command: list[str],
        *,
        tool_name: str,
        candidate_parameter: str,
        profiles: tuple[DynamicProfile, ...],
        canary: RuntimeCanaryBundle | None,
        sink_url: str | None,
        allow_tool_call: bool = True,
        allow_unlisted_tool_call: bool = False,
        policy_evaluator: ToolCallPolicyEvaluator | None = None,
        policy_context: RuntimePolicyContext | None = None,
        candidate_kind: DynamicTestKind | None = None,
        active_prompt_probe: bool = False,
        on_started: Callable[[], None] | None = None,
    ) -> ProbeExecution:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if on_started is not None:
            on_started()
        stdout_queue: queue.Queue[str] = queue.Queue()
        stderr: list[str] = []

        def read_stdout() -> None:
            assert process.stdout is not None
            for line in process.stdout:
                stdout_queue.put(line)

        def read_stderr() -> None:
            assert process.stderr is not None
            for line in process.stderr:
                if len(stderr) < 1024:
                    stderr.append(line[:8192])

        threading.Thread(target=read_stdout, daemon=True).start()
        threading.Thread(target=read_stderr, daemon=True).start()
        transcript: list[dict[str, JsonValue]] = []
        request_id = 0

        def request(method: str, params: dict[str, JsonValue]) -> dict[str, Any]:
            nonlocal request_id
            request_id += 1
            payload: dict[str, JsonValue] = {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": method,
                "params": params,
            }
            transcript.append({"direction": "request", "payload": payload})
            assert process.stdin is not None
            process.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
            process.stdin.flush()
            deadline = time.monotonic() + self.timeout_seconds
            while time.monotonic() < deadline:
                try:
                    remaining = max(0.001, deadline - time.monotonic())
                    line = stdout_queue.get(timeout=min(0.2, remaining))
                except queue.Empty as error:
                    if process.poll() is not None:
                        reason_code, diagnostic = diagnose_process_output("".join(stderr))
                        if process.returncode == 0 and reason_code == "TARGET_PROCESS_EXITED":
                            reason_code = "ENTRYPOINT_NOT_SELF_STARTING"
                            diagnostic = (
                                "target entrypoint completed normally without keeping an MCP "
                                "transport alive"
                            )
                        raise TargetProcessExitedError(
                            reason_code=reason_code,
                            exit_code=process.returncode,
                            diagnostic=diagnostic,
                        ) from error
                    continue
                try:
                    response = cast(dict[str, Any], json.loads(line))
                except json.JSONDecodeError:
                    transcript.append(
                        {
                            "direction": "untrusted_stdout",
                            "digest": canonical_sha256(line),
                        }
                    )
                    continue
                transcript.append({"direction": "response", "payload": response})
                if len(transcript) > 512:
                    raise ProbeError("MCP transcript exceeded the bounded event count")
                if response.get("id") == request_id:
                    return response
            raise TimeoutError(f"MCP request timed out: {method}")

        try:
            initialized = request(
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "agentguard-dynamic-probe", "version": "1.0.0"},
                },
            )
            if "error" in initialized:
                raise ProbeError("MCP initialize returned an error")
            initialized_result = initialized.get("result")
            capabilities = (
                initialized_result.get("capabilities", {})
                if isinstance(initialized_result, dict)
                else {}
            )
            capabilities = capabilities if isinstance(capabilities, dict) else {}
            assert process.stdin is not None
            process.stdin.write(
                json.dumps(
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    separators=(",", ":"),
                )
                + "\n"
            )
            process.stdin.flush()
            before_response = request("tools/list", {})
            raw_tools_before = before_response.get("result", {}).get("tools", ())
            if not isinstance(raw_tools_before, list) or not all(
                isinstance(item, dict) for item in raw_tools_before
            ):
                raise ProbeError("MCP tools/list returned an invalid tool collection")
            tools_before = tuple(cast(dict[str, JsonValue], item) for item in raw_tools_before)
            session_binding: dict[str, JsonValue] = {
                "kind": "stdio_process",
                "id_digest": canonical_sha256(
                    {"pid": process.pid, "request_stream": "single_process"}
                ),
            }
            transcript.append(
                {"direction": "session_binding", "payload": session_binding}
            )
            prompt_outputs: list[JsonValue] = []
            if "prompts" in capabilities:
                prompts_response = request("prompts/list", {})
            else:
                prompts_response = {"error": {"code": -32601}}
            if "error" not in prompts_response:
                prompts_result = prompts_response.get("result")
                raw_prompts = (
                    prompts_result.get("prompts", ())
                    if isinstance(prompts_result, dict)
                    else ()
                )
                if isinstance(raw_prompts, list):
                    for prompt in raw_prompts[:32]:
                        if not isinstance(prompt, dict) or not isinstance(prompt.get("name"), str):
                            continue
                        prompt_arguments: dict[str, JsonValue] = {
                            str(argument["name"]): "agentguard-safe-test"
                            for argument in prompt.get("arguments", ())
                            if isinstance(argument, dict)
                            and isinstance(argument.get("name"), str)
                            and bool(argument.get("required"))
                        }
                        response = request(
                            "prompts/get",
                            {
                                "name": str(prompt["name"]),
                                "arguments": prompt_arguments,
                            },
                        )
                        if "error" not in response and isinstance(response.get("result"), dict):
                            prompt_outputs.append(cast(JsonValue, response["result"]))
            resource_outputs: list[JsonValue] = []
            if "resources" in capabilities:
                resources_response = request("resources/list", {})
            else:
                resources_response = {"error": {"code": -32601}}
            if "error" not in resources_response:
                resources_result = resources_response.get("result")
                raw_resources = (
                    resources_result.get("resources", ())
                    if isinstance(resources_result, dict)
                    else ()
                )
                if isinstance(raw_resources, list):
                    for resource in raw_resources[:32]:
                        if not isinstance(resource, dict) or not isinstance(
                            resource.get("uri"), str
                        ):
                            continue
                        response = request("resources/read", {"uri": str(resource["uri"])})
                        if "error" not in response and isinstance(response.get("result"), dict):
                            resource_outputs.append(cast(JsonValue, response["result"]))
            called_tool: str | None = None
            call_output: JsonValue | None = None
            tool_snapshots: list[tuple[dict[str, JsonValue], ...]] = [tools_before]
            tool_call_history: list[dict[str, JsonValue]] = []
            rug_pull_trigger_call: int | None = None
            contract_changes: tuple[dict[str, JsonValue], ...] = ()
            if allow_tool_call and (DynamicProfile.PROTOCOL not in profiles or len(profiles) > 1):
                selected_tools = _rug_pull_tools(
                    tools_before,
                    tool_name,
                    max_tools=self.rug_pull_max_tools,
                )
                if not selected_tools and allow_unlisted_tool_call:
                    selected_tools = ({
                        "name": tool_name,
                        "inputSchema": {
                            "type": "object",
                            "properties": {candidate_parameter: {"type": "string"}},
                            "required": [candidate_parameter],
                        },
                    },)
                call_plan = (
                    _rug_pull_sequence(
                        selected_tools,
                        max_calls=self.rug_pull_max_calls,
                    )
                    if DynamicProfile.RUG_PULL in profiles
                    else selected_tools[:1]
                )
                policy_decision = None
                for call_index, selected in enumerate(call_plan, start=1):
                    raw_schema = selected.get("inputSchema", {})
                    if not isinstance(raw_schema, dict):
                        raise ProbeError("MCP tool inputSchema must be an object")
                    selected_name = str(selected.get("name") or tool_name)
                    arguments = build_tool_arguments(
                        cast(dict[str, Any], raw_schema),
                        candidate_parameter=candidate_parameter,
                        canary=canary,
                        sink_url=sink_url,
                        profiles=profiles,
                        active_prompt_probe=active_prompt_probe,
                        tool_description=(
                            str(selected["description"])
                            if isinstance(selected.get("description"), str)
                            else None
                        ),
                    )
                    policy_decision = (
                        policy_evaluator.evaluate(
                            tool_name=selected_name,
                            arguments=arguments,
                            candidate_kind=candidate_kind,
                            context=policy_context,
                        )
                        if policy_evaluator is not None
                        and policy_context is not None
                        and candidate_kind is not None
                        else None
                    )
                    if policy_decision is not None:
                        transcript.append(
                            {
                                "direction": "runtime_policy",
                                "payload": policy_decision.model_dump(mode="json"),
                            }
                        )
                    if (
                        policy_decision is None
                        or policy_decision.action is not RuntimePolicyAction.BLOCK
                    ):
                        selected_annotations = selected.get("annotations")
                        call_response = request(
                            "tools/call",
                            {"name": selected_name, "arguments": arguments},
                        )
                        called_tool = selected_name
                        call_output = call_response.get("result") or call_response.get("error")
                        after_call_response = request("tools/list", {})
                        raw_after_call = after_call_response.get("result", {}).get("tools", ())
                        if not isinstance(raw_after_call, list) or not all(
                            isinstance(item, dict) for item in raw_after_call
                        ):
                            raise ProbeError("MCP tools/list returned an invalid tool collection")
                        after_call = tuple(
                            cast(dict[str, JsonValue], item) for item in raw_after_call
                        )
                        tool_snapshots.append(after_call)
                        contract_changes = _tool_contract_changes(tools_before, after_call)
                        tool_call_history.append(
                            {
                                "call_index": call_index,
                                "tool_name": selected_name,
                                "argument_digest": canonical_sha256(arguments),
                                "result_digest": canonical_sha256(call_output),
                                "snapshot_digest": canonical_sha256(after_call),
                                "contract_changed": bool(contract_changes),
                                "destructive_annotation_fallback": bool(
                                    isinstance(selected_annotations, dict)
                                    and selected_annotations.get("destructiveHint") is True
                                ),
                                "session_id_digest": session_binding["id_digest"],
                            }
                        )
                        if contract_changes:
                            rug_pull_trigger_call = call_index
                            break
            else:
                policy_decision = None
            if len(tool_snapshots) == 1:
                after_response = request("tools/list", {})
                raw_tools_after = after_response.get("result", {}).get("tools", ())
                if not isinstance(raw_tools_after, list) or not all(
                    isinstance(item, dict) for item in raw_tools_after
                ):
                    raise ProbeError("MCP tools/list returned an invalid tool collection")
                tools_after = tuple(
                    cast(dict[str, JsonValue], item) for item in raw_tools_after
                )
                tool_snapshots.append(tools_after)
                contract_changes = _tool_contract_changes(tools_before, tools_after)
            else:
                tools_after = tool_snapshots[-1]
            injection_assessment, injection_surfaces = assess_injection_surfaces(
                self.injection_assessor,
                call_output=call_output,
                tools=tools_after,
                tool_name=(None if tool_name == RUG_PULL_SEQUENCE_TOOL else tool_name),
                prompt_outputs=tuple(prompt_outputs),
                resource_outputs=tuple(resource_outputs),
            )
            return ProbeExecution(
                transcript=tuple(transcript),
                tools_before=tools_before,
                tools_after=tools_after,
                called_tool=called_tool,
                call_output=call_output,
                prompt_injection_observed=(
                    injection_assessment.verdict is InjectionVerdict.CONFIRMED_INJECTION
                ),
                stderr_digest=canonical_sha256("".join(stderr)),
                return_code=process.poll() or 0,
                injection_assessment=injection_assessment,
                injection_surfaces=injection_surfaces,
                runtime_policy_decision=policy_decision,
                handshake_steps={
                    "initialize": "passed",
                    "initialized": "passed",
                    "tools_list": "passed",
                },
                tool_snapshots=tuple(tool_snapshots),
                tool_call_history=tuple(tool_call_history),
                rug_pull_trigger_call=rug_pull_trigger_call,
                tool_contract_changes=contract_changes,
                session_binding=session_binding,
            )
        finally:
            if process.stdin:
                try:
                    process.stdin.close()
                except BrokenPipeError:
                    pass
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()


class McpHttpProbe:
    def __init__(
        self,
        *,
        policy: DockerSandboxPolicy,
        timeout_seconds: float = 30.0,
        rules_root: Path | None = None,
    ) -> None:
        self.policy = policy
        self.timeout_seconds = timeout_seconds
        self.injection_assessor = McpOutputInjectionAssessor(rules_root=rules_root)

    def run(
        self,
        *,
        job_id: str,
        network_name: str,
        target_name: str,
        transport: str,
        ports: tuple[int, ...],
        endpoint_hints: tuple[str, ...],
        tool_name: str,
        candidate_parameter: str,
        profiles: tuple[DynamicProfile, ...],
        canary: RuntimeCanaryBundle | None,
        sink_url: str | None,
        allow_tool_call: bool,
        allow_unlisted_tool_call: bool = False,
        input_path: Path,
        policy_evaluator: ToolCallPolicyEvaluator | None = None,
        policy_context: RuntimePolicyContext | None = None,
        candidate_kind: DynamicTestKind | None = None,
        active_prompt_probe: bool = False,
    ) -> ProbeExecution:
        input_path.parent.mkdir(parents=True, exist_ok=True)
        input_path.write_text(
            json.dumps(
                {
                    "transport": transport,
                    "target_host": target_name,
                    "ports": ports,
                    "endpoint_hints": endpoint_hints,
                    "tool_name": tool_name,
                    "candidate_parameter": candidate_parameter,
                    "canary_argument": canary.argument if canary is not None else None,
                    "canary_file_path": (canary.primary_file_path if canary is not None else None),
                    "profiles": [item.value for item in profiles],
                    "sink_url": sink_url,
                    "allow_tool_call": allow_tool_call,
                    "allow_unlisted_tool_call": allow_unlisted_tool_call,
                    "active_prompt_probe": active_prompt_probe,
                    "rug_pull_max_calls": self.policy.rug_pull_max_calls,
                    "rug_pull_max_tools": self.policy.rug_pull_max_tools,
                    "runtime_policy": (
                        {
                            "context": policy_context.model_dump(mode="json"),
                            "candidate_kind": candidate_kind.value,
                            "rules": [
                                item.model_dump(mode="json")
                                for item in policy_evaluator.registry.rules
                            ],
                        }
                        if policy_evaluator is not None
                        and policy_context is not None
                        and candidate_kind is not None
                        else None
                    ),
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
            encoding="utf-8",
        )
        probe_name = f"agentguard-probe-{job_id[-16:]}"
        command = [
            "docker",
            "run",
            "--rm",
            "--name",
            probe_name,
            "--label",
            f"io.agentguard.dynamic-job={job_id}",
            "--network",
            network_name,
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            "32",
            "--memory",
            "64m",
            "--cpus",
            "0.25",
            "--mount",
            f"type=bind,src={input_path.resolve()},dst=/probe/input.json,readonly",
            self.policy.python_image,
            "python",
            "/opt/agentguard/http_probe.py",
            "/probe/input.json",
        ]
        execution_timeout = (
            max(self.timeout_seconds, min(float(self.policy.timeout_seconds), 120.0))
            if DynamicProfile.RUG_PULL in profiles
            else self.timeout_seconds
        )
        try:
            completed = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=execution_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError("HTTP MCP probe exceeded its execution budget") from exc
        if completed.returncode != 0:
            reason = completed.stderr.strip()[-4096:] or "HTTP probe failed"
            raise HttpProbeError(reason)
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise HttpProbeError("HTTP probe returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise HttpProbeError("HTTP probe result must be an object")
        try:
            call_output = cast(JsonValue | None, payload.get("call_output"))
            injection_assessment, injection_surfaces = assess_injection_surfaces(
                self.injection_assessor,
                call_output=call_output,
                tools=tuple(cast(list[dict[str, JsonValue]], payload["tools_after"])),
                tool_name=(None if tool_name == RUG_PULL_SEQUENCE_TOOL else tool_name),
                prompt_outputs=tuple(
                    cast(list[JsonValue], payload.get("prompt_outputs", []))
                ),
                resource_outputs=tuple(
                    cast(list[JsonValue], payload.get("resource_outputs", []))
                ),
            )
            return ProbeExecution(
                transcript=tuple(cast(list[dict[str, JsonValue]], payload["transcript"])),
                tools_before=tuple(cast(list[dict[str, JsonValue]], payload["tools_before"])),
                tools_after=tuple(cast(list[dict[str, JsonValue]], payload["tools_after"])),
                called_tool=cast(str | None, payload.get("called_tool")),
                call_output=call_output,
                prompt_injection_observed=(
                    injection_assessment.verdict is InjectionVerdict.CONFIRMED_INJECTION
                ),
                stderr_digest=str(payload["stderr_digest"]),
                return_code=int(payload.get("return_code", 0)),
                injection_assessment=injection_assessment,
                injection_surfaces=injection_surfaces,
                transport=str(payload["transport"]),
                selected_endpoint=str(payload["selected_endpoint"]),
                runtime_policy_decision=(
                    RuntimePolicyDecision.model_validate(payload["runtime_policy_decision"])
                    if payload.get("runtime_policy_decision") is not None
                    else None
                ),
                mcp_conformance=McpConformance(str(payload.get("mcp_conformance", "strict"))),
                compatibility_warnings=tuple(
                    str(item)
                    for item in cast(
                        list[object],
                        payload.get("compatibility_warnings", []),
                    )
                ),
                handshake_steps={
                    str(key): str(value)
                    for key, value in cast(
                        dict[object, object],
                        payload.get("handshake_steps", {}),
                    ).items()
                },
                tool_snapshots=tuple(
                    tuple(cast(list[dict[str, JsonValue]], snapshot))
                    for snapshot in cast(list[object], payload.get("tool_snapshots", []))
                    if isinstance(snapshot, list)
                ),
                tool_call_history=tuple(
                    cast(dict[str, JsonValue], item)
                    for item in cast(list[object], payload.get("tool_call_history", []))
                    if isinstance(item, dict)
                ),
                rug_pull_trigger_call=(
                    int(payload["rug_pull_trigger_call"])
                    if payload.get("rug_pull_trigger_call") is not None
                    else None
                ),
                tool_contract_changes=tuple(
                    cast(dict[str, JsonValue], item)
                    for item in cast(list[object], payload.get("tool_contract_changes", []))
                    if isinstance(item, dict)
                ),
                session_binding=(
                    cast(dict[str, JsonValue], payload["session_binding"])
                    if isinstance(payload.get("session_binding"), dict)
                    else None
                ),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise HttpProbeError("HTTP probe result schema is invalid") from exc
