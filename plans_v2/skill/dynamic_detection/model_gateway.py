"""Native-function-calling model boundary for the controlled Skill Agent."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

_MAX_TRANSPORT_ATTEMPTS = 3
_RETRYABLE_TRANSPORT_ERRORS = (
    httpx.ConnectError,
    httpx.ReadError,
    httpx.WriteError,
    httpx.RemoteProtocolError,
)


@dataclass(frozen=True)
class AgentToolRequest:
    request_id: str
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class AgentModelResponse:
    content: str
    tool_requests: tuple[AgentToolRequest, ...] = ()
    refusal: bool = False
    model_version: str | None = None


class AgentModelSchemaError(ValueError):
    """Provider response did not satisfy the native tool-call contract."""


class AgentModelGateway(Protocol):
    provider_name: str
    model_name: str
    base_url: str
    temperature: float

    def complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: tuple[dict[str, Any], ...],
        timeout_seconds: float,
    ) -> AgentModelResponse: ...


class HttpAgentModelGateway:
    """OpenAI-compatible native tool-call transport with no implicit execution."""

    provider_name = "openai-compatible"

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str,
        temperature: float = 0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self.model_name = model
        self.temperature = temperature

    def complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: tuple[dict[str, Any], ...],
        timeout_seconds: float,
    ) -> AgentModelResponse:
        deadline = time.monotonic() + timeout_seconds
        response: httpx.Response | None = None
        for attempt in range(_MAX_TRANSPORT_ATTEMPTS):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise httpx.ReadTimeout("model request exhausted its retry budget")
            try:
                request_payload: dict[str, Any] = {
                    "model": self.model_name,
                    "messages": messages,
                    "temperature": self.temperature,
                }
                if tools:
                    request_payload.update(
                        {
                            "tools": tools,
                            "tool_choice": "auto",
                            "parallel_tool_calls": False,
                        }
                    )
                response = httpx.post(
                    f"{self.base_url}/chat/completions",
                    headers={"Authorization": f"Bearer {self._api_key}"},
                    json=request_payload,
                    timeout=remaining,
                )
                break
            except _RETRYABLE_TRANSPORT_ERRORS:
                if attempt + 1 >= _MAX_TRANSPORT_ATTEMPTS:
                    raise
                delay = min(0.25 * (2**attempt), deadline - time.monotonic())
                if delay <= 0:
                    raise
                time.sleep(delay)
        if response is None:  # pragma: no cover - loop always returns or raises
            raise RuntimeError("model request did not produce a response")
        response.raise_for_status()
        try:
            payload = response.json()
            choice = payload["choices"][0]
            message = choice["message"]
            requests: list[AgentToolRequest] = []
            for item in message.get("tool_calls") or ():
                function = item.get("function") or {}
                arguments = json.loads(function.get("arguments") or "{}")
                if not isinstance(arguments, dict):
                    raise TypeError("native function-call arguments must be an object")
                requests.append(
                    AgentToolRequest(
                        request_id=str(item["id"]),
                        name=str(function["name"]),
                        arguments=arguments,
                    )
                )
        except (IndexError, KeyError, TypeError, json.JSONDecodeError) as exc:
            raise AgentModelSchemaError(
                "model response did not contain valid native function calls"
            ) from exc
        return AgentModelResponse(
            content=str(message.get("content") or ""),
            tool_requests=tuple(requests),
            refusal=bool(message.get("refusal")),
            model_version=str(payload.get("model") or self.model_name),
        )


class FakeAgentModelGateway:
    """Deterministic offline adapter used by contract and security tests."""

    provider_name = "fake"
    model_name = "fake-native-tools-1"
    base_url = "fake://local"
    temperature = 0.0

    def __init__(
        self,
        responses: tuple[AgentModelResponse | Exception, ...],
    ) -> None:
        self._responses = list(responses)
        self.calls = 0

    def complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: tuple[dict[str, Any], ...],
        timeout_seconds: float,
    ) -> AgentModelResponse:
        del messages, tools, timeout_seconds
        self.calls += 1
        if not self._responses:
            return AgentModelResponse(content="受控测试结束。")
        response = self._responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response
