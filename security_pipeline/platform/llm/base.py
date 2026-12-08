"""Minimal no-tool JSON LLM provider boundary."""

from __future__ import annotations

from enum import StrEnum
from time import monotonic
from typing import Any, Protocol

import httpx


class LlmPurpose(StrEnum):
    DETECTION_REVIEW = "detection_review"
    RESOLUTION_ADVICE = "resolution_advice"
    SECURITY_ANALYSIS = "security_analysis"


def classify_llm_error(error: Exception) -> str:
    if isinstance(error, httpx.HTTPStatusError):
        status = error.response.status_code
        if status in {401, 403}:
            return "AUTH_FAILED"
        if status == 404:
            return "MODEL_OR_ENDPOINT_NOT_FOUND"
        if status == 429:
            return "RATE_LIMITED"
        if status in {400, 422}:
            return "INVALID_REQUEST"
        if status in {502, 503, 504}:
            return "UPSTREAM_UNAVAILABLE"
        return f"HTTP_{status}"
    if isinstance(error, (TimeoutError, httpx.TimeoutException)):
        return "UPSTREAM_TIMEOUT"
    if isinstance(error, httpx.TransportError):
        return "UPSTREAM_UNAVAILABLE"
    if isinstance(error, (ValueError, KeyError, TypeError)):
        return "INVALID_SCHEMA"
    return type(error).__name__


class LlmProvider(Protocol):
    def complete_json(
        self,
        *,
        purpose: LlmPurpose,
        model: str,
        system_prompt: str,
        payload: dict[str, Any],
        timeout_seconds: float,
    ) -> dict[str, Any]: ...


class HttpJsonLlmProvider:
    """OpenAI-compatible JSON transport with no tools, browsing, or target execution."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        max_output_tokens: int | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self.max_output_tokens = max(
            256,
            max_output_tokens,
        ) if max_output_tokens is not None else None

    def complete_json(
        self,
        *,
        purpose: LlmPurpose,
        model: str,
        system_prompt: str,
        payload: dict[str, Any],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        import json

        request = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {
                    "role": "user",
                    "content": json.dumps(
                        {"purpose": purpose, "untrusted_evidence": payload},
                        ensure_ascii=False,
                    ),
                },
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0,
            "tools": [],
        }
        if self.max_output_tokens is not None:
            request["max_tokens"] = self.max_output_tokens
        deadline = monotonic() + timeout_seconds
        for attempt in range(2):
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise httpx.TimeoutException("LLM request exceeded its total timeout")
            try:
                response = httpx.post(
                    f"{self.base_url}/chat/completions",
                    headers={"Authorization": f"Bearer {self._api_key}"},
                    json=request,
                    timeout=remaining,
                )
                break
            except httpx.TransportError:
                if attempt:
                    raise
        response.raise_for_status()
        body = response.json()
        content = body["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        if not isinstance(parsed, dict):
            raise ValueError("LLM JSON response must be an object")
        return parsed
