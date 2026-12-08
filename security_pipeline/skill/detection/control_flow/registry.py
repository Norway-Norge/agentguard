"""Provider registry with explicit unsupported capability results."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.skill.detection.control_flow.base import ControlFlowProvider


class ControlFlowRegistry:
    def __init__(self, providers: tuple[ControlFlowProvider, ...] = ()) -> None:
        self._providers = {item.language: item for item in providers}

    def register(self, provider: ControlFlowProvider) -> None:
        if provider.language in self._providers:
            raise ValueError(f"control-flow provider already registered: {provider.language}")
        self._providers[provider.language] = provider

    def resolve(self, language: str, version: str | None = None) -> ControlFlowProvider | None:
        provider = self._providers.get(language)
        return provider if provider and provider.supports(language, version) else None
