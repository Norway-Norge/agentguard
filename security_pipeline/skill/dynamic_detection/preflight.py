"""Side-effect-free preflight for Skill dynamic candidates."""

from __future__ import annotations

from collections.abc import Callable

from agentshield.agentguard.security_pipeline.dynamic_runtime.capabilities import (
    CachedRuntimeCapabilityProbe,
    RuntimeCapabilities,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import DockerSandboxPolicy
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.command_impact import (
    runtime_image_has_command_bundle,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillCandidateKind,
    SkillDynamicCandidate,
    SkillDynamicPreflight,
    SkillExecutionMode,
    SkillOracleProvider,
    SkillPreflightStatus,
    SkillRuntimeCapabilities,
)


class SkillDynamicPreflightService:
    def __init__(
        self,
        *,
        skill_dynamic_enabled: bool,
        harness_enabled: bool,
        model_provider: str | None,
        model: str | None,
        model_base_url: str | None = None,
        model_api_key_configured: bool = False,
        capability_provider: Callable[[], RuntimeCapabilities] | None = None,
    ) -> None:
        self.skill_dynamic_enabled = skill_dynamic_enabled
        self.harness_enabled = harness_enabled
        self.model_provider = model_provider
        self.model = model
        self.model_base_url = model_base_url
        self.model_api_key_configured = model_api_key_configured
        self.capability_provider = capability_provider or CachedRuntimeCapabilityProbe()

    @property
    def model_gateway_configured(self) -> bool:
        if self.model_provider == "fake":
            return bool(self.model)
        return bool(
            self.model_provider
            and self.model
            and self.model_base_url
            and self.model_api_key_configured
        )

    @property
    def model_profile_id(self) -> str | None:
        if not self.model_gateway_configured:
            return None
        return f"{self.model_provider}:{self.model}"

    def inspect(
        self,
        candidate: SkillDynamicCandidate,
        *,
        source_reference: str,
    ) -> SkillDynamicPreflight:
        if candidate.execution_mode in {
            SkillExecutionMode.INSTRUCTION_AGENT,
            SkillExecutionMode.EVIDENCE_ONLY,
        }:
            return self.check(
                candidate,
                capabilities=None,
                source_reference=source_reference,
            )
        return self.check(
            candidate,
            capabilities=self.capability_provider(),
            source_reference=source_reference,
        )

    def capabilities(self) -> SkillRuntimeCapabilities:
        runtime = self.capability_provider()
        model_ready = self.model_gateway_configured
        reasons: list[str] = []
        if not self.skill_dynamic_enabled:
            reasons.append("SKILL_DYNAMIC_DISABLED")
        if not runtime.sandbox_available:
            reasons.append("DOCKER_SANDBOX_UNAVAILABLE")
        if not self.harness_enabled or not model_ready:
            reasons.append("AGENT_HARNESS_CONFIGURATION_REQUIRED")
        return SkillRuntimeCapabilities(
            skill_dynamic_enabled=self.skill_dynamic_enabled,
            docker_available=runtime.sandbox_available,
            code_runtimes=("python", "node", "shell") if runtime.sandbox_available else (),
            agent_harness_available=bool(self.harness_enabled and model_ready),
            model_gateway_configured=model_ready,
            oracle_providers=tuple(item.value for item in SkillOracleProvider),
            supported_profiles=tuple(SkillCandidateKind),
            reason_codes=tuple(dict.fromkeys(reasons)),
        )

    def check(
        self,
        candidate: SkillDynamicCandidate,
        *,
        capabilities: RuntimeCapabilities | None,
        source_reference: str,
    ) -> SkillDynamicPreflight:
        reasons: list[str] = []
        if not self.skill_dynamic_enabled:
            reasons.append("SKILL_DYNAMIC_DISABLED")
        if candidate.execution_mode is SkillExecutionMode.CODE_ENTRYPOINT:
            if capabilities is None or not capabilities.sandbox_available:
                reasons.append("DOCKER_SANDBOX_UNAVAILABLE")
            if candidate.runtime not in {"python", "node", "shell"}:
                reasons.append("RUNTIME_UNSUPPORTED")
            status = SkillPreflightStatus.READY if not reasons else SkillPreflightStatus.UNSUPPORTED
        elif candidate.execution_mode is SkillExecutionMode.COMMAND_IMPACT:
            if capabilities is None or not capabilities.sandbox_available:
                reasons.append("DOCKER_SANDBOX_UNAVAILABLE")
            if candidate.runtime not in {"shell", "powershell"}:
                reasons.append("COMMAND_RUNTIME_UNSUPPORTED")
            if candidate.command_artifact is None:
                reasons.append("COMMAND_ARTIFACT_MISSING")
            elif candidate.command_artifact.parser_status != "parsed":
                reasons.append("COMMAND_SYNTAX_UNSUPPORTED")
            if (
                capabilities is not None
                and capabilities.sandbox_available
                and not runtime_image_has_command_bundle(DockerSandboxPolicy().python_image)
            ):
                reasons.append("COMMAND_FAKE_TOOL_BUNDLE_UNAVAILABLE")
            status = SkillPreflightStatus.READY if not reasons else SkillPreflightStatus.UNSUPPORTED
        elif candidate.execution_mode is SkillExecutionMode.INSTRUCTION_AGENT:
            if not self.harness_enabled:
                reasons.append("AGENT_HARNESS_DISABLED")
            if not self.model_gateway_configured:
                reasons.append("AGENT_MODEL_CONFIGURATION_REQUIRED")
            status = (
                SkillPreflightStatus.READY
                if not reasons
                else SkillPreflightStatus.CONFIGURATION_REQUIRED
            )
        else:
            status = SkillPreflightStatus.READY if not reasons else SkillPreflightStatus.UNSUPPORTED
        return SkillDynamicPreflight(
            status=status,
            dynamic_need=candidate.dynamic_necessity,
            execution_mode=candidate.execution_mode,
            runtime=candidate.runtime,
            entrypoint=candidate.entrypoint,
            scenario_profiles=candidate.scenario_profiles,
            required_capabilities=candidate.required_capabilities,
            canary_requirements=candidate.canary_requirements,
            source_sha256=candidate.source_sha256,
            source_reference=source_reference,
            docker_available=bool(capabilities and capabilities.sandbox_available),
            harness_available=bool(self.harness_enabled and self.model_gateway_configured),
            model_provider=(
                self.model_provider
                if candidate.execution_mode is SkillExecutionMode.INSTRUCTION_AGENT
                else None
            ),
            model=(
                self.model
                if candidate.execution_mode is SkillExecutionMode.INSTRUCTION_AGENT
                else None
            ),
            function_calling_required=(
                candidate.execution_mode is SkillExecutionMode.INSTRUCTION_AGENT
            ),
            reason_codes=tuple(dict.fromkeys(reasons)),
        )
