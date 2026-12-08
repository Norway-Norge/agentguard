"""M01 façade producing one target-specific unified input context."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from agentshield.agentguard.security_pipeline.common.enums import AnalysisOutcomeStatus, TargetType
from agentshield.agentguard.security_pipeline.input_context.errors import InputRejected
from agentshield.agentguard.security_pipeline.input_context.inventory import InventoryBuilder
from agentshield.agentguard.security_pipeline.input_context.mcp_source import McpSourceContextBuilder
from agentshield.agentguard.security_pipeline.input_context.models import (
    InputPolicy,
    InputPreparationResult,
    InputRejectionReason,
    RemoteTargetRequest,
    TargetAuthorizationValidation,
    UnifiedInputContext,
)
from agentshield.agentguard.security_pipeline.input_context.remote import DnsResolver, McpRemoteContextBuilder
from agentshield.agentguard.security_pipeline.input_context.resolver import InputResolver
from agentshield.agentguard.security_pipeline.input_context.skill import SkillContextBuilder


class InputContextService:
    def __init__(
        self,
        policy: InputPolicy | None = None,
        *,
        dns_resolver: DnsResolver | None = None,
    ) -> None:
        self.policy = policy or InputPolicy()
        self.resolver = InputResolver(self.policy)
        self.inventory_builder = InventoryBuilder()
        self.skill_builder = SkillContextBuilder()
        self.mcp_source_builder = McpSourceContextBuilder()
        self.remote_builder = McpRemoteContextBuilder(self.policy, dns_resolver=dns_resolver)

    def prepare_local(
        self,
        source: Path,
        task_workspace: Path,
        *,
        target_type: TargetType | None = None,
        rule_config_version: str,
    ) -> UnifiedInputContext:
        resolved = self.resolver.resolve_local(
            source,
            task_workspace,
            target_type=target_type,
            rule_config_version=rule_config_version,
        )
        inventory = self.inventory_builder.build(resolved)
        root = Path(resolved.isolated_root or "")
        if resolved.target_type is TargetType.SKILL:
            return UnifiedInputContext(
                resolved_input=resolved,
                inventory=inventory,
                skill=self.skill_builder.build(inventory, root),
            )
        return UnifiedInputContext(
            resolved_input=resolved,
            inventory=inventory,
            mcp_source=self.mcp_source_builder.build(inventory, root),
        )

    def prepare_local_result(
        self,
        source: Path,
        task_workspace: Path,
        *,
        target_type: TargetType | None = None,
        rule_config_version: str,
    ) -> InputPreparationResult:
        """Prepare local input without collapsing rejection into a benign scan result."""

        try:
            context = self.prepare_local(
                source,
                task_workspace,
                target_type=target_type,
                rule_config_version=rule_config_version,
            )
        except InputRejected as error:
            status = (
                AnalysisOutcomeStatus.INVALID_ARCHIVE
                if error.reason is InputRejectionReason.UNSUPPORTED_ARCHIVE
                else AnalysisOutcomeStatus.UNSUPPORTED_CONTENT
                if error.reason
                in {
                    InputRejectionReason.UNSUPPORTED_INPUT,
                    InputRejectionReason.UNSUPPORTED_PROTOCOL,
                    InputRejectionReason.UNSUPPORTED_TRANSPORT,
                }
                else AnalysisOutcomeStatus.UNSCANNABLE
            )
            return InputPreparationResult(
                status=status,
                rejection_reason=error.reason,
                error_message=str(error),
            )
        return InputPreparationResult(status=AnalysisOutcomeStatus.OK, context=context)

    def prepare_remote(
        self,
        request: RemoteTargetRequest,
        *,
        rule_config_version: str,
        now: datetime | None = None,
    ) -> tuple[UnifiedInputContext, TargetAuthorizationValidation]:
        resolved, validation, remote = self.remote_builder.build(
            request, rule_config_version=rule_config_version, now=now
        )
        return UnifiedInputContext(resolved_input=resolved, mcp_remote=remote), validation
