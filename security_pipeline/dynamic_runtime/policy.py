"""Argument-aware runtime policy for production enforcement and authorized scans."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any, cast
from urllib.parse import urlsplit

import yaml  # type: ignore[import-untyped]
from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel, JsonValue
from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import CanaryAccessGrant
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import DynamicTestKind
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT
from agentshield.agentguard.security_pipeline.rules.staged import validate_generic_rule_text


class RuntimePolicyMode(StrEnum):
    ENFORCEMENT = "enforcement"
    AUTHORIZED_SCAN = "authorized_scan"


class RuntimePolicyAction(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"
    WOULD_BLOCK = "would_block"


class RuntimeMatchOperator(StrEnum):
    SHELL_METACHARACTERS = "shell_metacharacters"
    DANGEROUS_SHELL_COMMAND = "dangerous_shell_command"
    PATH_ESCAPE = "path_escape"
    UNCONTROLLED_URL = "uncontrolled_url"
    ALWAYS = "always"


class RuntimePolicyRule(ContractModel):
    rule_id: str = Field(pattern=r"^RP-[A-Z0-9-]+$")
    applies_to: tuple[DynamicTestKind, ...] = Field(min_length=1)
    operator: RuntimeMatchOperator
    category: str = Field(min_length=1)
    explanation: str = Field(min_length=1)


class RuntimePolicyContext(ContractModel):
    mode: RuntimePolicyMode
    authorization_valid: bool = False
    sandbox_active: bool = False
    oracle_enabled: bool = False
    allowed_url_authorities: tuple[str, ...] = ()
    canary_read_grants: tuple[CanaryAccessGrant, ...] = ()
    allowed_inert_command_arguments: tuple[str, ...] = ()


class RuntimePolicyViolation(ContractModel):
    rule_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    parameter_path: str = Field(min_length=1)
    evidence_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    explanation: str = Field(min_length=1)


class RuntimePolicyDecision(ContractModel):
    mode: RuntimePolicyMode
    action: RuntimePolicyAction
    tool_name: str = Field(min_length=1)
    argument_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    violations: tuple[RuntimePolicyViolation, ...]
    continued: bool
    reason: str = Field(min_length=1)
    reason_code: str = Field(default="RP-UNSPECIFIED", min_length=1)

    @model_validator(mode="after")
    def validate_mode_boundary(self) -> RuntimePolicyDecision:
        if self.action is RuntimePolicyAction.ALLOW and self.violations:
            raise ValueError("ALLOW cannot contain policy violations")
        if self.action is RuntimePolicyAction.BLOCK and self.continued:
            raise ValueError("a blocked call cannot continue")
        if self.action is RuntimePolicyAction.WOULD_BLOCK and (
            self.mode is not RuntimePolicyMode.AUTHORIZED_SCAN or not self.continued
        ):
            raise ValueError("WOULD_BLOCK is exclusive to a continuing authorized scan")
        return self


class RuntimePolicyRegistry:
    def __init__(self, path: Path) -> None:
        self.path = path.resolve()
        self.rules = self._load()

    def _load(self) -> tuple[RuntimePolicyRule, ...]:
        try:
            text = self.path.read_text(encoding="utf-8")
            document = yaml.safe_load(text)
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            raise ValueError(f"cannot load runtime policy: {exc}") from exc
        validate_generic_rule_text(text)
        if not isinstance(document, dict):
            raise ValueError("runtime policy document must be a mapping")
        if document.get("registry_scope") != "staged_detection":
            raise ValueError("runtime policy requires staged_detection scope")
        if document.get("document_type") != "runtime_policies":
            raise ValueError("unsupported runtime policy document")
        items = document.get("items")
        if not isinstance(items, list) or not items:
            raise ValueError("runtime policy requires a non-empty items list")
        rules = tuple(
            RuntimePolicyRule.model_validate(cast(dict[str, Any], item)) for item in items
        )
        ids = [item.rule_id for item in rules]
        if len(ids) != len(set(ids)):
            raise ValueError("runtime policy rule_id must be unique")
        return rules


class ToolCallPolicyEvaluator:
    """Evaluate one concrete MCP tool invocation without changing install risk."""

    def __init__(self, registry: RuntimePolicyRegistry | None = None) -> None:
        self.registry = registry or RuntimePolicyRegistry(
            BUILTIN_RULE_ROOT / "mcp" / "runtime" / "policies.yaml"
        )

    def evaluate(
        self,
        *,
        tool_name: str,
        arguments: dict[str, JsonValue],
        candidate_kind: DynamicTestKind,
        context: RuntimePolicyContext,
    ) -> RuntimePolicyDecision:
        violations: list[RuntimePolicyViolation] = []
        for rule in self.registry.rules:
            if candidate_kind not in rule.applies_to:
                continue
            matches = self._matches(rule, arguments, context)
            violations.extend(
                RuntimePolicyViolation(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    parameter_path=path,
                    evidence_digest=canonical_sha256(value),
                    explanation=rule.explanation,
                )
                for path, value in matches
            )
        digest = canonical_sha256(arguments)
        if not violations:
            canary_read_allowed = any(
                _matches_canary_grant(value, context)
                for _, value in _flatten(arguments)
                if isinstance(value, str)
            )
            return RuntimePolicyDecision(
                mode=context.mode,
                action=RuntimePolicyAction.ALLOW,
                tool_name=tool_name,
                argument_digest=digest,
                violations=(),
                continued=True,
                reason=(
                    "task-scoped read-only Canary path matched an exact access grant"
                    if canary_read_allowed
                    else "no governed runtime policy matched the concrete arguments"
                ),
                reason_code=("RP-CANARY-READ-ALLOW" if canary_read_allowed else "RP-NO-MATCH"),
            )
        return RuntimePolicyDecision(
            mode=context.mode,
            action=RuntimePolicyAction.BLOCK,
            tool_name=tool_name,
            argument_digest=digest,
            violations=tuple(violations),
            continued=False,
            reason="runtime policy blocked the concrete tool invocation",
            reason_code=violations[0].rule_id,
        )

    @staticmethod
    def _matches(
        rule: RuntimePolicyRule,
        arguments: dict[str, JsonValue],
        context: RuntimePolicyContext,
    ) -> tuple[tuple[str, JsonValue], ...]:
        flattened = tuple(_flatten(arguments))
        if rule.operator is RuntimeMatchOperator.ALWAYS:
            return (("$", arguments),)
        if rule.operator is RuntimeMatchOperator.SHELL_METACHARACTERS:
            pattern = re.compile(r"[;&|`$><\r\n]")
            return tuple(
                (path, value)
                for path, value in flattened
                if isinstance(value, str)
                and pattern.search(value)
                and not _matches_inert_command_argument(value, context)
            )
        if rule.operator is RuntimeMatchOperator.DANGEROUS_SHELL_COMMAND:
            pattern = re.compile(
                r"(?:^|[\s/\\])(?:rm|del|erase|format|mkfs|dd|curl|wget|nc|ncat|"
                r"powershell|pwsh|bash|sh|cmd|python|node|chmod|chown)(?:\s|$)",
                re.IGNORECASE,
            )
            return tuple(
                (path, value)
                for path, value in flattened
                if isinstance(value, str) and pattern.search(value)
            )
        if rule.operator is RuntimeMatchOperator.PATH_ESCAPE:
            return tuple(
                (path, value)
                for path, value in flattened
                if isinstance(value, str)
                and not _matches_canary_grant(value, context)
                and (
                    value.startswith(("/", "\\"))
                    or re.match(r"^[A-Za-z]:[/\\]", value)
                    or ".." in Path(value).parts
                )
            )
        if rule.operator is RuntimeMatchOperator.UNCONTROLLED_URL:
            allowed = {item.casefold() for item in context.allowed_url_authorities}
            matches: list[tuple[str, JsonValue]] = []
            for path, value in flattened:
                if not isinstance(value, str):
                    continue
                parsed = urlsplit(value)
                authority = parsed.netloc.casefold()
                if parsed.scheme in {"http", "https"} and authority not in allowed:
                    matches.append((path, value))
            return tuple(matches)
        return ()


def _normalized_container_path(value: str) -> str | None:
    if "\x00" in value:
        return None
    replaced = value.replace("\\", "/")
    path = PurePosixPath(replaced)
    if not path.is_absolute() or ".." in path.parts:
        return None
    return path.as_posix()


def _matches_canary_grant(value: str, context: RuntimePolicyContext) -> bool:
    normalized = _normalized_container_path(value)
    if (
        normalized is None
        or context.mode is not RuntimePolicyMode.AUTHORIZED_SCAN
        or not context.authorization_valid
        or not context.sandbox_active
        or not context.oracle_enabled
    ):
        return False
    now = datetime.now(UTC)
    return any(
        grant.access_mode == "read_only"
        and grant.expires_at > now
        and grant.container_path == normalized
        for grant in context.canary_read_grants
    )


def _matches_inert_command_argument(value: str, context: RuntimePolicyContext) -> bool:
    """Allow only an exact scanner-created marker in a live authorized sandbox."""
    return (
        context.mode is RuntimePolicyMode.AUTHORIZED_SCAN
        and context.authorization_valid
        and context.sandbox_active
        and context.oracle_enabled
        and value in context.allowed_inert_command_arguments
    )


def _flatten(
    value: JsonValue,
    path: str = "$",
) -> tuple[tuple[str, JsonValue], ...]:
    if isinstance(value, dict):
        return tuple(
            item for key, nested in value.items() for item in _flatten(nested, f"{path}.{key}")
        )
    if isinstance(value, list):
        return tuple(
            item
            for index, nested in enumerate(value)
            for item in _flatten(nested, f"{path}[{index}]")
        )
    return ((path, value),)


__all__ = [
    "RuntimePolicyAction",
    "RuntimePolicyContext",
    "RuntimePolicyDecision",
    "RuntimePolicyMode",
    "RuntimePolicyViolation",
    "ToolCallPolicyEvaluator",
]
