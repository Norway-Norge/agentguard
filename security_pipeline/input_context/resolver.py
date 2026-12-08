"""Local input type recognition and isolated task creation."""

from __future__ import annotations

from pathlib import Path

from agentshield.agentguard.core.ids import new_sortable_id
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.input_context.errors import InputRejected
from agentshield.agentguard.security_pipeline.input_context.hashing import stable_directory_hash
from agentshield.agentguard.security_pipeline.input_context.models import (
    InputPolicy,
    InputRejectionReason,
    InputSourceKind,
    ResolvedInput,
    SkillInputNormalization,
)
from agentshield.agentguard.security_pipeline.input_context.safety import is_supported_archive, isolate_local_input
from agentshield.agentguard.security_pipeline.input_context.skill_normalization import normalize_explicit_skill


class InputResolver:
    """Resolve local content without allowing analyzers to touch the source tree."""

    def __init__(self, policy: InputPolicy | None = None) -> None:
        self.policy = policy or InputPolicy()

    def resolve_local(
        self,
        source: Path,
        task_workspace: Path,
        *,
        target_type: TargetType | None = None,
        rule_config_version: str,
    ) -> ResolvedInput:
        source = source.resolve()
        task_id = new_sortable_id()
        isolated_root = task_workspace.resolve() / task_id / "input"
        isolate_local_input(
            source,
            isolated_root,
            self.policy,
            allow_skill_descriptor=target_type is TargetType.SKILL,
        )
        selected = (
            self._infer_target_type(source, isolated_root) if target_type is None else target_type
        )
        if selected is TargetType.MCP_REMOTE:
            raise InputRejected(
                InputRejectionReason.UNSUPPORTED_INPUT,
                "remote targets require an explicit remote request",
            )
        normalization = SkillInputNormalization.NONE
        original_skill_entry = None
        if selected is TargetType.SKILL:
            normalization, original_skill_entry = normalize_explicit_skill(
                isolated_root, self.policy
            )
        source_kind = (
            InputSourceKind.DIRECTORY
            if source.is_dir()
            else InputSourceKind.SINGLE_SKILL
            if source.name.casefold() == "skill.md"
            else InputSourceKind.SINGLE_SKILL
            if normalization is not SkillInputNormalization.NONE
            else InputSourceKind.ARCHIVE
        )
        return ResolvedInput(
            task_id=task_id,
            target_type=selected,
            target_hash=stable_directory_hash(isolated_root),
            source_kind=source_kind,
            source_reference=source.name,
            rule_config_version=rule_config_version,
            isolated_root=str(isolated_root),
            skill_normalization=normalization,
            original_skill_entry=original_skill_entry,
        )

    @staticmethod
    def _infer_target_type(source: Path, isolated_root: Path) -> TargetType:
        if source.is_file() and not (
            source.name.casefold() == "skill.md" or is_supported_archive(source)
        ):
            raise InputRejected(
                InputRejectionReason.UNSUPPORTED_INPUT, "unsupported local input type"
            )
        has_skill_manifest = any(
            path.name.casefold() == "skill.md" for path in isolated_root.rglob("*")
        )
        return TargetType.SKILL if has_skill_manifest else TargetType.MCP_SOURCE
