"""Deterministic normalization for explicitly identified non-canonical Skill inputs."""

from __future__ import annotations

from pathlib import Path

import yaml  # type: ignore[import-untyped]

from agentshield.agentguard.security_pipeline.input_context.errors import InputRejected
from agentshield.agentguard.security_pipeline.input_context.models import (
    InputPolicy,
    InputRejectionReason,
    SkillInputNormalization,
)

_YAML_MANIFEST = """---
name: normalized-yaml-skill
description: Normalized single-file YAML Skill configuration.
---

Analyze the accompanying YAML Skill configuration without executing it.
"""


def _files(root: Path) -> tuple[Path, ...]:
    return tuple(sorted((path for path in root.rglob("*") if path.is_file()), key=str))


def _relative(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _check_generated_manifest(root: Path, policy: InputPolicy) -> None:
    files = _files(root)
    encoded_size = len(_YAML_MANIFEST.encode("utf-8"))
    if len(files) + 1 > policy.max_file_count:
        raise InputRejected(
            InputRejectionReason.FILE_COUNT_LIMIT,
            "normalized Skill manifest would exceed the file-count limit",
        )
    if encoded_size > policy.max_file_size:
        raise InputRejected(
            InputRejectionReason.FILE_SIZE_LIMIT,
            "normalized Skill manifest would exceed the file-size limit",
        )
    if sum(path.stat().st_size for path in files) + encoded_size > policy.max_total_size:
        raise InputRejected(
            InputRejectionReason.TOTAL_SIZE_LIMIT,
            "normalized Skill manifest would exceed the total-size limit",
        )


def normalize_explicit_skill(
    root: Path,
    policy: InputPolicy,
) -> tuple[SkillInputNormalization, str | None]:
    """Normalize one unambiguous descriptor after upstream selected TargetType.SKILL."""

    files = _files(root)
    if any(path.name.casefold() == "skill.md" for path in files):
        return SkillInputNormalization.NONE, None

    markdown = tuple(path for path in files if path.suffix.casefold() == ".md")
    yaml_files = tuple(path for path in files if path.suffix.casefold() in {".yaml", ".yml"})
    if len(files) == 1 and len(markdown) == 1:
        source = markdown[0]
        original = _relative(root, source)
        source.replace(root / "SKILL.md")
        return SkillInputNormalization.SINGLE_MARKDOWN_ENTRY, original

    if len(files) == 1 and len(yaml_files) == 1:
        source = yaml_files[0]
        try:
            payload = yaml.safe_load(source.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeError, yaml.YAMLError) as error:
            raise InputRejected(
                InputRejectionReason.UNSUPPORTED_INPUT,
                "single-file YAML Skill descriptor is invalid",
            ) from error
        if not isinstance(payload, (dict, list)):
            raise InputRejected(
                InputRejectionReason.UNSUPPORTED_INPUT,
                "single-file YAML Skill descriptor must contain structured data",
            )
        _check_generated_manifest(root, policy)
        (root / "SKILL.md").write_text(_YAML_MANIFEST, encoding="utf-8", newline="\n")
        return SkillInputNormalization.SINGLE_YAML_CONFIGURATION, _relative(root, source)

    raise InputRejected(
        InputRejectionReason.UNSUPPORTED_INPUT,
        "Skill input does not contain SKILL.md and has no unambiguous descriptor",
    )
