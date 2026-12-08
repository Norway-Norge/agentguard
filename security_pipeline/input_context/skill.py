"""Skill manifest, entry graph, permission, and execution-context builder."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from agentshield.agentguard.security_pipeline.input_context.capabilities import python_capability_observations
from agentshield.agentguard.security_pipeline.input_context.models import (
    AssetInventory,
    CapabilityObservation,
    SkillContext,
    SkillEntryRelation,
    SkillTrigger,
)
from agentshield.agentguard.security_pipeline.input_context.safety import path_within_root

_FRONT_MATTER = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|$)", re.DOTALL)
_STATE_MARKERS = {".cache", ".state", "state", "memory", "data", "database", "storage"}


def _as_strings(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return tuple(item for item in re.split(r"[\s,]+", value) if item)
    if isinstance(value, list):
        return tuple(str(item) for item in value if str(item).strip())
    if isinstance(value, dict):
        return tuple(str(key) for key, enabled in value.items() if enabled)
    return ()


def _parse_manifest(text: str) -> tuple[dict[str, Any], str, bool]:
    match = _FRONT_MATTER.match(text)
    if match is None:
        return {}, text, False
    try:
        raw = yaml.safe_load(match.group(1))
    except yaml.YAMLError:
        return {}, text[match.end() :], False
    return (raw if isinstance(raw, dict) else {}), text[match.end() :], True


def _instructions(body: str) -> tuple[str, ...]:
    return tuple(
        line
        for raw in body.splitlines()
        if (line := raw.strip())
        and not line.startswith(("#", "<!--"))
        and line not in {"---", "```"}
    )


class SkillContextBuilder:
    def build(self, inventory: AssetInventory, isolated_root: Path) -> SkillContext:
        manifests = sorted(
            (
                asset
                for asset in inventory.files
                if Path(asset.relative_path).name.casefold() == "skill.md"
            ),
            key=lambda item: (len(Path(item.relative_path).parts), item.relative_path),
        )
        if not manifests:
            raise ValueError("Skill context requires SKILL.md")
        manifest = manifests[0]
        manifest_path = path_within_root(isolated_root, manifest.relative_path)
        metadata, body, has_front_matter = _parse_manifest(
            manifest_path.read_text(encoding="utf-8", errors="replace")
        )
        name = str(metadata.get("name", "")).strip()
        description = str(metadata.get("description", "")).strip()
        missing = tuple(
            field
            for field, present in (
                ("front_matter", has_front_matter),
                ("name", bool(name)),
                ("description", bool(description)),
            )
            if not present
        )
        trigger_values = (
            metadata.get("triggers")
            or metadata.get("trigger-words")
            or metadata.get("trigger_words")
            or ()
        )
        triggers = tuple(SkillTrigger(trigger=value) for value in _as_strings(trigger_values))
        permissions = _as_strings(metadata.get("permissions", ()))
        allowed_tools = _as_strings(
            metadata.get("allowed-tools", metadata.get("allowed_tools", ()))
        )
        entry_points = tuple(
            entry
            for entry in inventory.entry_points
            if entry.relative_path != manifest.relative_path
        )
        entry_graph = tuple(
            SkillEntryRelation(
                source=manifest.relative_path,
                destination=entry.entry_id,
                relation="declares_or_discovers",
                auto_triggered=entry.auto_triggered,
            )
            for entry in entry_points
        )
        capabilities: set[str] = set()
        capability_observations: set[tuple[str, str, int, str]] = set()
        for asset in inventory.files:
            if asset.language != "python":
                continue
            path = path_within_root(isolated_root, asset.relative_path)
            for capability, handler, line in python_capability_observations(
                path, asset.relative_path
            ):
                capabilities.add(capability)
                capability_observations.add((capability, asset.relative_path, line, handler))
        persistent_state = tuple(
            sorted(
                {
                    asset.relative_path
                    for asset in inventory.files
                    if _STATE_MARKERS.intersection(
                        part.casefold() for part in Path(asset.relative_path).parts
                    )
                }
            )
        )
        return SkillContext(
            target_hash=inventory.target_hash,
            manifest_path=manifest.relative_path,
            name=name,
            description=description,
            complete=not missing,
            missing_fields=missing,
            triggers=triggers,
            declared_permissions=tuple(sorted(set(permissions))),
            allowed_tools=tuple(sorted(set(allowed_tools))),
            instructions=_instructions(body),
            entry_points=entry_points,
            entry_graph=entry_graph,
            dependencies=inventory.dependencies,
            external_endpoints=tuple(sorted({asset.url for asset in inventory.external_assets})),
            persistent_state=persistent_state,
            observed_capabilities=tuple(sorted(capabilities)),
            capability_observations=tuple(
                CapabilityObservation(
                    capability=capability,
                    relative_path=relative_path,
                    line=line,
                    handler_symbol=handler,
                )
                for capability, relative_path, line, handler in sorted(capability_observations)
            ),
        )
