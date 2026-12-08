"""Build the M03 scan surface without importing or executing target code."""

from __future__ import annotations

import re

from agentshield.agentguard.security_pipeline.input_context.models import (
    EntryPointKind,
    FileRole,
    UnifiedInputContext,
)
from agentshield.agentguard.security_pipeline.skill.detection.models import (
    EntryEdge,
    ReachabilityKind,
    ScanUnit,
    SkillScanPlan,
)

_CONTEXT_COEFFICIENT = {
    FileRole.MANIFEST: 1.0,
    FileRole.INSTALL_OR_HOOK: 1.0,
    FileRole.PRODUCTION_ENTRY: 1.0,
    FileRole.SOURCE: 0.9,
    FileRole.CONFIGURATION: 0.8,
    FileRole.OTHER: 0.7,
    FileRole.TEST: 0.5,
    FileRole.EXAMPLE: 0.4,
    FileRole.DOCUMENTATION: 0.3,
}
_AUTO_KINDS = {
    EntryPointKind.INSTALL,
    EntryPointKind.STARTUP,
    EntryPointKind.HOOK,
}
_EXECUTABLE_REFERENCE = re.compile(
    r"\b(?:run|execute|exec|invoke|launch|call|load|python(?:3)?|node|bash|sh|"
    r"powershell|pwsh)\b|(?:执行|运行|调用|加载)",
    re.IGNORECASE,
)


class SkillScanPlanner:
    """Convert M01 inventory/context into a deterministic, read-only scan plan."""

    def build(self, context: UnifiedInputContext) -> SkillScanPlan:
        if context.skill is None or context.inventory is None:
            raise ValueError("M03 requires a local Skill context and inventory")
        entries_by_path = {entry.relative_path: entry for entry in context.skill.entry_points}
        normalized_instruction_lines = tuple(
            line.replace("\\", "/").casefold() for line in context.skill.instructions
        )
        referenced_paths = {
            asset.relative_path
            for asset in context.inventory.files
            if asset.relative_path != context.skill.manifest_path
            and any(
                asset.relative_path.replace("\\", "/").casefold() in line
                for line in normalized_instruction_lines
            )
        }
        executable_referenced_paths = {
            asset.relative_path
            for asset in context.inventory.files
            if asset.relative_path in referenced_paths
            and any(
                asset.relative_path.replace("\\", "/").casefold() in line
                and _EXECUTABLE_REFERENCE.search(line)
                for line in normalized_instruction_lines
            )
        }
        units: list[ScanUnit] = []
        for asset in context.inventory.files:
            entry = entries_by_path.get(asset.relative_path)
            auto = bool(entry and (entry.auto_triggered or entry.kind in _AUTO_KINDS))
            if auto:
                reachability = ReachabilityKind.AUTO_TRIGGERED
            elif entry:
                reachability = ReachabilityKind.USER_INVOKED
            elif asset.role in {FileRole.TEST, FileRole.EXAMPLE} and (
                asset.relative_path not in executable_referenced_paths
            ):
                reachability = ReachabilityKind.UNREACHABLE
            elif asset.relative_path in referenced_paths:
                reachability = ReachabilityKind.USER_INVOKED
            elif asset.role in {FileRole.TEST, FileRole.EXAMPLE}:
                reachability = ReachabilityKind.UNREACHABLE
            elif not asset.executable and asset.role is FileRole.DOCUMENTATION:
                reachability = ReachabilityKind.NON_EXECUTABLE
            elif asset.executable:
                reachability = ReachabilityKind.SUPPORTING
            else:
                reachability = ReachabilityKind.UNKNOWN
            units.append(
                ScanUnit(
                    relative_path=asset.relative_path,
                    language=asset.language,
                    role=asset.role,
                    executable=asset.executable,
                    reachability=reachability,
                    auto_triggered=auto,
                    context_coefficient=_CONTEXT_COEFFICIENT[asset.role],
                )
            )
        return SkillScanPlan(
            target_hash=context.skill.target_hash,
            manifest_path=context.skill.manifest_path,
            units=tuple(sorted(units, key=lambda item: item.relative_path)),
            entry_points=context.skill.entry_points,
            entry_graph=tuple(
                sorted(
                    (
                        *(
                            EntryEdge(
                                source=edge.source,
                                destination=edge.destination,
                                relation=edge.relation,
                                auto_triggered=edge.auto_triggered,
                            )
                            for edge in context.skill.entry_graph
                        ),
                        *(
                            EntryEdge(
                                source=context.skill.manifest_path,
                                destination=path,
                                relation="references_file",
                                auto_triggered=False,
                            )
                            for path in referenced_paths
                        ),
                    ),
                    key=lambda item: (item.source, item.destination, item.relation),
                )
            ),
            dependencies=context.skill.dependencies,
            external_assets=context.inventory.external_assets,
            sensitive_assets=context.skill.persistent_state,
            declared_permissions=context.skill.declared_permissions,
            allowed_tools=context.skill.allowed_tools,
            observed_capabilities=context.skill.observed_capabilities,
            capability_observations=context.skill.capability_observations,
        )
