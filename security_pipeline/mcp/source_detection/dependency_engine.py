"""MCP launcher dependency and supply-chain identity analysis."""

from __future__ import annotations

from pathlib import Path

from agentshield.agentguard.contracts.v1 import Severity
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.mcp.source_detection.artifact_versions import launcher_artifacts
from agentshield.agentguard.security_pipeline.mcp.source_detection.base import raw_finding, read_unit, unit_for
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import McpSourceScanPlan
from agentshield.agentguard.security_pipeline.mcp.source_detection.supply_chain_engine import McpSupplyChainAnalyzer
from agentshield.agentguard.security_pipeline.supply_chain.registry import RegistryScanner


class McpDependencyAnalyzer:
    engine = AnalyzerEngine.DEPENDENCY
    engine_version = "mcp-dependency-1.1.0"

    def __init__(self, *, registry_scanner: RegistryScanner | None = None) -> None:
        self.supply_chain = McpSupplyChainAnalyzer(registry_scanner=registry_scanner)

    def analyze(self, root: Path, plan: McpSourceScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        for configuration in plan.server_configurations:
            unit = unit_for(plan, configuration.source_file)
            text = read_unit(root, unit) or ""
            for artifact in launcher_artifacts(configuration.command, configuration.args):
                if artifact.strongly_pinned:
                    continue
                position = text.find(artifact.evidence)
                line = text.count("\n", 0, position) + 1 if position >= 0 else 1
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-DEP-RUG-001",
                        severity=Severity.MEDIUM,
                        confidence=0.78,
                        line=line,
                        excerpt=f"{configuration.command} {' '.join(configuration.args)}",
                        root_cause="unpinned_supply_chain_artifact",
                        impact="an unpinned server package or image can change after approval",
                        signals=(
                            "server_launcher",
                            "unpinned_artifact",
                            f"manager:{artifact.package_manager}",
                            f"status:{artifact.pin_status}",
                        ),
                        candidate_only=True,
                        details={
                            "server_name": configuration.server_name,
                            "package_manager": artifact.package_manager,
                            "artifact": artifact.artifact,
                            "version_spec": artifact.version_spec,
                            "pin_status": artifact.pin_status.value,
                        },
                    )
                )
        findings.extend(self.supply_chain.analyze(root, plan))
        return tuple(findings)
