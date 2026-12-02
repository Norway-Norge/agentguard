"""Dependency, external artifact, and declared-permission checks."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import cast

from packaging.version import InvalidVersion, Version
from pydantic import Field

from agentshield.agentguard.contracts.v1 import Severity
from agentshield.agentguard.contracts.v1.base import ContractModel, JsonValue
from agentshield.agentguard.plans_v2.evidence.enums import AnalyzerEngine
from agentshield.agentguard.plans_v2.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.plans_v2.skill.detection.base import raw_finding, read_unit
from agentshield.agentguard.plans_v2.skill.detection.models import ScanUnit, SkillScanPlan
from agentshield.agentguard.plans_v2.skill.detection.registry_scanner import RegistryScanner
from agentshield.agentguard.plans_v2.skill.detection.supply_chain_engine import SkillSupplyChainAnalyzer


class VulnerabilityRecord(ContractModel):
    vulnerability_id: str = Field(min_length=1)
    ecosystem: str = Field(min_length=1)
    package: str = Field(min_length=1)
    affected_versions: tuple[str, ...] = Field(min_length=1)
    severity: Severity
    summary: str = Field(min_length=1)


_EXACT_VERSION = re.compile(r"^(?:==)?([0-9]+(?:\.[0-9A-Za-z_-]+)+)$")
_DIGEST = re.compile(r"(?:sha256:|[#?&]sha256=)[a-f0-9]{64}", re.IGNORECASE)
_ARTIFACT_PATH = re.compile(
    r"\.(?:zip|tar|tgz|gz|whl|exe|msi|bin|deb|rpm|apk|sh|ps1)(?:$|[?#])",
    re.IGNORECASE,
)
_RISKY_INSTALL = re.compile(
    r"(?:https?://|curl|wget|invoke-webrequest).{0,120}(?:exec|eval|sh|bash|powershell|node)",
    re.IGNORECASE | re.DOTALL,
)
_CAPABILITY_PERMISSION = {
    "network": "network_access",
    "shell": "process_execution",
    "filesystem_read": "filesystem_read",
    "filesystem_write": "filesystem_write",
    "process": "process_execution",
    "code_execution": "code_execution",
    "environment": "environment_read",
    "credential": "credential_access",
    "database": "database_access",
    "permission": "permission_change",
    "persistence": "persistence",
}
_ECOSYSTEM_ALIASES = {
    "python": "pypi",
    "node": "npm",
}


def _unit_for(plan: SkillScanPlan, path: str) -> ScanUnit | None:
    return next((unit for unit in plan.units if unit.relative_path == path), None)


def _exact_version(spec: str | None) -> str | None:
    if spec is None:
        return None
    match = _EXACT_VERSION.fullmatch(spec.strip())
    return match.group(1) if match else None


def _edit_distance(left: str, right: str) -> int:
    previous = list(range(len(right) + 1))
    for left_index, left_char in enumerate(left, start=1):
        current = [left_index]
        for right_index, right_char in enumerate(right, start=1):
            current.append(
                min(
                    current[-1] + 1,
                    previous[right_index] + 1,
                    previous[right_index - 1] + (left_char != right_char),
                )
            )
        previous = current
    return previous[-1]


class SkillDependencyAnalyzer:
    engine = AnalyzerEngine.DEPENDENCY
    engine_version = "m03-dependency-1.1.0"

    def __init__(
        self,
        *,
        vulnerabilities: tuple[VulnerabilityRecord, ...] = (),
        trusted_packages: tuple[str, ...] = (),
        supply_chain: SkillSupplyChainAnalyzer | None = None,
        registry_scanner: RegistryScanner | None = None,
    ) -> None:
        self.vulnerabilities = vulnerabilities
        self.trusted_packages = trusted_packages
        self.supply_chain = supply_chain or SkillSupplyChainAnalyzer(
            registry_scanner=registry_scanner
        )

    def analyze(self, root: Path, plan: SkillScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        for dependency in plan.dependencies:
            unit = _unit_for(plan, dependency.source_file)
            if unit is None:
                continue
            exact = _exact_version(dependency.version_spec)
            if exact is None:
                findings.append(
                    self._finding(
                        plan,
                        unit,
                        "S-DEP-UNPINNED-001",
                        Severity.MEDIUM,
                        0.9,
                        "S06",
                        "unpinned_dependency",
                        "Dependency resolution can change without source review.",
                        (
                            f"ecosystem:{dependency.ecosystem}",
                            f"package:{dependency.name}",
                            f"version:{dependency.version_spec or '*'}",
                        ),
                    )
                )
            findings.extend(
                self._vulnerability_findings(
                    plan, unit, dependency.ecosystem, dependency.name, exact
                )
            )
            typo = self._typosquat_target(dependency.name)
            if typo is not None:
                findings.append(
                    self._finding(
                        plan,
                        unit,
                        "S-DEP-TYPO-001",
                        Severity.HIGH,
                        0.82,
                        "S06",
                        "possible_typosquatting",
                        "A dependency name is one edit from a trusted package.",
                        (f"package:{dependency.name}", f"similar_to:{typo}"),
                    )
                )
        findings.extend(self._external_artifacts(plan))
        findings.extend(self._install_scripts(root, plan))
        findings.extend(self._permission_mismatches(plan))
        findings.extend(self.supply_chain.analyze(root, plan))
        return tuple(findings)

    def _vulnerability_findings(
        self,
        plan: SkillScanPlan,
        unit: ScanUnit,
        ecosystem: str,
        package: str,
        exact: str | None,
    ) -> list[RawAnalyzerFinding]:
        if exact is None:
            return []
        try:
            normalized = str(Version(exact))
        except InvalidVersion:
            return []
        results: list[RawAnalyzerFinding] = []
        canonical_ecosystem = _ECOSYSTEM_ALIASES.get(ecosystem.casefold(), ecosystem.casefold())
        for record in self.vulnerabilities:
            if (
                record.ecosystem.casefold() != canonical_ecosystem
                or record.package.casefold() != package.casefold()
                or normalized not in {str(Version(item)) for item in record.affected_versions}
            ):
                continue
            results.append(
                self._finding(
                    plan,
                    unit,
                    "S-DEP-OSV-001",
                    record.severity,
                    0.99,
                    "S06",
                    "exact_vulnerable_dependency",
                    record.summary,
                    (
                        f"id:{record.vulnerability_id}",
                        f"ecosystem:{canonical_ecosystem}",
                        f"package:{package}",
                        f"version:{exact}",
                    ),
                )
            )
        return results

    def _external_artifacts(self, plan: SkillScanPlan) -> list[RawAnalyzerFinding]:
        findings: list[RawAnalyzerFinding] = []
        for asset in plan.external_assets:
            source_name = Path(asset.source_file).name.casefold()
            if source_name != "dockerfile" and not _ARTIFACT_PATH.search(asset.url):
                continue
            if _DIGEST.search(asset.url):
                continue
            unit = _unit_for(plan, asset.source_file)
            if unit is None:
                continue
            findings.append(
                self._finding(
                    plan,
                    unit,
                    "S-DEP-BINARY-001",
                    Severity.HIGH,
                    0.88,
                    "S06",
                    "unverified_external_artifact",
                    "An external artifact has no immutable SHA-256 digest.",
                    (f"url:{asset.url}", "digest:missing"),
                    payload_extra={
                        "supply_chain_correlation_keys": [f"url:{asset.url.casefold()}"]
                    },
                )
            )
        return findings

    def _install_scripts(self, root: Path, plan: SkillScanPlan) -> list[RawAnalyzerFinding]:
        results: list[RawAnalyzerFinding] = []
        unit = _unit_for(plan, "package.json")
        if unit is None:
            return results
        text = read_unit(root, unit)
        if text is None:
            return results
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return results
        scripts = payload.get("scripts", {})
        if not isinstance(scripts, dict):
            return results
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            command = scripts.get(hook)
            if isinstance(command, str) and _RISKY_INSTALL.search(command):
                results.append(
                    self._finding(
                        plan,
                        unit,
                        "S-DEP-INSTALL-001",
                        Severity.HIGH,
                        0.92,
                        "S06",
                        "malicious_install_script",
                        "An automatic package hook downloads and executes content.",
                        (f"hook:{hook}", "download", "execute"),
                    )
                )
        return results

    def _permission_mismatches(self, plan: SkillScanPlan) -> list[RawAnalyzerFinding]:
        declared = {item.casefold() for item in plan.declared_permissions}
        allowed = {item.casefold() for item in plan.allowed_tools}
        findings: list[RawAnalyzerFinding] = []
        wildcard_tools = tuple(
            sorted(
                item
                for item in plan.allowed_tools
                if item.strip() == "*" or "(*)" in item.replace(" ", "")
            )
        )
        if wildcard_tools:
            manifest_unit = _unit_for(plan, plan.manifest_path)
            if manifest_unit is not None:
                findings.append(
                    self._finding(
                        plan,
                        manifest_unit,
                        "S-PERM-MISMATCH-001",
                        Severity.MEDIUM,
                        0.94,
                        "S04",
                        "wildcard_tool_permission",
                        "The Skill requests an unbounded tool permission instead of named capabilities.",
                        tuple(f"wildcard_tool:{item}" for item in wildcard_tools),
                    )
                )
        for capability in plan.observed_capabilities:
            permission = next(
                (
                    declared_name
                    for prefix, declared_name in _CAPABILITY_PERMISSION.items()
                    if capability.casefold().startswith(prefix)
                ),
                None,
            )
            if permission is None or permission.casefold() in declared:
                continue
            if capability.casefold() in allowed:
                continue
            observations = tuple(
                item
                for item in plan.capability_observations
                if item.capability == capability and _unit_for(plan, item.relative_path) is not None
            )
            observation = min(
                observations,
                key=lambda item: (
                    -cast(ScanUnit, _unit_for(plan, item.relative_path)).context_coefficient,
                    item.relative_path,
                    item.line,
                    item.handler_symbol or "",
                ),
                default=None,
            )
            if observation is None:
                unit = _unit_for(plan, plan.manifest_path)
                line = 1
                payload_extra: dict[str, JsonValue] = {}
            else:
                unit = _unit_for(plan, observation.relative_path)
                line = observation.line
                payload_extra = {
                    "capability_source": observation.relative_path,
                    "handler_symbol": observation.handler_symbol,
                }
            if unit is None:
                continue
            findings.append(
                self._finding(
                    plan,
                    unit,
                    "S-PERM-MISMATCH-001",
                    Severity.MEDIUM,
                    0.72,
                    "S04",
                    "capability_declaration_mismatch",
                    "Observed capability is absent from the manifest declaration.",
                    (f"capability:{capability}", f"missing_permission:{permission}"),
                    line=line,
                    payload_extra=payload_extra,
                )
            )
        return findings

    def _typosquat_target(self, name: str) -> str | None:
        folded = name.casefold()
        if len(folded) < 5 or folded in {item.casefold() for item in self.trusted_packages}:
            return None
        return next(
            (
                candidate
                for candidate in self.trusted_packages
                if _edit_distance(folded, candidate.casefold()) == 1
            ),
            None,
        )

    def _finding(
        self,
        plan: SkillScanPlan,
        unit: ScanUnit,
        rule_id: str,
        severity: Severity,
        confidence: float,
        category: str,
        root_cause: str,
        impact: str,
        signals: tuple[str, ...],
        *,
        line: int = 1,
        payload_extra: dict[str, JsonValue] | None = None,
    ) -> RawAnalyzerFinding:
        return raw_finding(
            plan=plan,
            unit=unit,
            engine=self.engine,
            engine_version=self.engine_version,
            rule_id=rule_id,
            severity=severity,
            confidence=confidence,
            line=line,
            excerpt="; ".join(signals),
            root_cause=root_cause,
            impact=impact,
            category=category,
            signals=signals,
            payload_extra=payload_extra,
        )
