"""Milestone aggregation over the frozen M00 dependency order."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.acceptance.models import (
    CheckResult,
    MilestoneAcceptance,
    ModuleAcceptance,
)
from agentshield.agentguard.security_pipeline.common.dependencies import MILESTONES
from agentshield.agentguard.security_pipeline.common.enums import ModuleId


def _module_check(module: ModuleAcceptance) -> CheckResult:
    return CheckResult(
        check_id=f"{module.module_id.value.lower()}.accepted",
        passed=module.passed,
        evidence_ids=tuple(
            dict.fromkeys(
                evidence_id for check in module.checks for evidence_id in check.evidence_ids
            )
        ),
        detail=(
            f"{module.module_id.value} module acceptance {'passed' if module.passed else 'failed'}"
        ),
    )


def assemble_milestones(
    modules: tuple[ModuleAcceptance, ...],
    *,
    architecture_check: CheckResult,
    overall_check: CheckResult,
) -> tuple[MilestoneAcceptance, ...]:
    """Build P1-P5 and prevent a later phase from passing before its prerequisite."""
    by_module = {item.module_id: item for item in modules}
    expected = {item for item in ModuleId if item not in {ModuleId.M00, ModuleId.M10}}
    if set(by_module) != expected:
        raise ValueError("milestones require M01 through M09 module evidence")

    results: list[MilestoneAcceptance] = []
    prior_passed = True
    for spec in MILESTONES:
        concrete_modules = tuple(
            module_id for module_id in spec.modules if module_id not in {ModuleId.M00, ModuleId.M10}
        )
        checks = [_module_check(by_module[item]) for item in concrete_modules]
        if spec.milestone_id == "P1":
            checks.insert(0, architecture_check)
        if results:
            prior = results[-1]
            checks.insert(
                0,
                CheckResult(
                    check_id=f"{spec.milestone_id.lower()}.dependency",
                    passed=prior_passed,
                    evidence_ids=architecture_check.evidence_ids,
                    detail=f"{prior.milestone_id} must pass before {spec.milestone_id}",
                ),
            )
        if spec.milestone_id == "P5":
            checks.append(overall_check)
        passed = all(item.passed for item in checks)
        results.append(
            MilestoneAcceptance(
                milestone_id=spec.milestone_id,
                module_ids=spec.modules,
                checks=tuple(checks),
                passed=passed,
            )
        )
        prior_passed = passed
    return tuple(results)
