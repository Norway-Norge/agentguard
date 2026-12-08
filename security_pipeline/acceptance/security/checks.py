"""Dynamic-scan safety checks used by the M10 release gate."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.acceptance.models import CheckResult
from agentshield.agentguard.security_pipeline.governance.models import RuleBundle
from agentshield.agentguard.security_pipeline.platform.application.queues import DYNAMIC_WORKER, STATIC_WORKER


def dynamic_template_check(bundle: RuleBundle, *, evidence_id: str) -> CheckResult:
    templates = bundle.dynamic_templates
    passed = bool(templates) and all(
        item.isolated
        and item.uses_synthetic_canary
        and item.rollback_required
        and item.max_calls <= 10
        for item in templates
    )
    return CheckResult(
        check_id="security.dynamic_templates",
        passed=passed,
        evidence_ids=(evidence_id,),
        detail=(
            "all dynamic templates enforce isolation, Canary, rollback and at most ten calls"
            if passed
            else "dynamic template safety or call-budget requirement failed"
        ),
    )


def queue_isolation_check(*, evidence_id: str) -> CheckResult:
    passed = (
        not STATIC_WORKER.network_access
        and not STATIC_WORKER.dynamic_execution
        and not STATIC_WORKER.database_write
        and DYNAMIC_WORKER.network_access
        and DYNAMIC_WORKER.dynamic_execution
        and not DYNAMIC_WORKER.database_write
        and "isolated_tool_call" in DYNAMIC_WORKER.permissions
    )
    return CheckResult(
        check_id="security.queue_isolation",
        passed=passed,
        evidence_ids=(evidence_id,),
        detail=(
            "static and dynamic execution use separate least-privilege worker profiles"
            if passed
            else "static/dynamic worker isolation is invalid"
        ),
    )
