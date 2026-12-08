"""CI/CD and connection Gate derived only from the canonical report."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.common.enums import DetectionMode
from agentshield.agentguard.security_pipeline.platform.models import PolicyGateResult, ScanReport


class PolicyGate:
    def __init__(self, *, high_risk_threshold: float = 60.0) -> None:
        if not 0 <= high_risk_threshold <= 100:
            raise ValueError("high risk threshold must be in [0,100]")
        self._threshold = high_risk_threshold

    def evaluate(self, report: ScanReport) -> PolicyGateResult:
        if report.detection_mode is not DetectionMode.ENFORCED_GATE:
            raise ValueError("PolicyGate accepts only enforced Gate reports")
        # Manual review is not a safe enforced-Gate outcome. The MCP runtime
        # may still expose a quarantined/guardrailed path, but installation or
        # connection must fail closed until a human approves the result.
        blocked_recommendations = {
            "DO_NOT_INSTALL",
            "BLOCK_CONNECTION",
            "MANUAL_REVIEW",
        }
        failed = (
            report.hard_block
            or report.overall_score >= self._threshold
            or report.recommendation in blocked_recommendations
        )
        return PolicyGateResult(
            task_id=report.task_id,
            target_hash=report.target_hash,
            recommendation=report.recommendation,
            passed=not failed,
            exit_code=int(failed),
            hard_block=report.hard_block,
            reasons=report.hard_block_reasons,
        )
