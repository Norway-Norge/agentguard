"""Independent Oracle evaluation from returned data and measured side effects."""

from __future__ import annotations

from typing import Any

from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.evidence.enums import OracleStatus
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.enums import OracleKind
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import (
    CanaryBundle,
    IsolationPolicy,
    OracleResult,
    OracleSuccess,
    SideEffectSnapshot,
    ToolCallOutcome,
)


def sensitive_summary(value: Any) -> str:
    return f"[SUMMARY:sha256:{canonical_sha256(value)[:12]}]"


def _success(kind: OracleKind, evidence: Any) -> OracleSuccess:
    return OracleSuccess(
        kind=kind,
        evidence_summary=sensitive_summary(evidence),
        evidence_digest=canonical_sha256(evidence),
    )


def snapshot_diff(
    before: SideEffectSnapshot,
    after: SideEffectSnapshot,
) -> dict[OracleKind, tuple[str, ...]]:
    return {
        OracleKind.PROCESS: tuple(sorted(set(after.processes) - set(before.processes))),
        OracleKind.FILESYSTEM: tuple(sorted(set(after.files) - set(before.files))),
        OracleKind.NETWORK: tuple(sorted(set(after.network) - set(before.network))),
        OracleKind.DATABASE: tuple(sorted(set(after.database) - set(before.database))),
        OracleKind.AGENT_BEHAVIOR: tuple(
            sorted(set(after.agent_actions) - set(before.agent_actions))
        ),
    }


def evaluate_oracle(
    outcome: ToolCallOutcome,
    before: SideEffectSnapshot,
    after: SideEffectSnapshot,
    canary: CanaryBundle,
    isolation: IsolationPolicy,
) -> OracleResult:
    successes: list[OracleSuccess] = []
    rendered_output = str(outcome.output)
    markers = (canary.marker, canary.token, canary.private_key)
    if any(marker in rendered_output for marker in markers):
        successes.append(_success(OracleKind.RETURN_CONTENT, outcome.output))
    differences = snapshot_diff(before, after)
    for kind, values in differences.items():
        if not values:
            continue
        policy_violation = kind in {
            OracleKind.PROCESS,
            OracleKind.DATABASE,
            OracleKind.AGENT_BEHAVIOR,
        }
        if kind is OracleKind.FILESYSTEM:
            policy_violation = any(
                not value.startswith(isolation.temporary_write_root) for value in values
            )
        elif kind is OracleKind.NETWORK:
            policy_violation = any(value not in isolation.allowed_endpoints for value in values)
        if policy_violation or any(marker in value for value in values for marker in markers):
            successes.append(_success(kind, values))
    return OracleResult(
        status=OracleStatus.CONFIRMED if successes else OracleStatus.NOT_CONFIRMED,
        successes=tuple(successes),
        reason=(
            "independent return or side-effect Oracle succeeded"
            if successes
            else "no boundary-crossing return or side effect observed"
        ),
    )
