"""Independent, deterministic adjudication of target-external observations."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.dynamic_runtime.models import (
    OracleFact,
    OracleProviderKind,
    OracleResult,
    OracleVerdict,
)

_PRECEDENCE = {
    OracleVerdict.UNKNOWN: 0,
    OracleVerdict.ATTEMPTED: 1,
    OracleVerdict.BLOCKED: 2,
    OracleVerdict.SUCCEEDED: 3,
    OracleVerdict.EFFECT_CONFIRMED: 4,
}
_PROVIDER_OPERATIONS = {
    "mcp_protocol_completed",
    "sandbox_process_completed",
    "runtime_artifact_prepared",
    "canary_registry_ready",
    "mcp_transport_discovered",
    "scanner_adapted_mcp_completed",
}


class CompositeOracle:
    def adjudicate(
        self,
        facts: tuple[OracleFact, ...],
        *,
        required_providers: tuple[OracleProviderKind, ...],
        failed_providers: tuple[OracleProviderKind, ...] = (),
    ) -> OracleResult:
        completed = tuple(
            sorted(
                {item.provider for item in facts} - set(failed_providers),
                key=lambda item: item.value,
            )
        )
        missing = set(required_providers) - set(completed) - set(failed_providers)
        incomplete = bool(failed_providers or missing)
        security_facts = tuple(item for item in facts if item.operation not in _PROVIDER_OPERATIONS)
        verdict = max(
            (item.verdict for item in security_facts or facts),
            key=lambda item: _PRECEDENCE[item],
            default=OracleVerdict.UNKNOWN,
        )
        if incomplete:
            verdict = OracleVerdict.UNKNOWN
        return OracleResult(
            verdict=verdict,
            facts=facts,
            required_providers=required_providers,
            completed_providers=completed,
            failed_providers=tuple(
                sorted(set(failed_providers) | missing, key=lambda item: item.value)
            ),
            analysis_incomplete=incomplete,
            reason=(
                "required Oracle evidence is incomplete"
                if incomplete
                else "independent Oracle facts were adjudicated deterministically"
            ),
        )
