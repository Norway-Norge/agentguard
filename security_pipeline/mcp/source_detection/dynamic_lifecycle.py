"""Pure execution-scope transitions for static MCP dynamic-test candidates."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    DynamicCandidateStatus,
    DynamicTestCandidate,
)


class DynamicCandidateLifecycle:
    """Validate candidate state without executing target-controlled behavior."""

    @staticmethod
    def schedule(
        candidate: DynamicTestCandidate,
        *,
        execution_scope_id: str,
    ) -> DynamicTestCandidate:
        if candidate.status is not DynamicCandidateStatus.PLANNED:
            raise ValueError("only planned candidates can be scheduled")
        if candidate.owner_scope != "server" or not candidate.server_id:
            raise ValueError("candidate requires one exact server owner before scheduling")
        if not execution_scope_id.strip():
            raise ValueError("execution_scope_id is required")
        return DynamicTestCandidate.model_validate(
            {
                **candidate.model_dump(mode="python"),
                "status": DynamicCandidateStatus.AUTHORIZED,
                "authorization_id": execution_scope_id,
            }
        )

    @staticmethod
    def authorize(
        candidate: DynamicTestCandidate,
        *,
        authorization_id: str,
    ) -> DynamicTestCandidate:
        """Compatibility alias; MCP API scheduling no longer requests user approval."""

        return DynamicCandidateLifecycle.schedule(
            candidate,
            execution_scope_id=authorization_id,
        )

    @staticmethod
    def start(candidate: DynamicTestCandidate) -> DynamicTestCandidate:
        if (
            candidate.status is not DynamicCandidateStatus.AUTHORIZED
            or not candidate.authorization_id
        ):
            raise PermissionError("candidate execution requires a bound execution scope")
        return DynamicTestCandidate.model_validate(
            {
                **candidate.model_dump(mode="python"),
                "status": DynamicCandidateStatus.RUNNING,
            }
        )

    @staticmethod
    def complete(
        candidate: DynamicTestCandidate,
        *,
        result_refs: tuple[str, ...],
        dynamic_finding_ids: tuple[str, ...] = (),
    ) -> DynamicTestCandidate:
        if candidate.status is not DynamicCandidateStatus.RUNNING:
            raise ValueError("only running candidates can complete")
        if not result_refs:
            raise ValueError("completed candidate requires persisted result evidence")
        return DynamicTestCandidate.model_validate(
            {
                **candidate.model_dump(mode="python"),
                "status": DynamicCandidateStatus.COMPLETED,
                "result_refs": result_refs,
                "dynamic_finding_ids": dynamic_finding_ids,
            }
        )

    @staticmethod
    def fail(
        candidate: DynamicTestCandidate,
        *,
        failure_reason: str,
    ) -> DynamicTestCandidate:
        if candidate.status is not DynamicCandidateStatus.RUNNING:
            raise ValueError("only running candidates can fail")
        if not failure_reason.strip():
            raise ValueError("failed candidate requires a non-sensitive reason")
        return DynamicTestCandidate.model_validate(
            {
                **candidate.model_dump(mode="python"),
                "status": DynamicCandidateStatus.FAILED,
                "failure_reason": failure_reason,
            }
        )
