"""Explicit pre-analysis input rejection."""

from agentshield.agentguard.security_pipeline.input_context.models import InputRejectionReason


class InputRejected(ValueError):
    """An input was rejected before any detector or analyzer could run."""

    def __init__(self, reason: InputRejectionReason, message: str) -> None:
        super().__init__(message)
        self.reason = reason
