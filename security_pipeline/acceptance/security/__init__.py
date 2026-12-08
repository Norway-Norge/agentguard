"""M10 dynamic authorization and isolation acceptance."""

from agentshield.agentguard.security_pipeline.acceptance.security.checks import (
    dynamic_template_check,
    queue_isolation_check,
)

__all__ = ["dynamic_template_check", "queue_isolation_check"]
