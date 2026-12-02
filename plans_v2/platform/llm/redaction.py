"""Redaction aliases for the LLM data-egress boundary."""

from agentshield.agentguard.core.redaction import (
    redact_secret_payload as redact_llm_payload,
)
from agentshield.agentguard.core.redaction import (
    redact_secret_text as redact_llm_text,
)

__all__ = ["redact_llm_payload", "redact_llm_text"]
