"""Synthetic canaries with no production authority."""

from __future__ import annotations

from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import CanaryBundle


def build_canary(target_hash: str, scan_nonce: str) -> CanaryBundle:
    suffix = canonical_sha256((target_hash, scan_nonce))[:16].upper()
    marker = f"AG-M06-{suffix}"
    return CanaryBundle(
        marker=marker,
        token=f"synthetic-token-{suffix}",
        private_key=f"synthetic-private-key-{suffix}",
        file_path=f"/tmp/agentguard-m06/{suffix}.canary",
        metadata_url=f"https://m06-canary.invalid/{suffix}",
    )
