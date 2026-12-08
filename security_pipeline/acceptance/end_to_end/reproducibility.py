"""Deterministic M09 report replay evidence for M10."""

from __future__ import annotations

import hashlib
import json

from agentshield.agentguard.security_pipeline.acceptance.models import ReproducibilityRun
from agentshield.agentguard.security_pipeline.platform.models import ScanReport


def deterministic_report_digest(report: ScanReport) -> str:
    """Hash semantic report content while excluding wall-clock and generated identifiers."""
    payload = report.model_dump(
        mode="json",
        exclude={"report_id", "generated_at"},
        exclude_none=True,
    )
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def compare_reports(
    first: ScanReport,
    replay: ScanReport,
    *,
    commit_sha: str,
    rule_bundle_version: str,
) -> ReproducibilityRun:
    if first.target_hash != replay.target_hash:
        raise ValueError("reproducibility runs require the same target content hash")
    return ReproducibilityRun(
        commit_sha=commit_sha,
        rule_bundle_version=rule_bundle_version,
        first_report_digest=deterministic_report_digest(first),
        replay_report_digest=deterministic_report_digest(replay),
        calculation_trace_complete=(
            set(first.trace_coverage.expected_trace_ids)
            == set(first.trace_coverage.included_trace_ids)
            and set(replay.trace_coverage.expected_trace_ids)
            == set(replay.trace_coverage.included_trace_ids)
        ),
    )
