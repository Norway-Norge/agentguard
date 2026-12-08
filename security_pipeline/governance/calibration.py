"""Rule-level confidence calibration and historical replay comparison."""

from __future__ import annotations

import hashlib
import json

from agentshield.agentguard.security_pipeline.governance.models import (
    CalibrationRecord,
    CalibrationSource,
    ReplayComparison,
)


def _digest_results(results: dict[str, str]) -> str:
    payload = json.dumps(results, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


class CalibrationService:
    """Derive c_i from labeled precision or an explicit temporary family prior."""

    _PRIOR_STRENGTH = 2.0

    @classmethod
    def confidence(cls, record: CalibrationRecord) -> float:
        decisions = record.true_positive + record.false_positive
        if record.source is CalibrationSource.LABELED_DATA:
            if decisions == 0:
                raise ValueError("labeled calibration needs a positive prediction")
            return round(record.true_positive / decisions, 4)
        assert record.family_prior is not None
        smoothed = (record.true_positive + record.family_prior * cls._PRIOR_STRENGTH) / (
            decisions + cls._PRIOR_STRENGTH
        )
        return round(smoothed, 4)

    @staticmethod
    def replay(
        *,
        old_version: str,
        new_version: str,
        corpus_version: str,
        old_results: dict[str, str],
        new_results: dict[str, str],
    ) -> ReplayComparison:
        if not old_results or set(old_results) != set(new_results):
            raise ValueError("historical replay requires the same non-empty corpus cases")
        changed = tuple(
            case_id
            for case_id in sorted(old_results)
            if old_results[case_id] != new_results[case_id]
        )
        return ReplayComparison(
            old_version=old_version,
            new_version=new_version,
            corpus_version=corpus_version,
            total_cases=len(old_results),
            changed_cases=changed,
            old_digest=_digest_results(old_results),
            new_digest=_digest_results(new_results),
        )
