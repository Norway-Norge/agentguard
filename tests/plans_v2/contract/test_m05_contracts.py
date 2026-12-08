from __future__ import annotations

import pytest
from pydantic import ValidationError

from agentshield.agentguard.security_pipeline.mcp.source_detection import (
    DynamicTestCandidate,
    DynamicTestKind,
    McpStaticScanResult,
)


def test_dynamic_candidate_contract_is_linked_and_non_executing() -> None:
    schema = DynamicTestCandidate.model_json_schema()
    assert {
        "candidate_id",
        "tool_name",
        "parameter",
        "static_rule_id",
        "kind",
        "safety_constraints",
        "requires_authorization",
        "execute",
    }.issubset(schema["properties"])

    candidate = DynamicTestCandidate(
        candidate_id="candidate",
        tool_name="run",
        parameter="command",
        static_rule_id="M-AST-CMD-001",
        kind=DynamicTestKind.COMMAND,
        safety_constraints=("inert token",),
    )
    assert not candidate.requires_authorization
    assert not candidate.execute

    legacy = DynamicTestCandidate.model_validate(
        {**candidate.model_dump(mode="python"), "requires_authorization": True}
    )
    assert not legacy.requires_authorization

    with pytest.raises(ValidationError):
        DynamicTestCandidate.model_validate(
            {**candidate.model_dump(mode="python"), "execute": True}
        )


def test_m05_scan_result_contract_contains_m02_handoff_but_no_scoring() -> None:
    fields = McpStaticScanResult.model_fields
    assert {
        "raw_findings",
        "findings",
        "cluster_result",
        "dynamic_candidates",
        "engine_runs",
    }.issubset(fields)
    assert not {"score", "risk_level", "recommendation", "hard_block"} & set(fields)


def test_m05_contract_version_is_v11() -> None:
    schema = McpStaticScanResult.model_json_schema()
    version = schema["properties"]["schema_version"]["default"]
    assert version == "1.1.0"
