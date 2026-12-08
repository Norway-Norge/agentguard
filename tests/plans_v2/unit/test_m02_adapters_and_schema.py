from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from agentshield.agentguard.contracts.v1 import FindingVerification, Severity
from agentshield.agentguard.security_pipeline.evidence import AdapterRegistry
from agentshield.agentguard.security_pipeline.evidence.adapters import normalize_evidence
from agentshield.agentguard.security_pipeline.evidence.enums import (
    AnalysisCompleteness,
    AnalyzerEngine,
    NormalizationKind,
)
from agentshield.agentguard.security_pipeline.evidence.models import OriginalLocation
from agentshield.agentguard.tests.plans_v2.m02_helpers import make_raw


@pytest.mark.parametrize("engine", list(AnalyzerEngine))
def test_every_analyzer_uses_the_same_finding_schema(engine: AnalyzerEngine) -> None:
    finding = AdapterRegistry().adapt(make_raw(engine))
    assert finding.engine is engine
    assert finding.rule_id
    assert finding.evidence
    assert finding.model_dump(mode="json")["schema_version"] == "1.1.0"


def test_finding_id_is_stable_across_temporary_roots(tmp_path: Path) -> None:
    first_root = tmp_path / "one"
    second_root = tmp_path / "two"
    (first_root / "src").mkdir(parents=True)
    (second_root / "src").mkdir(parents=True)
    raw_one = make_raw(
        AnalyzerEngine.AST,
        location_path=str(first_root / "src" / "server.py"),
    )
    raw_two = make_raw(
        AnalyzerEngine.AST,
        location_path=str(second_root / "src" / "server.py"),
    )
    first = AdapterRegistry().adapt(raw_one, task_root=first_root)
    second = AdapterRegistry().adapt(raw_two, task_root=second_root)
    assert first.finding_id == second.finding_id
    assert first.evidence[0].evidence_hash == second.evidence[0].evidence_hash
    assert first.location == second.location


def test_high_complete_chain_without_location_is_rejected() -> None:
    raw = make_raw(AnalyzerEngine.TAINT).model_copy(update={"raw_location": OriginalLocation()})
    with pytest.raises(ValidationError, match="complete attack chain"):
        AdapterRegistry().adapt(raw)


def test_truncated_analysis_is_explicitly_incomplete() -> None:
    raw = make_raw(
        AnalyzerEngine.TAINT,
        completeness=AnalysisCompleteness.PARTIAL,
        truncation_reason="language_boundary",
    )
    finding = AdapterRegistry().adapt(raw)
    assert not finding.complete_attack_chain
    assert finding.analysis_completeness is AnalysisCompleteness.PARTIAL
    assert finding.truncation_reason == "language_boundary"


def test_incomplete_analysis_without_reason_is_rejected() -> None:
    with pytest.raises(ValidationError, match="incomplete analysis requires"):
        AdapterRegistry().adapt(
            make_raw(
                AnalyzerEngine.AST,
                completeness=AnalysisCompleteness.UNKNOWN,
            )
        )


def test_raw_and_normalized_evidence_are_bidirectionally_traceable() -> None:
    finding = AdapterRegistry().adapt(make_raw(AnalyzerEngine.AST))
    evidence = finding.evidence[0]
    assert evidence.original_location.path == "src/server.py"
    assert evidence.normalized_location == finding.location
    assert evidence.raw_excerpt == "execute(query)\r\n"
    assert evidence.normalized_excerpt == "execute(query)"
    assert evidence.evidence_hash


@pytest.mark.parametrize("engine", [AnalyzerEngine.REGEX, AnalyzerEngine.YARA])
def test_supporting_engines_cannot_fabricate_taint_paths(engine: AnalyzerEngine) -> None:
    finding = AdapterRegistry().adapt(make_raw(engine, taint=True))
    assert finding.taint_path is None
    assert not finding.complete_attack_chain
    assert finding.verification is FindingVerification.POTENTIAL


def test_encoding_formatting_and_escaping_remain_transforms() -> None:
    raw = make_raw(AnalyzerEngine.AST).model_copy(
        update={
            "raw_excerpt": "  &lt;value&gt;\r\n",
            "raw_payload": {
                "encoding": "utf-8",
                "serialized": True,
            },
        }
    )
    evidence = normalize_evidence(raw)
    assert {item.kind for item in evidence.transforms} == {
        NormalizationKind.ENCODING,
        NormalizationKind.SERIALIZATION,
        NormalizationKind.FORMATTING,
        NormalizationKind.ESCAPING,
    }
    assert {item.semantic_role for item in evidence.transforms} == {"transform"}


def test_dynamic_payloads_store_summaries_and_redact_secrets() -> None:
    raw = make_raw(AnalyzerEngine.DYNAMIC).model_copy(
        update={
            "raw_excerpt": "Bearer excerpt-secret",
            "raw_payload": {
                "parameters": {"query": "attack-value"},
                "return": "sensitive-result",
                "authorization": "Bearer real-secret",
                "cookie": "session=real-secret",
            },
            "severity": Severity.MEDIUM,
        }
    )
    payload = normalize_evidence(raw).normalized_payload
    evidence = normalize_evidence(raw)
    rendered = str(payload)
    assert "attack-value" not in rendered
    assert "sensitive-result" not in rendered
    assert "real-secret" not in rendered
    assert "SUMMARY:sha256" in rendered
    assert "REDACTED" in rendered
    assert evidence.raw_excerpt.startswith("[SUMMARY:sha256:")
    assert "excerpt-secret" not in evidence.raw_excerpt


def test_mcp_session_transport_and_call_coordinates_are_preserved() -> None:
    raw = make_raw(AnalyzerEngine.PROTOCOL).model_copy(
        update={
            "raw_location": OriginalLocation(
                server="catalog",
                tool="lookup",
                resource="catalog://items",
                prompt="summary",
                handler="lookup_handler",
                config_field="mcpServers.catalog",
                session_id="session-7",
                transport="streamable_http",
                call_number=3,
            )
        }
    )
    location = AdapterRegistry().adapt(raw).location
    assert location is not None
    assert location.server == "catalog"
    assert location.tool == "lookup"
    assert location.resource == "catalog://items"
    assert location.prompt == "summary"
    assert location.handler == "lookup_handler"
    assert location.config_field == "mcpServers.catalog"
    assert location.session_id == "session-7"
    assert location.transport == "streamable_http"
    assert location.call_number == 3
