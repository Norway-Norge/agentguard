from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from agentshield.agentguard.contracts.v1 import SourceTrust
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind
from agentshield.agentguard.security_pipeline.evidence import AdapterRegistry, EvidenceService
from agentshield.agentguard.security_pipeline.evidence.cluster import RootCauseClusterer, cluster_key_for
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine, GraphNodeKind
from agentshield.agentguard.tests.plans_v2.m02_helpers import make_raw, make_taint_path


def _adapt(*engines: AnalyzerEngine):
    registry = AdapterRegistry()
    return tuple(registry.adapt(make_raw(engine)) for engine in engines)


def test_four_engines_on_same_root_make_one_cluster_and_one_reachable_location() -> None:
    findings = _adapt(
        AnalyzerEngine.REGEX,
        AnalyzerEngine.AST,
        AnalyzerEngine.TAINT,
        AnalyzerEngine.YARA,
    )
    result = EvidenceService().cluster(findings)
    assert len(result.clusters) == 1
    assert len(result.attack_paths) == 1
    cluster = result.clusters[0]
    assert cluster.independent_engine_count == 4
    assert cluster.independent_reachable_count == 1
    assert len(cluster.member_finding_ids) == 4


def test_same_root_with_two_entries_records_two_reachable_locations() -> None:
    registry = AdapterRegistry()
    first = registry.adapt(make_raw(AnalyzerEngine.TAINT, entry_location="tool:lookup"))
    second = registry.adapt(
        make_raw(
            AnalyzerEngine.AST,
            rule_id="RULE-AST-SECOND",
            entry_location="hook:on_start",
        )
    )
    cluster = RootCauseClusterer().cluster((first, second))[0]
    assert cluster.independent_reachable_count == 2
    assert cluster.reachable_locations == ("hook:on_start", "tool:lookup")


def test_same_engine_multiple_rules_does_not_increase_m_j_or_n_j() -> None:
    registry = AdapterRegistry()
    findings = (
        registry.adapt(make_raw(AnalyzerEngine.AST, rule_id="AST-01")),
        registry.adapt(make_raw(AnalyzerEngine.AST, rule_id="AST-02")),
    )
    cluster = RootCauseClusterer().cluster(findings)[0]
    assert cluster.independent_engine_count == 1
    assert cluster.independent_reachable_count == 1


@pytest.mark.parametrize(
    "change",
    [
        {"source": "src/server.py:11:header"},
        {"sink": "src/server.py:30:shell", "sink_type": "command"},
        {"affected_asset": "service:billing"},
        {"external_target": "https://other.example.test/query"},
    ],
)
def test_distinct_source_sink_asset_or_external_target_forms_distinct_chain(
    change: dict[str, str],
) -> None:
    registry = AdapterRegistry()
    first = registry.adapt(make_raw(AnalyzerEngine.TAINT))
    raw = make_raw(
        AnalyzerEngine.TAINT,
        rule_id="TAINT-DISTINCT",
        source=change.get("source", "src/server.py:10:request"),
        sink=change.get("sink", "src/server.py:20:execute"),
        sink_type=change.get("sink_type", "sql"),
        affected_asset=change.get("affected_asset", "service:catalog"),
        external_target=change.get("external_target", "https://data.example.test/query"),
    )
    second = registry.adapt(raw)
    assert len(RootCauseClusterer().cluster((first, second))) == 2


def test_clustering_is_deterministic_and_does_not_require_llm_grouping() -> None:
    findings = _adapt(
        AnalyzerEngine.REGEX,
        AnalyzerEngine.AST,
        AnalyzerEngine.TAINT,
    )
    first = RootCauseClusterer().cluster(findings)
    second = RootCauseClusterer().cluster(reversed(findings))
    assert first == second
    assert first[0].algorithm_parameters["llm_required"] is False


def test_external_target_query_order_is_normalized_for_clustering() -> None:
    registry = AdapterRegistry()
    first = registry.adapt(
        make_raw(
            AnalyzerEngine.AST,
            external_target="HTTPS://DATA.EXAMPLE.TEST:443/query?b=2&a=1",
        )
    )
    second = registry.adapt(
        make_raw(
            AnalyzerEngine.AST,
            rule_id="AST-QUERY-ORDER",
            external_target="https://data.example.test/query?a=1&b=2",
        )
    )
    assert cluster_key_for(first) == cluster_key_for(second)
    assert len(RootCauseClusterer().cluster((first, second))) == 1


def test_malformed_external_target_does_not_abort_clustering() -> None:
    finding = AdapterRegistry().adapt(
        make_raw(
            AnalyzerEngine.REGEX,
            external_target="http://localhost:8017,",
        )
    )

    key = cluster_key_for(finding)

    assert key.external_target == "http://localhost:8017,"


def test_full_graph_restores_source_transform_treatment_sink_and_impact() -> None:
    raw = make_raw(AnalyzerEngine.TAINT).model_copy(
        update={
            "taint_path": make_taint_path(
                treatment=TaintStepKind.SANITIZER,
                treatment_sink="sql",
            )
        }
    )
    result = EvidenceService().cluster((AdapterRegistry().adapt(raw),))
    path = result.attack_paths[0]
    ordered_kinds = [
        next(node.kind for node in result.evidence_graph.nodes if node.node_id == node_id)
        for node_id in path.ordered_node_ids
    ]
    assert ordered_kinds == [
        GraphNodeKind.SOURCE,
        GraphNodeKind.PROPAGATION,
        GraphNodeKind.TRANSFORM,
        GraphNodeKind.SANITIZER,
        GraphNodeKind.SINK,
        GraphNodeKind.IMPACT,
        GraphNodeKind.ASSET,
    ]
    assert path.complete
    assert path.state is TaintState.SANITIZED


def test_incomplete_supporting_hit_lists_missing_evidence_and_member_finding() -> None:
    finding = AdapterRegistry().adapt(make_raw(AnalyzerEngine.REGEX))
    result = EvidenceService().cluster((finding,))
    path = result.attack_paths[0]
    assert not path.complete
    assert {"source", "sink", "call_summary", "sanitizer_proof"}.issubset(path.missing_elements)
    assert path.member_finding_ids == (finding.finding_id,)
    assert finding.finding_id in path.explanation[0]


def test_sql_sanitizer_cannot_be_reused_for_command_sink() -> None:
    with pytest.raises(ValidationError, match="actual sink"):
        make_taint_path(
            sink_type="command",
            sink="src/server.py:30:shell",
            treatment=TaintStepKind.SANITIZER,
            treatment_sink="sql",
        )


def test_unknown_path_remains_visible_and_is_not_treated_as_safe() -> None:
    raw = make_raw(AnalyzerEngine.TAINT).model_copy(
        update={
            "taint_path": make_taint_path(
                treatment=TaintStepKind.GUARD,
                treatment_proof=ProofStatus.UNPROVEN,
            ),
            "source_trust": SourceTrust.UNKNOWN,
        }
    )
    result = EvidenceService().cluster((AdapterRegistry().adapt(raw),))
    path = result.attack_paths[0]
    assert path.state is TaintState.UNKNOWN
    assert "UNKNOWN is not a safe conclusion" in path.explanation
    assert "proven_state_transition" in path.missing_elements


def test_cluster_result_serializes_without_reinterpreting_raw_engines() -> None:
    result = EvidenceService().cluster(_adapt(AnalyzerEngine.AST, AnalyzerEngine.TAINT))
    payload = json.loads(result.model_dump_json())
    cluster = payload["clusters"][0]
    dimensions = cluster["six_dimension_evidence"]
    assert set(dimensions) - {"schema_version"} == {
        "impact",
        "exploitability",
        "reachability",
        "privilege_asset",
        "evidence_quality",
        "autonomy_persistence",
    }
    assert cluster["calculation_trace"]
    assert payload["attack_paths"][0]["member_finding_ids"]
