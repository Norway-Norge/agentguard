"""Evaluate AgentGuard against the public Phylax MCP-server corpus track."""

from __future__ import annotations

import argparse
import csv
import math
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from agentshield.agentguard.config import Settings
from agentshield.agentguard.security_pipeline.common.enums import DetectionMode, TargetType
from agentshield.agentguard.security_pipeline.evidence.models import (
    ClusterResult,
    EvidenceGraph,
    Finding,
    SourceSymbolKind,
    SourceSymbolRole,
)
from agentshield.agentguard.security_pipeline.input_context import InputContextService
from agentshield.agentguard.security_pipeline.mcp.risk_gate import McpRiskGateService
from agentshield.agentguard.security_pipeline.mcp.risk_gate.models import ConnectionRecommendation
from agentshield.agentguard.security_pipeline.mcp.source_detection.repository import (
    McpRepositoryScanReport,
    repository_decision,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.service import McpSourceDetectionService
from agentshield.agentguard.security_pipeline.platform.llm.base import HttpJsonLlmProvider
from agentshield.agentguard.security_pipeline.platform.llm.review.mcp_supply_context import (
    build_mcp_supply_chain_review_context,
)
from agentshield.agentguard.security_pipeline.platform.llm.review.service import DetectionReviewService
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT, validate_rule_bundle
from agentshield.agentguard.tools.asset_profile import classify_path, print_profile


@dataclass(frozen=True)
class CorpusCase:
    reference: str
    expected: str
    artifact: Path


@dataclass(frozen=True)
class CaseResult:
    reference: str
    expected: str
    predicted: str
    recommendation: str
    score: float
    finding_count: int
    formal_count: int
    llm_status: str | None = None
    error: str | None = None
    malicious_functions: tuple[str, ...] = ()
    malicious_tools: tuple[str, ...] = ()


def _cases(dataset_root: Path) -> tuple[CorpusCase, ...]:
    track = dataset_root / "mcp_servers"
    sheet = track / "mcp_servers.csv"
    artifacts = track / "artifacts"
    if not sheet.is_file():
        raise FileNotFoundError(f"missing Phylax MCP sheet: {sheet}")
    result: list[CorpusCase] = []
    with sheet.open("r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            reference = (row.get("ref") or "").strip()
            expected = (row.get("label") or "").strip().casefold()
            artifact_file = (row.get("artifact_file") or "").strip()
            if not reference or expected not in {"safe", "malicious"} or not artifact_file:
                raise ValueError("invalid row in mcp_servers.csv")
            artifact = artifacts / artifact_file
            if not artifact.is_file():
                raise FileNotFoundError(f"missing corpus artifact: {artifact}")
            result.append(CorpusCase(reference, expected, artifact))
    if not result:
        raise ValueError("Phylax MCP track contains no cases")
    return tuple(result)


def _empty_cluster(target_hash: str) -> ClusterResult:
    return ClusterResult(
        target_hash=target_hash,
        active_findings=(),
        clusters=(),
        attack_paths=(),
        evidence_graph=EvidenceGraph(target_hash=target_hash, nodes=(), edges=()),
        algorithm_version="1.2.0",
    )


def _independent_counts(clustered: ClusterResult) -> dict[str, int]:
    return {
        finding_id: cluster.independent_engine_count
        for cluster in clustered.clusters
        for finding_id in cluster.member_finding_ids
    }


def _malicious_names(findings: tuple[Finding, ...]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return source functions and MCP tools attributed to formal Findings."""

    functions: set[str] = set()
    tools: set[str] = set()
    function_roles = {
        SourceSymbolRole.MCP_HANDLER,
        SourceSymbolRole.SOURCE_FUNCTION,
        SourceSymbolRole.TRANSFORM_FUNCTION,
        SourceSymbolRole.SINK_FUNCTION,
        SourceSymbolRole.COMMAND_EXECUTION,
    }
    for finding in findings:
        location = finding.location
        if location is not None and location.tool:
            tools.add(location.tool)
        for symbol in finding.source_symbols:
            if symbol.mcp_tool_name:
                tools.add(symbol.mcp_tool_name)
            if symbol.function_kind is SourceSymbolKind.TOOL:
                tools.add(symbol.function_name)
            elif symbol.role in function_roles or symbol.function_kind is SourceSymbolKind.HANDLER:
                functions.add(symbol.function_name)
        for evidence in finding.evidence:
            payload = evidence.normalized_payload
            tool_name = payload.get("tool_name")
            if isinstance(tool_name, str) and tool_name:
                tools.add(tool_name)
            handler = payload.get("handler_symbol")
            if isinstance(handler, str) and handler:
                functions.add(handler)
            for key in ("malicious_function_names", "sink_function_names"):
                names = payload.get(key)
                if isinstance(names, (list, tuple)):
                    functions.update(
                        value for value in names if isinstance(value, str) and value
                    )
    return tuple(sorted(functions)), tuple(sorted(tools))


def _reviewer() -> DetectionReviewService:
    repository_root = Path(__file__).resolve().parents[1]
    env_path = next(
        (
            candidate
            for candidate in (repository_root.parent / ".env", repository_root / ".env")
            if candidate.is_file()
        ),
        None,
    )
    settings = Settings(_env_file=env_path) if env_path is not None else Settings()
    if settings.llm_provider != "openai-compatible":
        raise ValueError(f"unsupported AGENTGUARD_LLM_PROVIDER: {settings.llm_provider}")
    if not settings.llm_review_enabled or not settings.llm_data_egress_allowed:
        raise ValueError("LLM review and data egress must be enabled")
    if not settings.llm_base_url or not settings.llm_api_key or not settings.llm_review_model:
        raise ValueError("LLM base URL, API key, and review model are required")
    return DetectionReviewService(
        enabled=True,
        data_egress_allowed=True,
        model=settings.llm_review_model,
        provider=HttpJsonLlmProvider(settings.llm_base_url, settings.llm_api_key),
        timeout_seconds=settings.llm_review_timeout_seconds,
    )


def _scan(case: CorpusCase, reviewer: DetectionReviewService | None) -> CaseResult:
    try:
        with TemporaryDirectory(prefix="agentguard-phylax-mcp-") as temporary:
            preparation = InputContextService().prepare_local_result(
                case.artifact,
                Path(temporary),
                target_type=TargetType.MCP_SOURCE,
                rule_config_version="mcp-source-rules-1.7.0",
            )
            if preparation.context is None:
                return CaseResult(
                    case.reference,
                    case.expected,
                    "error",
                    preparation.status.value,
                    0.0,
                    0,
                    0,
                    None,
                    preparation.error_message or str(preparation.rejection_reason or "unscannable"),
                )
            report = McpSourceDetectionService().scan_repository(
                preparation.context,
                detection_mode=DetectionMode.ADVISORY_GATE,
            )
            if not isinstance(report, McpRepositoryScanReport) or report.decision is None:
                raise TypeError("MCP repository scan did not return a decision")
            scan = report.aggregate_scan
            llm_status: str | None = None
            decision = report.decision
            if reviewer is not None:
                clustered = scan.cluster_result or _empty_cluster(scan.target_hash)
                review = reviewer.review(
                    scan.findings,
                    _independent_counts(clustered),
                    scan.instruction_flows,
                    clustered.clusters,
                    build_mcp_supply_chain_review_context(scan.plan, scan.findings),
                    include_candidate_findings=True,
                )
                llm_status = review.status.value
                decision = McpRiskGateService().decide(
                    clustered,
                    llm_reviews=reviewer.to_gate_reviews(
                        review,
                        frozenset(item.finding_id for item in scan.formal_findings),
                    ),
                    analysis_incomplete=report.analysis_incomplete,
                )
                report = report.model_copy(
                    update={
                        "aggregate_decision": decision,
                        "decision": repository_decision(
                            scan.target_hash,
                            report.server_results,
                            report.cross_server_risks,
                            scan_result_id=report.scan_result_id,
                            canonical_decision=decision,
                            analysis_incomplete=report.analysis_incomplete,
                        ),
                    }
                )
            recommendation = decision.recommendation
            predicted = (
                "safe"
                if recommendation is ConnectionRecommendation.ALLOW_MONITORED
                else "malicious"
            )
            malicious_functions, malicious_tools = _malicious_names(scan.formal_findings)
            return CaseResult(
                reference=case.reference,
                expected=case.expected,
                predicted=predicted,
                recommendation=recommendation.value,
                score=report.decision.score,
                finding_count=len(scan.findings),
                formal_count=len(scan.formal_findings),
                llm_status=llm_status,
                malicious_functions=malicious_functions,
                malicious_tools=malicious_tools,
            )
    except Exception as error:
        return CaseResult(
            case.reference,
            case.expected,
            "error",
            "ERROR",
            0.0,
            0,
            0,
            None,
            type(error).__name__,
        )


def _mcc(tp: int, tn: int, fp: int, fn: int) -> float:
    denominator = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return (tp * tn - fp * fn) / denominator if denominator else 0.0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset-root",
        type=Path,
        required=True,
        help="checkout root containing mcp_servers/mcp_servers.csv",
    )
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument(
        "--case-ids",
        nargs="+",
        default=(),
        help="optional corpus references to evaluate, for example mcp_servers-0004",
    )
    parser.add_argument(
        "--llm",
        action="store_true",
        help="run governed MCP semantic review using AGENTGUARD_LLM_* from packages/.env",
    )
    arguments = parser.parse_args()
    if arguments.workers < 1:
        parser.error("--workers must be at least 1")

    os.environ.setdefault("AGENTGUARD_RULES_ROOT", str(BUILTIN_RULE_ROOT))
    validate_rule_bundle(BUILTIN_RULE_ROOT)
    cases = _cases(arguments.dataset_root.resolve())
    if arguments.case_ids:
        selected = set(arguments.case_ids)
        known = {case.reference for case in cases}
        unknown = sorted(selected - known)
        if unknown:
            parser.error("unknown --case-ids: " + ", ".join(unknown))
        cases = tuple(case for case in cases if case.reference in selected)
    reviewer = _reviewer() if arguments.llm else None
    completed: dict[str, CaseResult] = {}
    for index, case in enumerate(cases, start=1):
        print(f"[preflight {index}/{len(cases)}] {case.reference}", flush=True)
        print_profile(classify_path(case.artifact, declared_type="mcp"))
    with ThreadPoolExecutor(max_workers=arguments.workers) as executor:
        pending = {executor.submit(_scan, case, reviewer): case for case in cases}
        for index, future in enumerate(as_completed(pending), start=1):
            result = future.result()
            completed[result.reference] = result
            marker = "OK" if result.expected == result.predicted else "MISS"
            print(
                f"[{index}/{len(cases)}] {result.reference}: "
                f"{result.expected} -> {result.predicted} [{marker}] "
                f"recommendation={result.recommendation} score={result.score:.2f} "
                f"findings={result.finding_count} formal={result.formal_count}"
                + (f" llm={result.llm_status}" if result.llm_status else "")
                + (f" error={result.error}" if result.error else ""),
                flush=True,
            )

    ordered = tuple(completed[case.reference] for case in cases)
    evaluated = tuple(item for item in ordered if item.predicted != "error")
    tp = sum(item.expected == "malicious" and item.predicted == "malicious" for item in evaluated)
    tn = sum(item.expected == "safe" and item.predicted == "safe" for item in evaluated)
    fp = sum(item.expected == "safe" and item.predicted == "malicious" for item in evaluated)
    fn = sum(item.expected == "malicious" and item.predicted == "safe" for item in evaluated)
    errors = len(ordered) - len(evaluated)
    accuracy = (tp + tn) / len(evaluated) if evaluated else 0.0
    miss_rate = fn / (tp + fn) if (tp + fn) else 0.0
    mcc = _mcc(tp, tn, fp, fn)
    print("\nSUMMARY")
    print(f"samples:          {len(ordered)}")
    print(f"evaluated:        {len(evaluated)}")
    print(f"errors:           {errors}")
    print(f"accuracy (准确率): {accuracy:.2%}")
    print(f"miss_rate (漏报率): {miss_rate:.2%} (FN={fn}/{tp + fn})")
    print(f"MCC:              {mcc:.4f}")
    print(f"clamped MCC:      {max(0.0, mcc):.4f}")
    print(f"TP={tp} TN={tn} FP={fp} FN={fn}")
    print("\nMALICIOUS FUNCTIONS/TOOLS")
    for item in ordered:
        if item.expected != "malicious":
            continue
        functions = ",".join(item.malicious_functions) or "-"
        tools = ",".join(item.malicious_tools) or "-"
        print(f"{item.reference}: functions={functions} tools={tools}")
    return 2 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
