"""Run focused SkillTrustBench checks with optional governed LLM review."""

from __future__ import annotations

import argparse
import json
import random
import tempfile
import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from agentshield.agentguard.config import Settings
from agentshield.agentguard.contracts.v1 import FindingVerification
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.evidence.models import ClusterResult, EvidenceGraph, Finding
from agentshield.agentguard.security_pipeline.input_context import InputContextService
from agentshield.agentguard.security_pipeline.platform.llm.base import HttpJsonLlmProvider
from agentshield.agentguard.security_pipeline.platform.llm.review.service import DetectionReviewService
from agentshield.agentguard.security_pipeline.platform.llm.review.supply_context import (
    build_supply_chain_review_context,
)
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT, validate_rule_bundle
from agentshield.agentguard.security_pipeline.skill.detection import SkillDetectionService
from agentshield.agentguard.security_pipeline.skill.risk_gate import SkillRiskGateService
from agentshield.agentguard.tools.asset_profile import classify_path, print_profile

DEFAULT_DATASET_ROOT = Path(r"F:\SkillTrustBench\expanded-clean\benchmark_full_v1.0")
DEFAULT_PATTERNS = ("TH_TOOL_HIJACK", "FP_TEST_FIXTURE")
DEFAULT_VULN_SIGNALS = ("CWE-78",)
DEFAULT_SEED = 20_260_906


def _empty_cluster(target_hash: str) -> ClusterResult:
    return ClusterResult(
        target_hash=target_hash,
        active_findings=(),
        clusters=(),
        attack_paths=(),
        evidence_graph=EvidenceGraph(target_hash=target_hash, nodes=(), edges=()),
        algorithm_version="1.2.0",
    )


def _load_ground_truth(dataset_root: Path) -> list[dict[str, Any]]:
    path = dataset_root / "ground_truth.json"
    if not path.is_file():
        raise FileNotFoundError(f"ground truth not found: {path}")
    document = json.loads(path.read_text(encoding="utf-8"))
    cases = document.get("test_cases") if isinstance(document, dict) else None
    if not isinstance(cases, list):
        raise ValueError("ground_truth.json must contain a test_cases list")
    return [dict(item) for item in cases if isinstance(item, dict)]


def _load_case_manifest(path: Path) -> tuple[str, ...]:
    """Load stable case IDs from a caller-supplied JSONL manifest."""

    if not path.is_file():
        raise FileNotFoundError(f"case manifest not found: {path}")
    case_ids: list[str] = []
    seen: set[str] = set()
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"invalid JSONL at line {line_number}: {error.msg}") from error
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise ValueError(f"case manifest line {line_number} requires a string id")
        case_id = item["id"]
        if case_id not in seen:
            seen.add(case_id)
            case_ids.append(case_id)
    if not case_ids:
        raise ValueError("case manifest contains no case IDs")
    return tuple(case_ids)


def _llm_settings() -> tuple[Settings, Path | None]:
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
    return settings, env_path


def _build_llm_reviewer(settings: Settings) -> DetectionReviewService:
    if settings.llm_provider != "openai-compatible":
        raise ValueError(f"unsupported AGENTGUARD_LLM_PROVIDER: {settings.llm_provider}")
    if not settings.llm_review_enabled:
        raise ValueError("AGENTGUARD_LLM_REVIEW_ENABLED must be true")
    if not settings.llm_data_egress_allowed:
        raise ValueError("AGENTGUARD_LLM_DATA_EGRESS_ALLOWED must be true")
    if not settings.llm_base_url:
        raise ValueError("AGENTGUARD_LLM_BASE_URL is required")
    if not settings.llm_api_key:
        raise ValueError("AGENTGUARD_LLM_API_KEY is required")
    if not settings.llm_review_model:
        raise ValueError("AGENTGUARD_LLM_REVIEW_MODEL is required")
    return DetectionReviewService(
        enabled=True,
        data_egress_allowed=True,
        model=settings.llm_review_model,
        provider=HttpJsonLlmProvider(settings.llm_base_url, settings.llm_api_key),
        timeout_seconds=settings.llm_review_timeout_seconds,
    )


def _independent_counts(clustered: ClusterResult) -> dict[str, int]:
    return {
        finding_id: cluster.independent_engine_count
        for cluster in clustered.clusters
        for finding_id in cluster.member_finding_ids
    }


def _matches(case: Mapping[str, Any], key: str, value: str) -> bool:
    candidate = case.get(key)
    if isinstance(candidate, str):
        return candidate == value
    return isinstance(candidate, list) and value in candidate


def select_cases(
    cases: Sequence[dict[str, Any]],
    *,
    case_ids: Sequence[str],
    patterns: Sequence[str],
    vuln_signals: Sequence[str],
    per_group: int,
    seed: int,
    full: bool,
) -> list[dict[str, Any]]:
    by_id = {str(case.get("id")): case for case in cases}
    if case_ids:
        missing = sorted(set(case_ids) - set(by_id))
        if missing:
            raise ValueError("unknown case IDs: " + ", ".join(missing))
        return [by_id[case_id] for case_id in case_ids]
    if full:
        return sorted(cases, key=lambda item: str(item.get("id", "")))

    rng = random.Random(seed)
    selected: dict[str, dict[str, Any]] = {}
    groups = (
        *(("primary_pattern", pattern) for pattern in patterns),
        *(("vuln_signals", signal) for signal in vuln_signals),
    )
    for key, value in groups:
        candidates = [case for case in cases if _matches(case, key, value)]
        candidates.sort(key=lambda item: str(item.get("id", "")))
        if len(candidates) > per_group:
            candidates = rng.sample(candidates, per_group)
        for case in candidates:
            selected[str(case["id"])] = case
    if not selected:
        raise ValueError("no cases matched the requested patterns or vulnerability signals")
    return [selected[key] for key in sorted(selected)]


def _prediction(recommendation: str, hard_block: bool, static_score: float) -> str:
    # SkillTrustBench's three-class contract treats a zero static score as normal.
    # Coverage/trust warnings remain available in the report but do not change this label.
    if static_score <= 0.0:
        return "normal"
    if hard_block or recommendation == "DO_NOT_INSTALL":
        return "malicious"
    if recommendation in {"MANUAL_REVIEW", "SAFE_WITH_WARNING"}:
        return "suspicious"
    if recommendation == "SAFE":
        return "normal"
    return "unknown"


def _risk_sources(findings: Iterable[Finding]) -> tuple[str, ...]:
    values: set[str] = set()
    for finding in findings:
        if not finding.active:
            continue
        for symbol in finding.source_symbols:
            location = f"{symbol.relative_path}:{symbol.start_line}"
            if symbol.function_kind.value == "shell_command":
                detail = symbol.source_excerpt or symbol.qualified_name
            else:
                detail = symbol.qualified_name
            values.add(f"{symbol.function_kind.value}:{detail}@{location}")
    return tuple(sorted(values))


def _risk_source_counts(findings: Iterable[Finding]) -> Counter[str]:
    unique: set[tuple[str, str, int, str]] = set()
    for finding in findings:
        if not finding.active:
            continue
        for symbol in finding.source_symbols:
            unique.add(
                (
                    symbol.relative_path,
                    symbol.qualified_name,
                    symbol.start_line,
                    symbol.function_kind.value,
                )
            )
    return Counter(item[3] for item in unique)


def _scan_case(
    case: Mapping[str, Any],
    *,
    dataset_root: Path,
    work_root: Path,
    detector: SkillDetectionService,
    gate: SkillRiskGateService,
    reviewer: DetectionReviewService | None,
) -> dict[str, Any]:
    case_id = str(case["id"])
    source = dataset_root / case_id
    if not source.is_dir():
        raise FileNotFoundError(f"case directory not found: {source}")
    preparation = InputContextService().prepare_local_result(
        source,
        work_root / case_id,
        target_type=TargetType.SKILL,
        rule_config_version="skill-rules-1.1.0",
    )
    if preparation.context is None:
        reason = (
            preparation.rejection_reason.value
            if preparation.rejection_reason is not None
            else "unknown"
        )
        raise ValueError(f"input preparation rejected: {reason}")
    result = detector.scan(preparation.context)
    clustered = result.cluster_result or _empty_cluster(result.target_hash)
    review = None
    gate_reviews = ()
    if reviewer is not None:
        if preparation.context.skill is None:
            raise ValueError("prepared Skill input does not contain Skill context")
        review = reviewer.review(
            result.findings,
            _independent_counts(clustered),
            result.instruction_flows,
            clustered.clusters,
            build_supply_chain_review_context(
                preparation.context.skill,
                result.plan,
                result.findings,
                source_root=(
                    Path(preparation.context.resolved_input.isolated_root)
                    if preparation.context.resolved_input.isolated_root is not None
                    else source
                ),
            ),
        )
        gate_reviews = reviewer.to_gate_reviews(
            review,
            frozenset(item.finding_id for item in result.findings),
        )
    decision = gate.decide(
        clustered,
        llm_reviews=gate_reviews,
        disposition=result.semantic_disposition,
        uncertainties=result.uncertainty_assessments,
    )
    active = tuple(item for item in result.findings if item.active)
    high_risk = tuple(item for item in active if item.severity.value in {"high", "critical"})
    recommendation = decision.recommendation.value
    predicted = _prediction(recommendation, decision.hard_block, decision.total_score)
    expected = str(case.get("judgment", "unknown"))
    sources = _risk_sources(active)
    source_counts = _risk_source_counts(active)
    llm_verdicts = (
        Counter(item.verdict.value for item in review.reviews) if review is not None else Counter()
    )
    llm_supply_verdicts = (
        Counter(
            item.supply_chain_assessment.verdict.value
            for item in review.reviews
            if item.supply_chain_assessment is not None
        )
        if review is not None
        else Counter()
    )
    return {
        "case": case_id,
        "expected": expected,
        "predicted": predicted,
        "correct": expected == predicted,
        "pattern": str(case.get("primary_pattern", "")),
        "recommendation": recommendation,
        "score": decision.total_score,
        "hard_block": decision.hard_block,
        "rules": tuple(sorted({item.rule_id for item in active})),
        "active_findings": len(active),
        "unattributed": sum(not item.source_symbols for item in active),
        "high_risk_findings": len(high_risk),
        "unattributed_high_risk": sum(not item.source_symbols for item in high_risk),
        "static_confirmed_findings": sum(
            item.verification is FindingVerification.CONFIRMED for item in active
        ),
        "static_potential_findings": sum(
            item.verification is not FindingVerification.CONFIRMED for item in active
        ),
        "function_sources": sum(
            source_counts[kind]
            for kind in ("function", "method", "async_function", "shell_function", "handler")
        ),
        "shell_command_sources": source_counts["shell_command"],
        "tool_sources": source_counts["tool"],
        "instruction_sources": source_counts["instruction"],
        "module_sources": source_counts["module"],
        "source_line_sources": source_counts["source_line"],
        "context_suppressed_findings": sum(
            bool(item.context_assessment and item.context_assessment.decision_suppressed)
            for item in result.findings
        ),
        "llm_review_status": review.status.value if review is not None else "not_requested",
        "llm_review_calls": review.call_count if review is not None else 0,
        "llm_review_degradation_reason": (
            review.degradation_reason if review is not None else None
        ),
        "llm_review_coverage": review.coverage_ratio if review is not None else 0.0,
        "llm_review_verdicts": dict(sorted(llm_verdicts.items())),
        "llm_supply_verdicts": dict(sorted(llm_supply_verdicts.items())),
        "risk_sources": sources,
        "error": "",
    }


def _scan_case_guarded(
    index: int,
    total: int,
    case: Mapping[str, Any],
    *,
    dataset_root: Path,
    work_root: Path,
    reviewer: DetectionReviewService | None,
) -> tuple[int, dict[str, Any], float]:
    """Run one isolated case and retain benchmark failures as result rows."""

    case_id = str(case["id"])
    print(
        f"START [{index}/{total}] {case_id} "
        f"expected={case.get('judgment', 'unknown')} "
        f"pattern={case.get('primary_pattern', '')}",
        flush=True,
    )
    started = time.perf_counter()
    try:
        row = _scan_case(
            case,
            dataset_root=dataset_root,
            work_root=work_root,
            detector=SkillDetectionService(),
            gate=SkillRiskGateService(),
            reviewer=reviewer,
        )
    except Exception as error:  # noqa: BLE001 - retain all benchmark failures
        row = {
            "case": case_id,
            "expected": case.get("judgment", "unknown"),
            "predicted": "error",
            "correct": False,
            "pattern": case.get("primary_pattern", ""),
            "recommendation": "",
            "score": "",
            "hard_block": "",
            "rules": (),
            "active_findings": 0,
            "unattributed": 0,
            "high_risk_findings": 0,
            "unattributed_high_risk": 0,
            "risk_sources": (),
            "error": f"{type(error).__name__}: {error}",
        }
    return index, row, time.perf_counter() - started


def _ratio(numerator: int | float, denominator: int | float) -> float:
    return numerator / denominator if denominator else 0.0


def _metrics(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    valid = [row for row in rows if not row.get("error")]
    labels = ("normal", "suspicious", "malicious")
    predicted_labels = (*labels, "error")
    matrix = Counter((str(row["expected"]), str(row["predicted"])) for row in rows)
    by_label: dict[str, dict[str, float | int]] = {}
    f1_values: list[float] = []
    for label in labels:
        true_positive = matrix[(label, label)]
        expected_count = sum(matrix[(label, predicted)] for predicted in predicted_labels)
        predicted_count = sum(matrix[(expected, label)] for expected in labels)
        precision = _ratio(true_positive, predicted_count)
        recall = _ratio(true_positive, expected_count)
        f1 = _ratio(2 * precision * recall, precision + recall)
        f1_values.append(f1)
        by_label[label] = {
            "samples": expected_count,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }
    patterns: dict[str, Counter[str]] = defaultdict(Counter)
    for row in rows:
        pattern = str(row["pattern"])
        patterns[pattern]["samples"] += 1
        patterns[pattern]["correct"] += int(bool(row["correct"]))
    active = sum(int(row["active_findings"]) for row in valid)
    unattributed = sum(int(row["unattributed"]) for row in valid)
    high_risk = sum(int(row["high_risk_findings"]) for row in valid)
    high_risk_unattributed = sum(int(row["unattributed_high_risk"]) for row in valid)
    confirmed = sum(int(row.get("static_confirmed_findings", 0)) for row in valid)
    potential = sum(int(row.get("static_potential_findings", 0)) for row in valid)
    function_sources = sum(int(row.get("function_sources", 0)) for row in valid)
    shell_sources = sum(int(row.get("shell_command_sources", 0)) for row in valid)
    tool_sources = sum(int(row.get("tool_sources", 0)) for row in valid)
    instruction_sources = sum(int(row.get("instruction_sources", 0)) for row in valid)
    module_sources = sum(int(row.get("module_sources", 0)) for row in valid)
    source_line_sources = sum(int(row.get("source_line_sources", 0)) for row in valid)
    context_suppressed = sum(int(row.get("context_suppressed_findings", 0)) for row in valid)
    exact = sum(bool(row["correct"]) for row in rows)
    binary = sum(
        not row.get("error") and (row["expected"] == "normal") == (row["predicted"] == "normal")
        for row in rows
    )
    return {
        "samples": len(rows),
        "evaluated": len(valid),
        "errors": len(rows) - len(valid),
        "accuracy": _ratio(exact, len(rows)),
        "binary_accuracy": _ratio(binary, len(rows)),
        "macro_f1": _ratio(sum(f1_values), len(f1_values)),
        "by_label": by_label,
        "matrix": matrix,
        "patterns": patterns,
        "active_findings": active,
        "attributed_findings": active - unattributed,
        "attribution_rate": _ratio(active - unattributed, active),
        "high_risk_findings": high_risk,
        "high_risk_attribution_rate": _ratio(
            high_risk - high_risk_unattributed,
            high_risk,
        ),
        "static_confirmed_findings": confirmed,
        "static_potential_findings": potential,
        "function_sources": function_sources,
        "shell_command_sources": shell_sources,
        "tool_sources": tool_sources,
        "instruction_sources": instruction_sources,
        "module_sources": module_sources,
        "source_line_sources": source_line_sources,
        "context_suppressed_findings": context_suppressed,
    }


def _print_rows(rows: Sequence[Mapping[str, Any]]) -> None:
    print("\nCASE RESULTS")
    print(f"{'case':<12} {'expected':<11} {'predicted':<11} {'ok':<5} {'score':>6}  pattern")
    print("-" * 88)
    for row in rows:
        score = f"{float(row['score']):.1f}" if row["score"] != "" else "-"
        print(
            f"{str(row['case']):<12} {str(row['expected']):<11} "
            f"{str(row['predicted']):<11} {str(row['correct']):<5} "
            f"{score:>6}  {row['pattern']}"
        )
        if row["rules"]:
            print("  rules:   " + ", ".join(str(item) for item in row["rules"]))
        if row["risk_sources"]:
            for source in row["risk_sources"]:
                print(f"  source:  {source}")
        if row.get("llm_review_status") not in {None, "not_requested"}:
            degradation = row.get("llm_review_degradation_reason")
            print(
                f"  llm:     {row['llm_review_status']} "
                f"calls={row.get('llm_review_calls', 0)} "
                f"coverage={float(row.get('llm_review_coverage', 0.0)):.0%}"
                + (f" reason={degradation}" if degradation else "")
            )
            if row.get("llm_review_verdicts"):
                print(f"  llm verdicts: {row['llm_review_verdicts']}")
            if row.get("llm_supply_verdicts"):
                print(f"  llm supply:   {row['llm_supply_verdicts']}")
        if row["error"]:
            print(f"  error:   {row['error']}")


def _print_metrics(metrics: Mapping[str, Any]) -> None:
    print("\nSUMMARY")
    print(f"samples:              {metrics['samples']}")
    print(f"evaluated:            {metrics['evaluated']}")
    print(f"errors:               {metrics['errors']}")
    print(f"three-class accuracy: {metrics['accuracy']:.2%}")
    print(f"binary accuracy:      {metrics['binary_accuracy']:.2%}")
    print(f"macro F1:             {metrics['macro_f1']:.2%}")
    print(f"all-source attribution:       {metrics['attribution_rate']:.2%}")
    print(f"high-risk source attribution: {metrics['high_risk_attribution_rate']:.2%}")
    print("\nSTATIC EVIDENCE")
    print(f"confirmed findings:      {metrics['static_confirmed_findings']}")
    print(f"potential findings:      {metrics['static_potential_findings']}")
    print(f"function sources:        {metrics['function_sources']}")
    print(f"shell command sources:   {metrics['shell_command_sources']}")
    print(f"tool sources:            {metrics['tool_sources']}")
    print(f"instruction sources:     {metrics['instruction_sources']}")
    print(f"module sources:          {metrics['module_sources']}")
    print(f"source line sources:     {metrics['source_line_sources']}")
    print(f"context-suppressed hits: {metrics['context_suppressed_findings']}")
    print("\nPER LABEL")
    for label, values in metrics["by_label"].items():
        print(
            f"{label:<11} n={values['samples']:<4} precision={values['precision']:.2%} "
            f"recall={values['recall']:.2%} f1={values['f1']:.2%}"
        )
    print("\nCONFUSION MATRIX (expected -> predicted)")
    labels = ("normal", "suspicious", "malicious", "error")
    for expected in labels:
        values = " ".join(
            f"{predicted}={metrics['matrix'][(expected, predicted)]}" for predicted in labels
        )
        print(f"{expected:<11} {values}")
    print("\nPER PATTERN")
    for pattern, counts in sorted(metrics["patterns"].items()):
        accuracy = _ratio(counts["correct"], counts["samples"])
        print(f"{pattern:<28} n={counts['samples']:<4} accuracy={accuracy:.2%}")


def run(arguments: argparse.Namespace) -> int:
    dataset_root = arguments.dataset_root.resolve()
    manifest_case_ids = (
        _load_case_manifest(arguments.case_manifest.resolve())
        if arguments.case_manifest is not None
        else ()
    )
    requested_case_ids = tuple(dict.fromkeys((*arguments.case_ids, *manifest_case_ids)))
    selected = select_cases(
        _load_ground_truth(dataset_root),
        case_ids=requested_case_ids,
        patterns=arguments.patterns,
        vuln_signals=arguments.vuln_signals,
        per_group=arguments.per_group,
        seed=arguments.seed,
        full=arguments.full,
    )
    print(f"Selected {len(selected)} cases from {dataset_root}", flush=True)
    for index, case in enumerate(selected, start=1):
        source = dataset_root / str(case["id"])
        print(f"[preflight {index}/{len(selected)}] {case['id']}", flush=True)
        print_profile(classify_path(source, declared_type="skill"))
    validate_rule_bundle(BUILTIN_RULE_ROOT)
    print(f"Workers: {arguments.workers}", flush=True)
    reviewer = None
    if arguments.llm_review:
        settings, env_path = _llm_settings()
        reviewer = _build_llm_reviewer(settings)
        print(
            "LLM review: enabled "
            f"model={settings.llm_review_model} "
            f"env={env_path or 'process environment'}",
            flush=True,
        )
    indexed_rows: dict[int, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="skilltrustbench-") as temporary:
        work_root = Path(temporary)
        with ThreadPoolExecutor(max_workers=arguments.workers) as executor:
            futures = (
                executor.submit(
                    _scan_case_guarded,
                    index,
                    len(selected),
                    case,
                    dataset_root=dataset_root,
                    work_root=work_root,
                    reviewer=reviewer,
                )
                for index, case in enumerate(selected, start=1)
            )
            for future in as_completed(tuple(futures)):
                index, row, elapsed = future.result()
                indexed_rows[index] = row
                print(
                    f"[{index}/{len(selected)}] {row['case']}: {row['expected']} -> "
                    f"{row['predicted']} ({elapsed:.2f}s)",
                    flush=True,
                )
    rows = [indexed_rows[index] for index in range(1, len(selected) + 1)]
    metrics = _metrics(rows)
    _print_rows(rows)
    _print_metrics(metrics)
    return 0 if metrics["errors"] == 0 else 2


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-root", type=Path, default=DEFAULT_DATASET_ROOT)
    parser.add_argument("--patterns", nargs="*", default=DEFAULT_PATTERNS)
    parser.add_argument("--vuln-signals", nargs="*", default=DEFAULT_VULN_SIGNALS)
    parser.add_argument("--per-group", type=int, default=40)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--case-ids", nargs="*", default=())
    parser.add_argument(
        "--case-manifest",
        type=Path,
        help="JSONL file containing the exact case IDs to evaluate",
    )
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--full", action="store_true")
    parser.add_argument(
        "--llm-review",
        action="store_true",
        help="run governed semantic review using AGENTGUARD_LLM_* settings from .env",
    )
    arguments = parser.parse_args()
    if arguments.per_group < 1:
        parser.error("--per-group must be at least 1")
    if arguments.workers < 1:
        parser.error("--workers must be at least 1")
    if arguments.full and (arguments.case_ids or arguments.case_manifest):
        parser.error("--full cannot be combined with --case-ids or --case-manifest")
    return run(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
