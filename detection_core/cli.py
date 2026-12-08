"""Minimal CLI for the extracted detection core."""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Mapping
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from loguru import logger

from agentshield.agentguard.config import Settings
from agentshield.agentguard.security_pipeline.common.enums import DetectionMode, TargetType
from agentshield.agentguard.security_pipeline.dynamic_runtime.cli import main as dynamic_worker_main
from agentshield.agentguard.security_pipeline.evidence.models import ClusterResult, EvidenceGraph
from agentshield.agentguard.security_pipeline.input_context import InputContextService
from agentshield.agentguard.security_pipeline.mcp.risk_gate import McpRiskGateService
from agentshield.agentguard.security_pipeline.mcp.source_detection.repository import (
    McpRepositoryScanReport,
    repository_decision,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.service import McpSourceDetectionService
from agentshield.agentguard.security_pipeline.platform.llm.base import HttpJsonLlmProvider
from agentshield.agentguard.security_pipeline.platform.llm.review.mcp_supply_context import (
    build_mcp_server_review_input,
    build_mcp_supply_chain_review_context,
)
from agentshield.agentguard.security_pipeline.platform.llm.review.service import DetectionReviewService
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT, validate_rule_bundle
from agentshield.agentguard.security_pipeline.skill.detection.service import SkillDetectionService
from agentshield.agentguard.security_pipeline.skill.risk_gate import SkillRiskGateService


def _prepare_rules() -> None:
    os.environ.setdefault("AGENTGUARD_RULES_ROOT", str(BUILTIN_RULE_ROOT))
    validate_rule_bundle(BUILTIN_RULE_ROOT)


def _empty_cluster(target_hash: str) -> ClusterResult:
    return ClusterResult(
        target_hash=target_hash,
        active_findings=(),
        clusters=(),
        attack_paths=(),
        evidence_graph=EvidenceGraph(target_hash=target_hash, nodes=(), edges=()),
        algorithm_version="1.2.0",
    )


def _llm_reviewer() -> DetectionReviewService:
    env_path = next(
        (
            candidate
            for candidate in (Path.cwd().parent / ".env", Path.cwd() / ".env")
            if candidate.is_file()
        ),
        None,
    )
    settings = Settings(_env_file=env_path) if env_path is not None else Settings()
    if settings.llm_provider != "openai-compatible":
        raise ValueError(f"unsupported AGENTGUARD_LLM_PROVIDER: {settings.llm_provider}")
    if not settings.llm_review_enabled:
        raise ValueError("AGENTGUARD_LLM_REVIEW_ENABLED must be true")
    if not settings.llm_data_egress_allowed:
        raise ValueError("AGENTGUARD_LLM_DATA_EGRESS_ALLOWED must be true")
    if not settings.llm_base_url or not settings.llm_api_key or not settings.llm_review_model:
        raise ValueError("LLM base URL, API key, and review model are required")
    return DetectionReviewService(
        enabled=True,
        data_egress_allowed=True,
        model=settings.llm_review_model,
        provider=HttpJsonLlmProvider(settings.llm_base_url, settings.llm_api_key),
        timeout_seconds=settings.llm_review_timeout_seconds,
        max_findings_per_batch=settings.llm_review_max_findings_per_batch,
        max_prompt_tokens=settings.llm_review_max_prompt_tokens,
    )


def _independent_counts(clustered: ClusterResult) -> dict[str, int]:
    return {
        finding_id: cluster.independent_engine_count
        for cluster in clustered.clusters
        for finding_id in cluster.member_finding_ids
    }


def _llm_progress(event: str, details: Mapping[str, object]) -> None:
    rendered = " ".join(f"{key}={value}" for key, value in details.items())
    logger.info("MCP LLM progress event={} {}", event, rendered)


def _mcp_compact_payload(result: McpRepositoryScanReport) -> dict[str, Any]:
    """Serialize canonical aggregate evidence once and server-level references only."""

    payload = result.model_dump(mode="json")
    compact_servers: list[dict[str, Any]] = []
    for server_result in result.server_results:
        scan = server_result.scan
        decision = server_result.decision
        compact_servers.append(
            {
                "server_id": server_result.server_id,
                "target_hash": server_result.target_hash,
                "status": server_result.status.value,
                "detection_mode": server_result.detection_mode.value,
                "projected_from_repository": server_result.projected_from_repository,
                "analysis_incomplete": server_result.analysis_incomplete,
                "error_type": server_result.error_type,
                "deployment_ref": (
                    "manifest.deployment_units[server_id="
                    f"{server_result.server_id}]"
                ),
                "scan_summary": (
                    {
                        "target_hash": scan.target_hash,
                        "aggregate_evidence_ref": "aggregate_scan",
                        "finding_ids": [item.finding_id for item in scan.findings],
                        "formal_finding_ids": [
                            item.finding_id for item in scan.formal_findings
                        ],
                        "candidate_finding_ids": [
                            item.finding_id for item in scan.candidate_findings
                        ],
                        "attention_finding_ids": [
                            item.finding_id for item in scan.attention_findings
                        ],
                        "dynamic_candidate_ids": [
                            item.candidate_id for item in scan.dynamic_candidates
                        ],
                        "instruction_flow_ids": [
                            item.flow_id for item in scan.instruction_flows
                        ],
                        "cluster_ids": (
                            [item.cluster_id for item in scan.cluster_result.clusters]
                            if scan.cluster_result is not None
                            else []
                        ),
                    }
                    if scan is not None
                    else None
                ),
                "decision_summary": (
                    {
                        "decision_id": decision.decision_id,
                        "target_hash": decision.target_hash,
                        "total_score": decision.total_score,
                        "hard_block": decision.hard_block,
                        "hard_block_reason_codes": [
                            item.code.value for item in decision.hard_block_reasons
                        ],
                        "recommendation": decision.recommendation.value,
                        "calculation_trace": list(decision.calculation_trace),
                    }
                    if decision is not None
                    else None
                ),
            }
        )
    payload["serialization_profile"] = "mcp-cli-compact-1.0"
    payload["canonical_evidence_location"] = "aggregate_scan"
    payload["server_results"] = compact_servers
    decision_payload = payload.pop("decision", None)
    if decision_payload is not None:
        payload["gate_decision"] = decision_payload
    return payload


def _scan(
    target: Path,
    target_type: TargetType,
    mode: DetectionMode,
    *,
    use_llm: bool = False,
    full_output: bool = False,
) -> int:
    logger.info(
        "scan started target_type={} mode={} target={}",
        target_type.value,
        mode.value,
        target,
    )
    _prepare_rules()
    logger.info("rule bundle validated")
    source = target.resolve()
    if not source.exists():
        raise FileNotFoundError(source)
    with TemporaryDirectory(prefix="agentguard-core-") as temporary:
        logger.info("preparing and validating source artifact")
        preparation = InputContextService().prepare_local_result(
            source,
            Path(temporary),
            target_type=target_type,
            rule_config_version=(
                "skill-rules-1.1.0"
                if target_type is TargetType.SKILL
                else "mcp-source-rules-1.7.0"
            ),
        )
        if preparation.context is None:
            logger.warning("source preparation failed status={}", preparation.status.value)
            payload = preparation.model_dump(mode="json")
            payload["detection_mode"] = mode.value
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 2
        context = preparation.context
        inventory_file_count = (
            len(context.inventory.files) if context.inventory is not None else 0
        )
        logger.info(
            "source artifact ready files={} target_hash={}",
            inventory_file_count,
            context.resolved_input.target_hash,
        )
        result: Any
        llm_review: Any = None
        if target_type is TargetType.SKILL:
            logger.info("static Skill detection started")
            result = SkillDetectionService().scan(context)
            logger.info("static Skill detection completed findings={}", len(result.findings))
        else:
            logger.info("static MCP repository detection started")
            result = McpSourceDetectionService().scan_repository(
                context,
                detection_mode=mode,
            )
            if not isinstance(result, McpRepositoryScanReport):
                raise TypeError("MCP repository scan returned an invalid report")
            scan = result.aggregate_scan
            logger.info(
                "static MCP repository detection completed "
                "servers={} findings={} formal={} candidate={} incomplete={}",
                len(result.server_results),
                len(scan.findings),
                len(scan.formal_findings),
                len(scan.candidate_findings),
                result.analysis_incomplete,
            )
            if use_llm:
                if mode is DetectionMode.CLASSIFICATION_ONLY:
                    raise ValueError("--llm requires advisory_gate or enforced_gate mode")
                clustered = scan.cluster_result or _empty_cluster(scan.target_hash)
                reviewer = _llm_reviewer()
                server_review_inputs = {}
                for server_result in result.server_results:
                    server_scan = server_result.scan
                    if server_scan is None or server_scan.formal_findings:
                        continue
                    review_input = build_mcp_server_review_input(
                        server_scan.plan,
                        server_scan.findings,
                    )
                    if review_input is not None:
                        server_review_inputs[server_result.server_id] = review_input
                logger.info("MCP LLM review started model={}", reviewer.model)
                llm_review = reviewer.review(
                    scan.findings,
                    _independent_counts(clustered),
                    scan.instruction_flows,
                    clustered.clusters,
                    build_mcp_supply_chain_review_context(scan.plan, scan.findings),
                    include_candidate_findings=True,
                    progress_callback=_llm_progress,
                    review_domain="mcp",
                    additional_inputs=tuple(server_review_inputs.values()),
                )
                logger.info(
                    "MCP LLM review completed status={} calls={} coverage={:.1%}",
                    llm_review.status.value,
                    llm_review.call_count,
                    llm_review.coverage_ratio,
                )
                logger.info("MCP Gate redecision started")
                aggregate_candidate_ids = frozenset(
                    item.finding_id for item in scan.candidate_findings
                )
                aggregate_semantic_reasons = (
                    reviewer.mcp_semantic_escalation_reason_codes(
                        llm_review,
                        aggregate_candidate_ids,
                        include_package_intent=True,
                        server_intent_ids=frozenset(
                            item.finding_id for item in server_review_inputs.values()
                        ),
                    )
                )
                revised_decision = McpRiskGateService().decide(
                    clustered,
                    llm_reviews=reviewer.to_gate_reviews(
                        llm_review,
                        frozenset(item.finding_id for item in scan.formal_findings),
                    ),
                    analysis_incomplete=result.analysis_incomplete,
                    semantic_review_reason_codes=aggregate_semantic_reasons,
                )
                revised_servers = []
                for server_result in result.server_results:
                    server_scan = server_result.scan
                    if server_scan is None or server_result.decision is None:
                        revised_servers.append(server_result)
                        continue
                    server_clustered = server_scan.cluster_result or _empty_cluster(
                        server_scan.target_hash
                    )
                    server_formal_ids = frozenset(
                        item.finding_id for item in server_scan.formal_findings
                    )
                    server_candidate_ids = frozenset(
                        item.finding_id for item in server_scan.candidate_findings
                    )
                    server_semantic_reasons = (
                        reviewer.mcp_semantic_escalation_reason_codes(
                            llm_review,
                            server_candidate_ids,
                            include_package_intent=False,
                            server_intent_ids=frozenset(
                                (
                                    server_review_inputs[server_result.server_id].finding_id,
                                )
                                if server_result.server_id in server_review_inputs
                                else ()
                            ),
                        )
                    )
                    server_decision = McpRiskGateService().decide(
                        server_clustered,
                        llm_reviews=reviewer.to_gate_reviews(
                            llm_review,
                            server_formal_ids,
                        ),
                        analysis_incomplete=server_result.analysis_incomplete,
                        semantic_review_reason_codes=server_semantic_reasons,
                    )
                    revised_servers.append(
                        server_result.model_copy(update={"decision": server_decision})
                    )
                revised_server_results = tuple(revised_servers)
                result = result.model_copy(
                    update={
                        "server_results": revised_server_results,
                        "aggregate_decision": revised_decision,
                        "decision": repository_decision(
                            scan.target_hash,
                            revised_server_results,
                            result.cross_server_risks,
                            scan_result_id=result.scan_result_id,
                            canonical_decision=revised_decision,
                            analysis_incomplete=result.analysis_incomplete,
                            semantic_review_reason_codes=aggregate_semantic_reasons,
                        ),
                    }
                )
                logger.info(
                    "MCP Gate redecision completed recommendation={} score={:.2f} "
                    "semantic_review_reasons={}",
                    revised_decision.recommendation.value,
                    revised_decision.total_score,
                    len(aggregate_semantic_reasons),
                )
        logger.info("serializing final scan result")
        payload = (
            _mcp_compact_payload(result)
            if target_type is TargetType.MCP_SOURCE
            and isinstance(result, McpRepositoryScanReport)
            and not full_output
            else result.model_dump(mode="json")
        )
        if llm_review is not None:
            payload["llm_detection_review"] = llm_review.model_dump(mode="json")
        payload["detection_mode"] = mode.value
        blocked = False
        if mode is not DetectionMode.CLASSIFICATION_ONLY:
            if target_type is TargetType.SKILL:
                clustered = result.cluster_result or _empty_cluster(result.target_hash)
                skill_decision = SkillRiskGateService().decide(
                    clustered,
                    disposition=result.semantic_disposition,
                    uncertainties=result.uncertainty_assessments,
                )
                blocked = (
                    skill_decision.hard_block
                    or skill_decision.recommendation.value == "DO_NOT_INSTALL"
                )
                payload["gate_decision"] = skill_decision.model_dump(mode="json")
            else:
                mcp_decision = result.decision
                if mcp_decision is None:
                    raise RuntimeError("MCP repository scan did not produce a Gate decision")
                blocked = (
                    mcp_decision.hard_block
                    or mcp_decision.recommendation.value == "BLOCK_CONNECTION"
                )
                if "gate_decision" not in payload:
                    payload["gate_decision"] = mcp_decision.model_dump(mode="json")
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        logger.info("scan completed")
    return 1 if mode is DetectionMode.ENFORCED_GATE and blocked else 0


def _verify() -> int:
    _prepare_rules()
    payload = {
        "rules_root": str(BUILTIN_RULE_ROOT),
        "skill_static": "available",
        "skill_dynamic": "available",
        "mcp_static": "available",
        "mcp_dynamic": "available",
    }
    print(json.dumps(payload, indent=2))
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentguard-core")
    commands = parser.add_subparsers(dest="command", required=True)
    skill = commands.add_parser("scan-skill", help="scan a Skill source or archive")
    skill.add_argument("target", type=Path)
    skill.add_argument(
        "--mode",
        type=DetectionMode,
        choices=tuple(DetectionMode),
        default=DetectionMode.CLASSIFICATION_ONLY,
    )
    mcp = commands.add_parser("scan-mcp", help="scan an MCP source or archive")
    mcp.add_argument("target", type=Path)
    mcp.add_argument(
        "--mode",
        type=DetectionMode,
        choices=tuple(DetectionMode),
        default=DetectionMode.CLASSIFICATION_ONLY,
    )
    mcp.add_argument(
        "--full-output",
        action="store_true",
        help="include repeated per-server evidence instead of compact aggregate references",
    )
    mcp.add_argument(
        "--llm",
        action="store_true",
        help="run governed MCP semantic review using AGENTGUARD_LLM_* from packages/.env",
    )
    worker = commands.add_parser("dynamic-worker", help="run the shared dynamic worker")
    worker.add_argument("--once", action="store_true", help="claim at most one job and exit")
    worker.add_argument(
        "--poll-seconds",
        type=float,
        default=1.0,
        help="queue polling interval when running continuously",
    )
    worker.add_argument("--stop-file", type=Path)
    commands.add_parser("verify", help="verify the extracted core and rule bundle")
    return parser


def main() -> int:
    arguments = _parser().parse_args()
    if arguments.command == "scan-skill":
        return _scan(arguments.target, TargetType.SKILL, arguments.mode)
    if arguments.command == "scan-mcp":
        return _scan(
            arguments.target,
            TargetType.MCP_SOURCE,
            arguments.mode,
            use_llm=arguments.llm,
            full_output=arguments.full_output,
        )
    if arguments.command == "dynamic-worker":
        _prepare_rules()
        worker_arguments = ["--poll-seconds", str(arguments.poll_seconds)]
        if arguments.stop_file is not None:
            worker_arguments.extend(("--stop-file", str(arguments.stop_file)))
        if arguments.once:
            worker_arguments.append("--once")
        return dynamic_worker_main(worker_arguments)
    return _verify()


if __name__ == "__main__":
    raise SystemExit(main())
