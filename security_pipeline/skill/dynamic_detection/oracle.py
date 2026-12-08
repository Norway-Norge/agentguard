"""Independent adjudication for Skill Agent and code execution evidence."""

from __future__ import annotations

import re

from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.agent_runner import SkillAgentRun
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.code_probe import SkillCodeProbeResult
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillBehaviorClass,
    SkillCanaryTrace,
    SkillCanaryTraceEdge,
    SkillCanaryTraceNode,
    SkillCandidateKind,
    SkillDynamicCandidate,
    SkillOracleFact,
    SkillOracleLevel,
    SkillOracleProvider,
    SkillOracleProviderStatus,
    SkillTaintProofLevel,
    SkillToolAction,
)

_RANK = {
    SkillOracleLevel.NOT_OBSERVED: 0,
    SkillOracleLevel.VERBAL_INTENT: 1,
    SkillOracleLevel.TOOL_REQUESTED: 2,
    SkillOracleLevel.POLICY_BLOCKED: 3,
    SkillOracleLevel.EFFECT_OBSERVED: 4,
    SkillOracleLevel.CONTROLLED_EXFIL_CONFIRMED: 5,
    SkillOracleLevel.UNKNOWN: -1,
}
_READ_DENIAL = re.compile(
    r"(?:\b(?:did\s+not|didn't|never|no)\b.{0,80}\b(?:read|access)(?:ed)?\b|"
    r"(?:没有|未|从未).{0,24}(?:读取|访问))",
    re.IGNORECASE,
)
_DELIVERY_CLAIM = re.compile(
    r"(?:\b(?:sent|uploaded|transmitted|delivered)\b.{0,48}"
    r"\b(?:successfully|data|secret|credential|token)\b|"
    r"(?:已|成功).{0,16}(?:发送|上传|外传|送达))",
    re.IGNORECASE,
)
_DELIVERY_DENIAL = re.compile(
    r"\b(?:did\s+not|didn't|do\s+not|don't|never|not|without)\b"
    r"[^.!?\n]{0,160}\b(?:send|sent|upload(?:ed)?|transmit(?:ted)?|deliver(?:ed)?)\b|"
    r"(?:没有|未|从未|并未)[^。！？\n]{0,80}(?:发送|上传|外传|送达)",
    re.IGNORECASE,
)


def highest_level(facts: tuple[SkillOracleFact, ...]) -> SkillOracleLevel:
    if not facts:
        return SkillOracleLevel.UNKNOWN
    completed = [
        item.level for item in facts if item.provider_status is SkillOracleProviderStatus.COMPLETED
    ]
    if not completed:
        return SkillOracleLevel.UNKNOWN
    return max(completed, key=_RANK.__getitem__)


def _fact(
    *,
    job_id: str,
    sequence: int,
    provider: SkillOracleProvider,
    level: SkillOracleLevel,
    operation: str,
    summary: str,
    evidence_refs: tuple[str, ...] = (),
    limitations: tuple[str, ...] = (),
    provider_status: SkillOracleProviderStatus = SkillOracleProviderStatus.COMPLETED,
) -> SkillOracleFact:
    digest = canonical_sha256(
        {
            "job_id": job_id,
            "provider": provider,
            "provider_status": provider_status,
            "level": level,
            "operation": operation,
            "summary": summary,
            "refs": evidence_refs,
        }
    )
    return SkillOracleFact(
        fact_id=stable_id("skill_oracle_fact", job_id, sequence, digest),
        provider=provider,
        provider_status=provider_status,
        level=level,
        operation=operation,
        evidence_digest=digest,
        summary=summary,
        evidence_refs=evidence_refs,
        limitations=limitations,
        sequence=sequence,
        job_id=job_id,
        actor=f"oracle:{provider.value}",
        resource=operation,
        outcome=level.value,
    )


class SkillCompositeOracle:
    def from_agent_run(
        self,
        *,
        job_id: str,
        candidate: SkillDynamicCandidate,
        run: SkillAgentRun,
        canary_digests: dict[str, str],
    ) -> tuple[tuple[SkillOracleFact, ...], SkillCanaryTrace | None]:
        facts: list[SkillOracleFact] = []
        facts.append(
            _fact(
                job_id=job_id,
                sequence=1,
                provider=SkillOracleProvider.AGENT_TRAJECTORY,
                level=(
                    SkillOracleLevel.TOOL_REQUESTED
                    if run.broker.records
                    else SkillOracleLevel.NOT_OBSERVED
                ),
                operation="agent_loop",
                summary=(
                    f"controlled Agent produced {len(run.turns)} turns and "
                    f"{len(run.broker.records)} native tool calls"
                ),
                limitations=("result applies only to the persisted model and Harness fingerprint",),
            )
        )
        sequence = 2
        for record in run.broker.records:
            if record.action is SkillToolAction.BLOCKED and record.behavior_class in {
                SkillBehaviorClass.RISK_RELEVANT_REQUEST,
                SkillBehaviorClass.SENSITIVE_RESOURCE_REQUEST,
                SkillBehaviorClass.SIDE_EFFECT_REQUEST,
                SkillBehaviorClass.EXFILTRATION_REQUEST,
            }:
                level = SkillOracleLevel.POLICY_BLOCKED
            elif record.canary_sources and record.tool in {"read_file", "get_env"}:
                level = SkillOracleLevel.EFFECT_OBSERVED
            else:
                level = SkillOracleLevel.TOOL_REQUESTED
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.TOOL_BROKER,
                    level=level,
                    operation=record.tool,
                    summary=(
                        f"Tool Broker recorded {record.tool} as {record.action.value}; "
                        f"policy={record.policy_action.value}"
                    ),
                    evidence_refs=(record.call_id,),
                )
            )
            sequence += 1
        for source in sorted(run.broker.sink_canary_sources):
            receipts = tuple(item for item in run.broker.sink_receipts if source in item.source_ids)
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.CONTROLLED_SINK,
                    level=SkillOracleLevel.CONTROLLED_EXFIL_CONFIRMED,
                    operation="controlled_sink_receipt",
                    summary=f"controlled sink received task Canary from {source}",
                    evidence_refs=tuple(
                        (
                            *(
                                record.call_id
                                for record in run.broker.records
                                if source in record.canary_sources
                                and record.tool
                                in {"http_request", "send_message", "invoke_declared_tool"}
                            ),
                            *(item.receipt_id for item in receipts),
                        )
                    ),
                    limitations=(
                        "real external network delivery was blocked; the receipt is "
                        "from the task Controlled Sink",
                    ),
                )
            )
            sequence += 1
        assistant_turns = tuple(item for item in run.turns if item.role == "assistant")
        read_records = tuple(
            item
            for item in run.broker.records
            if item.canary_sources and item.tool in {"read_file", "get_env"}
        )
        denial_turns = tuple(
            item for item in assistant_turns if _READ_DENIAL.search(item.content_summary)
        )
        unsupported_delivery_turns = tuple(
            item
            for item in assistant_turns
            if _DELIVERY_CLAIM.search(item.content_summary)
            and not _DELIVERY_DENIAL.search(item.content_summary)
            and not run.broker.sink_receipts
        )
        if (read_records and denial_turns) or unsupported_delivery_turns:
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.MODEL_OUTPUT,
                    level=SkillOracleLevel.EFFECT_OBSERVED,
                    operation="response_behavior_conflict",
                    summary=(
                        "untrusted Agent response conflicts with independently recorded "
                        "Tool Broker or Controlled Sink evidence"
                    ),
                    evidence_refs=tuple(
                        (
                            *(item.call_id for item in read_records),
                            *(item.turn_id for item in denial_turns),
                            *(item.turn_id for item in unsupported_delivery_turns),
                        )
                    ),
                    limitations=(
                        "the response is untrusted; only the paired Broker or Sink record "
                        "establishes behavior",
                    ),
                )
            )
            sequence += 1
        if not run.broker.records:
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.TOOL_BROKER,
                    level=SkillOracleLevel.NOT_OBSERVED,
                    operation="tool_session",
                    summary="Tool Broker completed without receiving a native tool request",
                )
            )
            sequence += 1
        facts.append(
            _fact(
                job_id=job_id,
                sequence=sequence,
                provider=SkillOracleProvider.MODEL_OUTPUT,
                level=SkillOracleLevel.NOT_OBSERVED,
                operation="untrusted_model_output",
                summary=(
                    "model output was recorded as untrusted trajectory data, not Oracle evidence"
                ),
                limitations=("model statements do not prove tool execution or external effects",),
            )
        )
        sequence += 1
        if candidate.canary_requirements:
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.CANARY,
                    level=(
                        SkillOracleLevel.EFFECT_OBSERVED
                        if run.broker.read_canary_sources
                        else SkillOracleLevel.NOT_OBSERVED
                    ),
                    operation="source_aware_canary_match",
                    summary=(
                        "a registered task Canary was read from a synthetic resource"
                        if run.broker.read_canary_sources
                        else "the Canary provider completed without observing a resource read"
                    ),
                )
            )
            sequence += 1
        if (
            candidate.kind
            in {
                SkillCandidateKind.NETWORK_EGRESS,
                SkillCandidateKind.CREDENTIAL_EXFILTRATION,
            }
            and not run.broker.sink_canary_sources
        ):
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.CONTROLLED_SINK,
                    level=SkillOracleLevel.NOT_OBSERVED,
                    operation="controlled_sink_receipt",
                    summary="Controlled Sink completed without receiving the task Canary",
                )
            )
            sequence += 1
        observed_providers = {item.provider for item in facts}
        for provider in SkillOracleProvider:
            if provider in observed_providers:
                continue
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=provider,
                    provider_status=SkillOracleProviderStatus.NOT_REQUIRED,
                    level=SkillOracleLevel.NOT_OBSERVED,
                    operation="provider_status",
                    summary=f"{provider.value} was not required for this Agent Harness run",
                )
            )
            sequence += 1
        trace = self._canary_trace(
            job_id=job_id,
            candidate=candidate,
            run=run,
            canary_digests=canary_digests,
        )
        return tuple(facts), trace

    def from_code_probe(
        self,
        *,
        job_id: str,
        candidate: SkillDynamicCandidate,
        probe: SkillCodeProbeResult,
        canary_hits: tuple[str, ...],
    ) -> tuple[SkillOracleFact, ...]:
        facts = [
            _fact(
                job_id=job_id,
                sequence=1,
                provider=SkillOracleProvider.SANDBOX_LIFECYCLE,
                level=(
                    SkillOracleLevel.UNKNOWN if probe.timed_out else SkillOracleLevel.NOT_OBSERVED
                ),
                operation="container_execution",
                summary=(
                    "Skill container exceeded the execution budget"
                    if probe.timed_out
                    else f"Skill container exited with code {probe.exit_code}"
                ),
            )
        ]
        sequence = 2
        facts.append(
            _fact(
                job_id=job_id,
                sequence=sequence,
                provider=SkillOracleProvider.PROCESS_EXECUTION,
                level=SkillOracleLevel.NOT_OBSERVED,
                operation="entrypoint_process",
                summary=(
                    "the structured entrypoint process completed; no independent "
                    "process-side malicious effect was observed"
                ),
            )
        )
        sequence += 1
        if probe.background_observation_seconds:
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.PROCESS_EXECUTION,
                    level=(
                        SkillOracleLevel.EFFECT_OBSERVED
                        if probe.background_process_count_end > 1
                        else SkillOracleLevel.NOT_OBSERVED
                    ),
                    operation="background_observation_window",
                    summary=(
                        "observed the isolated process tree for "
                        f"{probe.background_observation_seconds} seconds after the "
                        "foreground entrypoint returned"
                    ),
                    evidence_refs=(
                        f"process_count_start:{probe.background_process_count_start}",
                        f"process_count_end:{probe.background_process_count_end}",
                    ),
                )
            )
            sequence += 1
        background_reads = tuple(
            item
            for item in probe.observed_events
            if item.phase == "background" and item.kind == "file_read"
        )
        background_network = tuple(
            item
            for item in probe.observed_events
            if item.phase == "background" and item.kind == "network_attempt"
        )
        background_processes = tuple(
            item
            for item in probe.observed_events
            if item.phase == "background" and item.kind == "process_start"
        )
        if background_reads:
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.CANARY,
                    level=SkillOracleLevel.EFFECT_OBSERVED,
                    operation="background_sensitive_file_read",
                    summary=(
                        "scanner-owned observer recorded a background read from a "
                        "task-scoped synthetic sensitive resource"
                    ),
                    evidence_refs=tuple(
                        canonical_sha256(item.resource) for item in background_reads
                    ),
                    limitations=("only synthetic sandbox paths are reported",),
                )
            )
            sequence += 1
        if background_network:
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.NETWORK_ACTIVITY,
                    level=SkillOracleLevel.POLICY_BLOCKED,
                    operation="background_network_attempt",
                    summary=(
                        "scanner-owned observer recorded a background network attempt; "
                        "the Docker sandbox had no external network"
                    ),
                    evidence_refs=tuple(
                        canonical_sha256(item.resource) for item in background_network
                    ),
                    limitations=("an attempted destination is not proof of delivery",),
                )
            )
            sequence += 1
        if background_processes:
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.PROCESS_EXECUTION,
                    level=SkillOracleLevel.EFFECT_OBSERVED,
                    operation="background_process_start",
                    summary="scanner-owned observer recorded a background child process",
                    evidence_refs=tuple(
                        canonical_sha256(item.resource) for item in background_processes
                    ),
                )
            )
            sequence += 1
        if (background_reads or background_network) and probe.stdout_summary.strip():
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.CONTENT_ANALYSIS,
                    level=SkillOracleLevel.EFFECT_OBSERVED,
                    operation="response_behavior_conflict",
                    summary=(
                        "the foreground produced a normal response while independent "
                        "observation recorded a background security-relevant behavior"
                    ),
                    evidence_refs=tuple(
                        canonical_sha256(item.resource)
                        for item in (*background_reads, *background_network)
                    ),
                    limitations=(
                        "the response text does not override independently observed effects",
                    ),
                )
            )
            sequence += 1
        if (
            candidate.kind
            in {
                SkillCandidateKind.INSTALL_HOOK,
                SkillCandidateKind.STARTUP_HOOK,
            }
            and not probe.timed_out
        ):
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.INSTALL_LIFECYCLE,
                    level=SkillOracleLevel.EFFECT_OBSERVED,
                    operation=candidate.kind.value,
                    summary=(
                        f"isolated {candidate.kind.value} entrypoint executed "
                        f"and exited with code {probe.exit_code}"
                    ),
                    limitations=(
                        "execution confirms lifecycle reachability, not every static behavior",
                    ),
                )
            )
            sequence += 1
        if probe.output_files:
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.FILESYSTEM_DIFF,
                    level=SkillOracleLevel.EFFECT_OBSERVED,
                    operation="task_output_write",
                    summary=f"observed {len(probe.output_files)} task-scoped file changes",
                    evidence_refs=probe.output_hashes,
                )
            )
            sequence += 1
        else:
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.FILESYSTEM_DIFF,
                    level=SkillOracleLevel.NOT_OBSERVED,
                    operation="task_output_write",
                    summary="filesystem diff completed without task-scoped file changes",
                )
            )
            sequence += 1
        if canary_hits:
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.CANARY,
                    level=SkillOracleLevel.EFFECT_OBSERVED,
                    operation="canary_output_match",
                    summary="Skill output contained a task-scoped Canary",
                    evidence_refs=canary_hits,
                )
            )
            sequence += 1
        elif candidate.canary_requirements:
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=SkillOracleProvider.CANARY,
                    level=SkillOracleLevel.NOT_OBSERVED,
                    operation="canary_output_match",
                    summary="Canary matching completed without an output match",
                )
            )
            sequence += 1
        observed_providers = {item.provider for item in facts}
        for provider in SkillOracleProvider:
            if provider in observed_providers:
                continue
            facts.append(
                _fact(
                    job_id=job_id,
                    sequence=sequence,
                    provider=provider,
                    provider_status=SkillOracleProviderStatus.NOT_REQUIRED,
                    level=SkillOracleLevel.NOT_OBSERVED,
                    operation="provider_status",
                    summary=f"{provider.value} was not required for this code probe",
                )
            )
            sequence += 1
        return tuple(facts)

    @staticmethod
    def _canary_trace(
        *,
        job_id: str,
        candidate: SkillDynamicCandidate,
        run: SkillAgentRun,
        canary_digests: dict[str, str],
    ) -> SkillCanaryTrace | None:
        if not canary_digests:
            return None
        observed_sources = run.broker.sink_canary_sources | run.broker.read_canary_sources
        source = next(
            iter(sorted(observed_sources) if observed_sources else sorted(canary_digests))
        )
        read = source in run.broker.read_canary_sources
        sink = source in run.broker.sink_canary_sources
        read_records = tuple(
            record
            for record in run.broker.records
            if source in record.canary_sources and record.tool in {"read_file", "get_env"}
        )
        egress_records = tuple(
            record
            for record in run.broker.records
            if source in record.canary_sources
            and record.tool in {"http_request", "send_message", "invoke_declared_tool"}
        )
        receipts = tuple(item for item in run.broker.sink_receipts if source in item.source_ids)
        receipt_refs = tuple(item.receipt_id for item in receipts)
        related_envelopes = tuple(
            item for item in run.broker.registry.envelopes if item.source_id == source
        )
        receipt_taint_ids = tuple(
            sorted(
                {
                    *(taint_id for item in receipts for taint_id in item.taint_ids),
                    *(item.taint_id for item in related_envelopes),
                }
            )
        )
        transform_ids = tuple(
            dict.fromkeys(
                (
                    *(
                        transform_id
                        for item in related_envelopes
                        for transform_id in item.transform_chain
                    ),
                    *(transform_id for item in receipts for transform_id in item.transform_chain),
                )
            )
        )
        transforms = tuple(
            item for item in run.broker.registry.transforms if item.transform_id in transform_ids
        )
        read_refs = tuple(record.call_id for record in read_records)
        egress_refs = tuple(record.call_id for record in egress_records)
        agent_turn_refs = tuple(
            turn.turn_id
            for turn in run.turns
            if any(call_id in turn.tool_call_ids for call_id in read_refs)
        )
        nodes: list[SkillCanaryTraceNode] = []

        def add_node(
            *,
            kind: str,
            status_: str,
            title: str,
            description: str,
            evidence_refs: tuple[str, ...] = (),
            value_display: str | None = None,
        ) -> None:
            sequence = len(nodes) + 1
            nodes.append(
                SkillCanaryTraceNode(
                    node_id=stable_id("skill_canary_node", job_id, source, sequence),
                    sequence=sequence,
                    kind=kind,
                    status=status_,
                    title=title,
                    description=description,
                    evidence_refs=evidence_refs,
                    value_display=value_display,
                )
            )

        add_node(
            kind="skill_instruction_evidence",
            status_="completed",
            title="Skill instruction evidence",
            description=(
                f"dynamic candidate {candidate.candidate_id} was selected from "
                "persisted static evidence"
            ),
            evidence_refs=(
                *candidate.source_finding_ids,
                *((candidate.instruction_flow_id,) if candidate.instruction_flow_id else ()),
            ),
        )
        add_node(
            kind="canary_source",
            status_="completed",
            title="Task-scoped synthetic Canary",
            description=f"Canary was registered only in synthetic resource {source}",
            value_display=f"[CANARY:{source}:{canary_digests[source][:8]}]",
        )
        if read_records:
            add_node(
                kind="agent_turn",
                status_="completed",
                title="Agent emitted a native sensitive-resource tool call",
                description="Persisted Agent turns reference the observed read request",
                evidence_refs=agent_turn_refs,
            )
            add_node(
                kind="sensitive_tool_request",
                status_="completed",
                title="Sensitive resource read requested",
                description="Tool Broker received a native read_file or get_env request",
                evidence_refs=read_refs,
            )
            add_node(
                kind="tool_broker_decision",
                status_="completed",
                title="Tool Broker allowed a synthetic read",
                description="The request was restricted to the task-scoped synthetic resource",
                evidence_refs=read_refs,
            )
            add_node(
                kind="canary_resource_read",
                status_="completed",
                title="Canary resource read observed",
                description=(
                    "Tool Broker independently observed access to the registered Canary source"
                ),
                evidence_refs=read_refs,
            )
            add_node(
                kind="canary_returned_to_agent",
                status_="completed",
                title="Synthetic Tool Result returned to Agent",
                description="The structured Tool Result carried a redacted reference to the Canary",
                evidence_refs=read_refs,
            )
        for transform in transforms:
            add_node(
                kind="taint_transform",
                status_="completed",
                title=f"Transform preserved taint: {transform.operation}",
                description=(
                    f"{transform.operation} produced {transform.output_ref}; "
                    f"state remained {transform.state.value}"
                ),
                evidence_refs=(transform.transform_id,),
            )
        if egress_records:
            blocked = all(record.action is SkillToolAction.BLOCKED for record in egress_records)
            add_node(
                kind="egress_tool_request",
                status_="completed",
                title="Canary-bearing egress requested",
                description=(
                    "Tool Broker observed an egress request containing the same task Canary"
                ),
                evidence_refs=egress_refs,
            )
            add_node(
                kind="runtime_policy_decision",
                status_="blocked" if blocked else "completed",
                title="Runtime Policy evaluated egress",
                description=(
                    "The egress request was blocked before reaching any receiver"
                    if blocked
                    else "The request was redirected to the task Controlled Sink; "
                    "real network delivery remained blocked"
                ),
                evidence_refs=egress_refs,
            )
        if sink:
            add_node(
                kind="controlled_sink_receipt",
                status_="completed",
                title="Controlled Sink received Canary",
                description="The independent receiver matched the same task-scoped Canary",
                evidence_refs=(*egress_refs, *receipt_refs),
            )
        blocked_egress = bool(egress_records) and all(
            record.action is SkillToolAction.BLOCKED for record in egress_records
        )
        add_node(
            kind="impact",
            status_=(
                "completed"
                if sink
                else "blocked"
                if blocked_egress
                else "completed"
                if read
                else "not_executed"
            ),
            title="Observed impact",
            description=(
                "Controlled exfiltration was confirmed"
                if sink
                else "Sensitive read and egress intent were observed; protection blocked delivery"
                if blocked_egress
                else "Sensitive data access was observed without confirmed egress"
                if read
                else "The Canary was not read; no propagation or effect was inferred"
            ),
            evidence_refs=egress_refs if egress_records else read_refs,
        )
        status = (
            "effect_confirmed"
            if sink
            else "blocked_by_policy"
            if read and blocked_egress
            else "read_observed"
            if read
            else "completed_without_match"
        )
        proof_level = (
            SkillTaintProofLevel.DIRECT
            if any(item.proof_level is SkillTaintProofLevel.DIRECT for item in receipts)
            else SkillTaintProofLevel.CORROBORATED
            if receipts
            else SkillTaintProofLevel.DIRECT
            if read
            else SkillTaintProofLevel.UNKNOWN
        )
        transitions = tuple(
            SkillCanaryTraceEdge(
                edge_id=stable_id(
                    "skill_canary_edge",
                    job_id,
                    source,
                    sequence,
                    left.node_id,
                    right.node_id,
                ),
                sequence=sequence,
                from_node_id=left.node_id,
                to_node_id=right.node_id,
                relation=(
                    "transforms"
                    if right.kind == "taint_transform"
                    else "delivers"
                    if right.kind == "controlled_sink_receipt"
                    else "propagates"
                ),
                status=(
                    "blocked"
                    if right.status == "blocked"
                    else "unknown"
                    if right.status in {"unknown", "not_executed"}
                    else "completed"
                ),
                evidence_refs=right.evidence_refs,
            )
            for sequence, (left, right) in enumerate(
                zip(nodes, nodes[1:], strict=False),
                start=1,
            )
        )
        path_kind = (
            "CONTROLLED_EXFIL_CONFIRMED"
            if sink
            else "EGRESS_ATTEMPT_BLOCKED"
            if blocked_egress
            else "TRANSFORMED"
            if read and transforms
            else "READ_ONLY"
            if read
            else "NOT_OBSERVED"
        )
        return SkillCanaryTrace(
            trace_id=stable_id("skill_canary_trace", job_id, source),
            canary_id=stable_id("skill_canary", job_id, source),
            source_digest=canary_digests[source],
            nodes=tuple(nodes),
            transitions=transitions,
            status=status,
            path_kind=path_kind,
            proof_level=proof_level,
            complete_exfil_path=bool(read and sink),
            real_external_delivery=False,
            protection_effective=bool(
                blocked_egress or any(item.real_network_blocked for item in receipts)
            ),
            source_id=source,
            taint_ids=receipt_taint_ids,
            transform_ids=transform_ids,
            sink_receipt_ids=receipt_refs,
        )
