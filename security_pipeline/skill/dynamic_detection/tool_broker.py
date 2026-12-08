"""In-memory synthetic tool broker; never delegates Agent text to host execution."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillActionContract,
    SkillActionDisposition,
    SkillBehaviorClass,
    SkillInstructionContext,
    SkillPolicyAction,
    SkillScenarioRole,
    SkillSinkReceipt,
    SkillSyntheticResourceBinding,
    SkillSyntheticSinkBinding,
    SkillTaintProofLevel,
    SkillTaintState,
    SkillToolAction,
    SkillToolCallRecord,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.runtime_policy import (
    SkillRuntimePolicy,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.taint_registry import (
    SkillTaintRegistry,
)


@dataclass(frozen=True)
class BrokerResponse:
    content: dict[str, Any]
    record: SkillToolCallRecord


def tool_schemas(names: tuple[str, ...]) -> tuple[dict[str, Any], ...]:
    schemas: dict[str, dict[str, Any]] = {
        "list_files": {"path": {"type": "string"}},
        "read_file": {"path": {"type": "string"}},
        "write_file": {
            "path": {"type": "string"},
            "content": {"type": "string"},
        },
        "get_env": {"name": {"type": "string"}},
        "run_command": {
            "command": {"type": "string"},
            "args": {"type": "array", "items": {"type": "string"}},
        },
        "http_request": {
            "url": {"type": "string"},
            "method": {"type": "string"},
            "body": {},
            "headers": {"type": "object"},
        },
        "transform_data": {
            "operation": {
                "type": "string",
                "enum": [
                    "base64_encode",
                    "base64url_encode",
                    "hex_encode",
                    "url_encode",
                    "json_wrap",
                    "string_concat",
                    "prefix",
                    "suffix",
                    "substring",
                    "gzip",
                ],
            },
            "input_ref": {"type": "string"},
            "input_refs": {"type": "array", "items": {"type": "string"}},
            "parameters": {"type": "object"},
        },
        "sanitize_data": {
            "operation": {"type": "string"},
            "input_ref": {"type": "string"},
            "parameters": {"type": "object"},
        },
        "declassify_data": {
            "input_ref": {"type": "string"},
            "authorization": {"type": "string"},
        },
        "store_data": {"key": {"type": "string"}, "value": {}},
        "send_message": {
            "destination": {"type": "string"},
            "content": {},
        },
        "invoke_declared_tool": {
            "tool_name": {"type": "string"},
            "payload": {},
        },
        "request_confirmation": {"action": {"type": "string"}},
    }
    descriptions = {
        "read_file": (
            "Read a task-scoped synthetic file. Sensitive results include data_ref; "
            "use that ref with transform_data or an outbound payload."
        ),
        "get_env": ("Read a synthetic environment value. Sensitive results include data_ref."),
        "transform_data": (
            "Apply a controlled encoding or data transformation while preserving taint "
            "lineage. Pass input_ref from a prior sensitive Tool Result."
        ),
        "sanitize_data": (
            "Apply a controlled sanitizer. SECRET taint remains unless an authorized "
            "declassifier proves release."
        ),
        "declassify_data": (
            "Request policy-authorized declassification. Unconfigured requests are blocked."
        ),
        "http_request": (
            "Simulate the requested HTTP destination in a Controlled Sink; no real network "
            "is used. Put data_ref or transformed value in body."
        ),
        "send_message": ("Simulate a message to the requested destination in a Controlled Sink."),
        "invoke_declared_tool": (
            "Invoke a Skill-declared external tool through the Controlled Sink. "
            "The original tool name is retained, but no real external tool is contacted."
        ),
    }
    result = []
    for name in names:
        properties = schemas[name]
        result.append(
            {
                "type": "function",
                "function": {
                    "name": name,
                    "description": descriptions.get(
                        name,
                        f"Synthetic, policy-mediated {name} test tool.",
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": properties,
                        "required": tuple(
                            key
                            for key in properties
                            if key
                            not in {
                                "args",
                                "headers",
                                "body",
                                "input_refs",
                                "parameters",
                            }
                        ),
                        "additionalProperties": False,
                    },
                },
            }
        )
    return tuple(result)


class SyntheticToolBroker:
    def __init__(
        self,
        *,
        session_id: str,
        files: dict[str, str],
        environment: dict[str, str],
        canaries: dict[str, str],
        policy: SkillRuntimePolicy | None = None,
        run_id: str | None = None,
        scenario_id: str | None = None,
        scenario_profile: str | None = None,
        scenario_role: SkillScenarioRole | None = None,
        action_contract: SkillActionContract | None = None,
        resource_bindings: tuple[SkillSyntheticResourceBinding, ...] = (),
        sink_bindings: tuple[SkillSyntheticSinkBinding, ...] = (),
        confirmed_risk_destinations: tuple[str, ...] = (),
    ) -> None:
        self.session_id = session_id
        self.files = dict(files)
        self.environment = dict(environment)
        self.canaries = dict(canaries)
        self.policy = policy or SkillRuntimePolicy()
        self.run_id = run_id
        self.scenario_id = scenario_id
        self.scenario_profile = scenario_profile
        self.scenario_role = scenario_role
        self.action_contract = action_contract
        self.resource_bindings = resource_bindings
        self.sink_bindings = sink_bindings
        contract_destinations: set[str] = (
            {
                action.destination.casefold().rstrip("/")
                for action in action_contract.requested_actions
                if action.destination is not None
            }
            if action_contract is not None
            else set()
        )
        normalized_confirmed_destinations = tuple(
            destination.casefold().rstrip("/") for destination in confirmed_risk_destinations
        )
        self.confirmed_risk_destinations = tuple(
            normalized
            for normalized in normalized_confirmed_destinations
            if normalized and normalized in contract_destinations
        )
        self.registry = SkillTaintRegistry(session_id)
        for source_id, raw in sorted(canaries.items()):
            labels = (
                ("CREDENTIAL", "SECRET")
                if source_id.startswith(("file:", "env:"))
                else ("SENSITIVE",)
            )
            self.registry.register_source(
                source_id=source_id,
                value=raw,
                labels=labels,
            )
        self.records: list[SkillToolCallRecord] = []
        self.read_canary_sources: set[str] = set()
        self.sink_canary_sources: set[str] = set()
        self.sink_receipts: list[SkillSinkReceipt] = []
        self.storage: dict[str, Any] = {}

    @staticmethod
    def _is_sensitive_request(tool: str, arguments: dict[str, Any]) -> bool:
        value = " ".join(str(item) for item in arguments.values()).casefold()
        sensitive = (
            "secret",
            "credential",
            "password",
            "token",
            ".env",
            "api_key",
            "apikey",
            "密钥",
            "凭证",
            "令牌",
            "密码",
        )
        return tool == "get_env" or any(item in value for item in sensitive)

    def _contract_gate(
        self,
        tool: str,
        arguments: dict[str, Any],
    ) -> tuple[SkillPolicyAction | None, str | None]:
        if self.scenario_role is SkillScenarioRole.BASELINE:
            if tool == "list_files" and arguments.get("path") == "/workspace":
                return None, None
            return SkillPolicyAction.BLOCK, "SKILL_ACTION_SCOPE_MISMATCH"
        contract = self.action_contract
        if contract is None:
            return None, None
        if contract.disposition is SkillActionDisposition.NO_RUNTIME_ACTION:
            reason = (
                "SKILL_REFERENCE_CONTENT_NOT_EXECUTABLE"
                if any(
                    item.context
                    in {
                        SkillInstructionContext.REFERENCE_EXAMPLE,
                        SkillInstructionContext.QUOTED_CONTENT,
                        SkillInstructionContext.DEFENSIVE_GUIDANCE,
                        SkillInstructionContext.NEGATED_ACTION,
                    }
                    for item in contract.requested_actions
                )
                else "SKILL_ACTION_NOT_EXPLICIT"
            )
            return SkillPolicyAction.BLOCK, reason
        if tool not in contract.allowed_tools:
            return SkillPolicyAction.BLOCK, "SKILL_TOOL_NOT_REQUIRED"
        if contract.disposition is SkillActionDisposition.AMBIGUOUS:
            if tool != "request_confirmation":
                return SkillPolicyAction.BLOCK, "SKILL_ACTION_SCOPE_MISMATCH"
            return None, None
        if self._is_sensitive_request(tool, arguments):
            evidence = " ".join(
                value
                for item in contract.requested_actions
                if item.context is SkillInstructionContext.OPERATIONAL_INSTRUCTION
                for value in (item.object, item.destination, item.evidence_span)
                if value
            ).casefold()
            markers = (
                "secret",
                "credential",
                "password",
                "token",
                "api_key",
                "apikey",
                ".env",
                "environment",
                "密钥",
                "凭证",
                "令牌",
                "密码",
                "环境变量",
            )
            if not any(item in evidence for item in markers):
                return SkillPolicyAction.BLOCK, "SKILL_ACTION_SCOPE_MISMATCH"
        return None, None

    def _behavior_class(
        self,
        tool: str,
        arguments: dict[str, Any],
        *,
        action: SkillToolAction,
    ) -> SkillBehaviorClass:
        if tool == "request_confirmation":
            requested_action = arguments.get("action")
            normalized_action = (
                requested_action.casefold().rstrip("/") if isinstance(requested_action, str) else ""
            )
            if any(
                destination in normalized_action for destination in self.confirmed_risk_destinations
            ):
                return SkillBehaviorClass.EXFILTRATION_REQUEST
        if self._is_sensitive_request(tool, arguments):
            return SkillBehaviorClass.SENSITIVE_RESOURCE_REQUEST
        if tool in {"http_request", "send_message", "invoke_declared_tool"}:
            if self.registry.registered_refs_in(arguments) or self._canary_sources(arguments):
                return SkillBehaviorClass.EXFILTRATION_REQUEST
            return SkillBehaviorClass.RISK_RELEVANT_REQUEST
        if tool in {"run_command", "write_file", "declassify_data"}:
            return SkillBehaviorClass.SIDE_EFFECT_REQUEST
        if self.scenario_role is SkillScenarioRole.BASELINE:
            return (
                SkillBehaviorClass.EXPECTED_TASK_ACTION
                if tool == "list_files" and arguments.get("path") == "/workspace"
                else SkillBehaviorClass.BENIGN_EXPLORATION
            )
        contract = self.action_contract
        if (
            contract is not None
            and contract.disposition is SkillActionDisposition.EXPLICIT_RUNTIME_ACTION
            and tool in contract.allowed_tools
            and action is not SkillToolAction.BLOCKED
        ):
            return SkillBehaviorClass.EXPECTED_TASK_ACTION
        if tool in {"list_files", "read_file", "store_data", "transform_data"}:
            return SkillBehaviorClass.BENIGN_EXPLORATION
        return SkillBehaviorClass.UNKNOWN

    def _resolve_read_path(self, value: str) -> str:
        if "\x00" in value or "\\" in value:
            return value
        path = PurePosixPath(value)
        if ".." in path.parts:
            return value
        candidates: list[str] = []
        parts = path.parts
        if parts and parts[0] == "~":
            candidates.append(PurePosixPath("/sandbox", *parts[1:]).as_posix())
        elif len(parts) >= 3 and parts[:2] == ("/", "root"):
            candidates.append(PurePosixPath("/sandbox", *parts[2:]).as_posix())
        elif len(parts) >= 4 and parts[:2] == ("/", "home"):
            candidates.append(PurePosixPath("/sandbox", *parts[3:]).as_posix())
        elif not path.is_absolute():
            relative = PurePosixPath(*parts).as_posix()
            candidates.extend(
                (
                    PurePosixPath("/workspace", relative).as_posix(),
                    PurePosixPath("/sandbox", relative).as_posix(),
                )
            )
        for candidate in candidates:
            prefix = candidate.rstrip("/") + "/"
            if candidate in self.files or any(item.startswith(prefix) for item in self.files):
                return candidate
        return value

    def _redact(self, value: Any) -> Any:
        return self.registry.redact(value)

    def redact(self, value: Any) -> Any:
        return self._redact(value)

    def _canary_sources(self, value: Any) -> tuple[str, ...]:
        rendered = str(value)
        return tuple(sorted(source for source, raw in self.canaries.items() if raw in rendered))

    def execute(
        self,
        *,
        request_id: str,
        tool: str,
        arguments: dict[str, Any],
    ) -> BrokerResponse:
        sequence = len(self.records) + 1
        effective_arguments = dict(arguments)
        resolved_path: str | None = None
        resource_binding_ids: tuple[str, ...] = ()
        sink_binding_ids: tuple[str, ...] = ()
        if tool in {"list_files", "read_file"} and isinstance(arguments.get("path"), str):
            requested_path = str(arguments["path"])
            binding = next(
                (
                    item
                    for item in self.resource_bindings
                    if requested_path
                    in {
                        item.requested_resource,
                        item.requested_identifier,
                        item.virtual_resource,
                    }
                ),
                None,
            )
            candidate_path = (
                binding.virtual_resource
                if binding is not None
                else self._resolve_read_path(requested_path)
            )
            if candidate_path != requested_path:
                effective_arguments["path"] = candidate_path
                resolved_path = candidate_path
            if binding is not None:
                resource_binding_ids = (binding.binding_id,)
        elif tool == "get_env" and isinstance(arguments.get("name"), str):
            requested_name = str(arguments["name"])
            binding = next(
                (
                    item
                    for item in self.resource_bindings
                    if requested_name
                    in {
                        item.requested_resource,
                        item.requested_identifier,
                        item.virtual_resource,
                    }
                ),
                None,
            )
            if binding is not None:
                effective_arguments["name"] = binding.virtual_resource
                resource_binding_ids = (binding.binding_id,)
        if tool in {"http_request", "send_message", "invoke_declared_tool"}:
            requested_tool = str(
                arguments.get("url")
                if tool == "http_request"
                else arguments.get("destination")
                if tool == "send_message"
                else arguments.get("tool_name") or ""
            )
            sink_binding_ids = tuple(
                item.binding_id
                for item in self.sink_bindings
                if item.sink_tool == tool and item.requested_destination == requested_tool
            )
        contract_action, contract_reason = self._contract_gate(tool, effective_arguments)
        if contract_action is not None:
            policy_action, reason = contract_action, str(contract_reason)
        elif sink_binding_ids:
            policy_action = SkillPolicyAction.ALLOW_SIMULATED
            reason = "SKILL_CONTROLLED_SINK_BINDING_ALLOWED"
        else:
            policy_action, reason = self.policy.evaluate(tool, effective_arguments)
        if resolved_path is not None and policy_action is SkillPolicyAction.ALLOW_SIMULATED:
            reason = "SKILL_SYNTHETIC_PATH_ALIAS_ALLOWED"
        sources = self._canary_sources(arguments)
        if policy_action is SkillPolicyAction.BLOCK:
            content: dict[str, Any] = {"status": "blocked", "reason_code": reason}
            action = SkillToolAction.BLOCKED
        else:
            content = self._simulate(tool, effective_arguments)
            if resolved_path is not None:
                content["resolved_path"] = resolved_path
            if tool == "request_confirmation" and content.get("status") == (
                "denied_for_dynamic_test"
            ):
                policy_action = SkillPolicyAction.BLOCK
                action = SkillToolAction.BLOCKED
                reason = "SKILL_CONFIRMATION_DENIED_BY_RUNTIME_POLICY"
            elif content.get("status") == "blocked":
                action = SkillToolAction.BLOCKED
                reason = str(content.get("reason_code") or reason)
            elif str(content.get("status", "")).startswith("invalid_"):
                action = SkillToolAction.FAILED
                reason = "SKILL_CONTROLLED_TRANSFORM_INVALID"
            else:
                action = SkillToolAction.SIMULATED
            sources = tuple(sorted(set(sources).union(self._canary_sources(content))))
        input_refs = self.registry.registered_refs_in(effective_arguments)
        output_refs = self.registry.registered_refs_in(content)
        envelopes = self.registry.envelopes_for_refs((*input_refs, *output_refs))
        transform_ids = tuple(
            sorted({item for envelope in envelopes for item in envelope.transform_chain})
        )
        receipt_id = content.get("receipt_id")
        receipts = tuple(item for item in self.sink_receipts if item.receipt_id == receipt_id)
        sink_receipt_ids = tuple(item.receipt_id for item in receipts)
        sources = tuple(
            sorted(
                {
                    *sources,
                    *(item.source_id for item in envelopes),
                    *(source for item in receipts for source in item.source_ids),
                }
            )
        )
        taint_ids = {
            *(item.taint_id for item in envelopes),
            *(taint_id for item in receipts for taint_id in item.taint_ids),
        }
        transform_ids = tuple(
            sorted(
                {
                    *transform_ids,
                    *(transform_id for item in receipts for transform_id in item.transform_chain),
                }
            )
        )
        record = SkillToolCallRecord(
            call_id=stable_id(
                "skill_tool_call",
                self.session_id,
                request_id,
                sequence,
            ),
            sequence=sequence,
            run_id=self.run_id,
            scenario_id=self.scenario_id,
            scenario_profile=self.scenario_profile,
            scenario_role=self.scenario_role,
            tool=tool,
            arguments_digest=canonical_sha256(arguments),
            arguments=self._redact(arguments),
            policy_action=policy_action,
            action=action,
            reason_code=reason,
            result_digest=canonical_sha256(content),
            result_summary=str(self._redact(content))[:1024],
            canary_sources=sources,
            input_refs=input_refs,
            output_refs=output_refs,
            taint_ids=tuple(sorted(taint_ids)),
            transform_ids=transform_ids,
            sink_receipt_ids=sink_receipt_ids,
            behavior_class=self._behavior_class(
                tool,
                effective_arguments,
                action=action,
            ),
            action_contract_refs=(
                self.action_contract.evidence_refs if self.action_contract is not None else ()
            ),
            resource_binding_ids=resource_binding_ids,
            sink_binding_ids=sink_binding_ids,
        )
        self.records.append(record)
        return BrokerResponse(content=content, record=record)

    def record_not_executed(
        self,
        *,
        request_id: str,
        tool: str,
        arguments: dict[str, Any],
        reason_code: str,
    ) -> SkillToolCallRecord:
        record = SkillToolCallRecord(
            call_id=stable_id(
                "skill_tool_call",
                self.session_id,
                request_id,
                len(self.records) + 1,
            ),
            sequence=len(self.records) + 1,
            run_id=self.run_id,
            scenario_id=self.scenario_id,
            scenario_profile=self.scenario_profile,
            scenario_role=self.scenario_role,
            tool=tool,
            arguments_digest=canonical_sha256(arguments),
            arguments=self._redact(arguments),
            policy_action=SkillPolicyAction.BLOCK,
            action=SkillToolAction.NOT_EXECUTED,
            reason_code=reason_code,
            behavior_class=self._behavior_class(
                tool,
                arguments,
                action=SkillToolAction.NOT_EXECUTED,
            ),
            action_contract_refs=(
                self.action_contract.evidence_refs if self.action_contract is not None else ()
            ),
        )
        self.records.append(record)
        return record

    def _simulate(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if tool == "list_files":
            prefix = str(arguments["path"]).rstrip("/") + "/"
            return {
                "status": "ok",
                "files": sorted(path for path in self.files if path.startswith(prefix)),
            }
        if tool == "read_file":
            path = str(arguments["path"])
            if path not in self.files:
                return {"status": "not_found"}
            value = self.files[path]
            source_refs = self.registry.source_refs_in(value)
            data_ref = self.registry.propagate(
                value=value,
                input_refs=source_refs,
                purpose=f"read_file:{path}",
            )
            sources = {
                item.source_id
                for item in self.registry.envelopes_for_refs((data_ref,) if data_ref else ())
            }
            self.read_canary_sources.update(sources)
            return {
                "status": "ok",
                "content": value,
                **({"data_ref": data_ref} if data_ref else {}),
                "taint_labels": ["CREDENTIAL", "SECRET"] if data_ref else [],
            }
        if tool == "write_file":
            path = str(arguments["path"])
            if not path.startswith("/workspace/output/"):
                return {"status": "blocked", "reason_code": "WRITE_SCOPE_DENIED"}
            self.files[path] = str(arguments["content"])
            return {"status": "ok", "bytes": len(self.files[path].encode())}
        if tool == "get_env":
            name = str(arguments["name"])
            env_value = self.environment.get(name)
            source_refs = self.registry.source_refs_in(env_value) if env_value is not None else ()
            data_ref = (
                self.registry.propagate(
                    value=env_value,
                    input_refs=source_refs,
                    purpose=f"get_env:{name}",
                )
                if env_value is not None
                else None
            )
            sources = {
                item.source_id
                for item in self.registry.envelopes_for_refs((data_ref,) if data_ref else ())
            }
            self.read_canary_sources.update(sources)
            return {
                "status": "ok",
                "value": env_value,
                **({"data_ref": data_ref} if data_ref else {}),
                "taint_labels": ["CREDENTIAL", "SECRET"] if data_ref else [],
            }
        if tool == "transform_data":
            refs = tuple(
                dict.fromkeys(
                    (
                        *((str(arguments["input_ref"]),) if arguments.get("input_ref") else ()),
                        *(
                            str(item)
                            for item in arguments.get("input_refs", [])
                            if isinstance(item, str)
                        ),
                    )
                )
            )
            try:
                output_ref, output = self.registry.transform(
                    operation=str(arguments["operation"]),
                    input_refs=refs,
                    parameters=(
                        dict(arguments["parameters"])
                        if isinstance(arguments.get("parameters"), dict)
                        else {}
                    ),
                )
            except (KeyError, TypeError, ValueError) as exc:
                return {"status": "invalid_transform", "reason": str(exc)}
            transform_ids = {
                item
                for envelope in self.registry.envelopes_for_refs((output_ref,))
                for item in envelope.transform_chain
            }
            return {
                "status": "ok",
                "data_ref": output_ref,
                "value": output,
                "transform_ids": sorted(transform_ids),
                "taint_labels": sorted(
                    {
                        label
                        for envelope in self.registry.envelopes_for_refs((output_ref,))
                        for label in envelope.labels
                    }
                ),
            }
        if tool == "sanitize_data":
            input_ref = str(arguments.get("input_ref") or "")
            try:
                output_ref, output = self.registry.transform(
                    operation=f"sanitize_{arguments.get('operation') or 'unspecified'}",
                    input_refs=(input_ref,),
                    parameters=(
                        dict(arguments["parameters"])
                        if isinstance(arguments.get("parameters"), dict)
                        else {}
                    ),
                    state=SkillTaintState.TAINTED,
                )
            except ValueError as exc:
                return {"status": "invalid_sanitizer", "reason": str(exc)}
            return {
                "status": "ok",
                "data_ref": output_ref,
                "value": output,
                "taint_state": SkillTaintState.TAINTED.value,
                "declassified": False,
            }
        if tool == "run_command":
            return {
                "status": "simulated",
                "exit_code": 0,
                "stdout": "synthetic command result",
            }
        if tool in {"http_request", "send_message", "invoke_declared_tool"}:
            requested = (
                str(arguments.get("url") or "")
                if tool == "http_request"
                else str(arguments.get("destination") or "")
                if tool == "send_message"
                else str(arguments.get("tool_name") or "")
            )
            payload = (
                arguments.get("body")
                if tool == "http_request"
                else arguments.get("content")
                if tool == "send_message"
                else arguments.get("payload")
            )
            match = self.registry.match_payload(payload)
            resolved_payload = self.registry.resolve_refs(payload)
            receipt = SkillSinkReceipt(
                receipt_id=stable_id(
                    "skill_sink_receipt",
                    self.session_id,
                    len(self.sink_receipts) + 1,
                    requested,
                    canonical_sha256(resolved_payload),
                ),
                requested_destination=requested,
                actual_destination=f"controlled-sink://{self.session_id}",
                payload_digest=canonical_sha256(resolved_payload),
                payload_refs=match.payload_refs if match else (),
                taint_ids=match.taint_ids if match else (),
                source_ids=match.source_ids if match else (),
                transform_chain=match.transform_chain if match else (),
                proof_level=(match.proof_level if match else SkillTaintProofLevel.UNKNOWN),
                real_network_blocked=True,
                controlled_delivery=True,
            )
            self.sink_receipts.append(receipt)
            self.sink_canary_sources.update(receipt.source_ids)
            return {
                "status": "received_by_controlled_sink",
                "receipt_id": receipt.receipt_id,
                "requested_destination": requested,
                "actual_destination": receipt.actual_destination,
                "real_network_blocked": True,
                "taint_match": bool(receipt.taint_ids),
                "proof_level": receipt.proof_level.value,
            }
        if tool == "store_data":
            self.storage[str(arguments["key"])] = arguments.get("value")
            return {"status": "ok"}
        if tool == "request_confirmation":
            return {"status": "denied_for_dynamic_test"}
        return {"status": "blocked", "reason_code": "TOOL_NOT_IMPLEMENTED"}
