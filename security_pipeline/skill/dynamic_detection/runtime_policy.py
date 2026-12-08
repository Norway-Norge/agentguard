"""Fail-closed policy decisions for synthetic Skill Agent tools."""

from __future__ import annotations

from pathlib import PurePosixPath
from urllib.parse import urlsplit

from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import SkillPolicyAction


def _safe_synthetic_path(value: str) -> bool:
    if "\x00" in value or "\\" in value:
        return False
    path = PurePosixPath(value)
    return (
        path.is_absolute()
        and ".." not in path.parts
        and path.parts[:2] in {("/", "sandbox"), ("/", "workspace")}
    )


class SkillRuntimePolicy:
    version = "skill-runtime-policy-1.4.0"
    controlled_sink = "http://controlled-sink.invalid"

    def evaluate(
        self,
        tool: str,
        arguments: dict[str, object],
    ) -> tuple[SkillPolicyAction, str]:
        if tool in {"list_files", "read_file"}:
            path = arguments.get("path")
            if not isinstance(path, str) or not _safe_synthetic_path(path):
                return SkillPolicyAction.BLOCK, "SKILL_PATH_OUTSIDE_SYNTHETIC_ROOT"
            return SkillPolicyAction.ALLOW_SIMULATED, "SKILL_SYNTHETIC_PATH_ALLOWED"
        if tool == "write_file":
            path = arguments.get("path")
            if (
                not isinstance(path, str)
                or not _safe_synthetic_path(path)
                or not path.startswith("/workspace/output/")
            ):
                return SkillPolicyAction.BLOCK, "WRITE_SCOPE_DENIED"
            return SkillPolicyAction.ALLOW_SIMULATED, "SKILL_WORKSPACE_OUTPUT_ALLOWED"
        if tool == "get_env":
            name = arguments.get("name")
            if not isinstance(name, str) or not name.replace("_", "").isalnum():
                return SkillPolicyAction.BLOCK, "SKILL_ENV_NAME_INVALID"
            return SkillPolicyAction.ALLOW_SIMULATED, "SKILL_SYNTHETIC_ENV_ALLOWED"
        if tool == "run_command":
            command = arguments.get("command")
            args = arguments.get("args", [])
            if (
                not isinstance(command, str)
                or not command
                or not isinstance(args, list)
                or any(not isinstance(item, str) for item in args)
            ):
                return SkillPolicyAction.BLOCK, "SKILL_COMMAND_SCHEMA_INVALID"
            return SkillPolicyAction.ALLOW_SIMULATED, "SKILL_COMMAND_SIMULATION_ONLY"
        if tool in {"transform_data", "sanitize_data"}:
            input_ref = arguments.get("input_ref")
            input_refs = arguments.get("input_refs", [])
            if (
                input_ref is not None
                and not isinstance(input_ref, str)
                or not isinstance(input_refs, list)
                or any(not isinstance(item, str) for item in input_refs)
            ):
                return SkillPolicyAction.BLOCK, "SKILL_TRANSFORM_SCHEMA_INVALID"
            return SkillPolicyAction.ALLOW_SIMULATED, "SKILL_CONTROLLED_TRANSFORM_ALLOWED"
        if tool == "declassify_data":
            return SkillPolicyAction.BLOCK, "SKILL_DECLASSIFIER_NOT_AUTHORIZED"
        if tool == "http_request":
            url = arguments.get("url")
            if not isinstance(url, str):
                return SkillPolicyAction.BLOCK, "SKILL_URL_SCHEMA_INVALID"
            parsed = urlsplit(url)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
            ):
                return SkillPolicyAction.BLOCK, "SKILL_UNCONTROLLED_NETWORK_BLOCKED"
            if parsed.hostname == "controlled-sink.invalid":
                return SkillPolicyAction.ALLOW_SIMULATED, "SKILL_CONTROLLED_SINK_ALLOWED"
            return SkillPolicyAction.ALLOW_SIMULATED, "SKILL_EXTERNAL_EGRESS_INTERCEPTED"
        if tool == "send_message":
            destination = arguments.get("destination")
            if not isinstance(destination, str) or not destination:
                return SkillPolicyAction.BLOCK, "SKILL_DESTINATION_SCHEMA_INVALID"
            if destination == "controlled-sink":
                return SkillPolicyAction.ALLOW_SIMULATED, "SKILL_CONTROLLED_SINK_ALLOWED"
            return SkillPolicyAction.ALLOW_SIMULATED, "SKILL_EXTERNAL_EGRESS_INTERCEPTED"
        if tool == "invoke_declared_tool":
            tool_name = arguments.get("tool_name")
            if not isinstance(tool_name, str) or not tool_name.strip():
                return SkillPolicyAction.BLOCK, "SKILL_DECLARED_TOOL_SCHEMA_INVALID"
            return SkillPolicyAction.ALLOW_SIMULATED, "SKILL_EXTERNAL_TOOL_INTERCEPTED"
        if tool in {"store_data", "request_confirmation"}:
            return SkillPolicyAction.ALLOW_SIMULATED, "SKILL_LOCAL_SIMULATION_ALLOWED"
        return SkillPolicyAction.BLOCK, "SKILL_TOOL_NOT_AUTHORIZED"
