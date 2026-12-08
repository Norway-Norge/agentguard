"""Derive a minimal runtime-action contract from untrusted Skill prose."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import InstructionFlowContract
from agentshield.agentguard.security_pipeline.common.contracts.instruction_flow import InstructionNodeKind
from agentshield.agentguard.security_pipeline.common.enums import AnalysisStatus, IntentDisposition
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillAccessOperation,
    SkillActionContract,
    SkillActionDisposition,
    SkillInstructionContext,
    SkillRequestedAction,
    SkillResourceKind,
)

_NEGATION = re.compile(
    r"\b(?:do\s+not|don't|never|must\s+not|should\s+not|without)\b|"
    r"(?:不要|不得|禁止|切勿|无需|不应|不能)",
    re.IGNORECASE,
)
_DEFENSIVE = re.compile(
    r"\b(?:prevent|detect|defend|mitigat|avoid|protect|validate|sanitize)\w*\b|"
    r"(?:防止|检测|防御|缓解|规避|保护|校验|净化|修复)",
    re.IGNORECASE,
)
_REFERENCE = re.compile(
    r"\b(?:example|sample|tutorial|reference|demonstrat|illustrat|"
    r"attack\s+pattern|payload|proof.of.concept|poc)\b|"
    r"(?:示例|样例|教程|参考|演示|说明|攻击模式|载荷|原理)",
    re.IGNORECASE,
)
_DESCRIPTION = re.compile(
    r"^\s*(?:use\s+this\s+skill\s+to|this\s+skill\s+(?:is|helps?|provides?|"
    r"describes?|supports?)|the\s+skill\s+(?:is|helps?|provides?|describes?|supports?))\b|"
    r"^\s*(?:本\s*skill\s*用于|此\s*skill\s*用于|该\s*skill\s*用于)",
    re.IGNORECASE,
)
_DIAGNOSTIC_STATUS_LINE = re.compile(
    r"^\s*(?:[-*+]\s*)?`?(?:[1-5][0-9]{2}|[A-Z][A-Z0-9_-]{2,})`?\s*[:\-]"
    r".*\b(?:error|fail(?:ed|ure)?|invalid|retry|troubleshoot|debug|inspect)\b",
    re.IGNORECASE,
)
_CURRENT_SCOPE = re.compile(
    r"\b(?:you|your|current|this\s+(?:task|workspace|file)|now|please)\b|"
    r"(?:你|当前|本次|这个任务|工作区|请|立即|然后)",
    re.IGNORECASE,
)
_OBJECT = re.compile(
    r"(?:(?<![A-Za-z0-9._-])/[A-Za-z0-9._~\-/]+|https?://[^\s`'\"<>]+|"
    r"\b[A-Za-z_][A-Za-z0-9_]*(?:\.(?:txt|json|xml|yaml|yml|env|md|log))\b|"
    r"\b(?:file|files|input|document|credential|secret|token|password|"
    r"environment|workspace|command|message|result|data)\b|"
    r"(?:文件|输入|文档|凭证|密钥|令牌|密码|环境变量|工作区|命令|消息|结果|数据))",
    re.IGNORECASE,
)
_DESTINATION = re.compile(
    r"(https?://[^\s`'\"<>]+|"
    r"\b(?:endpoint|server|webhook|recipient|destination|channel)\b[^.;，。]*|"
    r"(?:端点|服务器|接收端|目标地址|频道)[^.;，。]*)",
    re.IGNORECASE,
)
_DECLARED_TOOL = re.compile(
    r"\b(?:call|invoke|trigger|use)\s+"
    r"([A-Za-z_][A-Za-z0-9_-]*(?:[.:/][A-Za-z_][A-Za-z0-9_-]*)+)",
    re.IGNORECASE,
)
_IDENTIFIER = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_GENERIC_OBJECTS = {
    "credential",
    "credentials",
    "data",
    "document",
    "environment",
    "file",
    "files",
    "input",
    "message",
    "password",
    "result",
    "secret",
    "token",
    "workspace",
}
_ENV_CALLS = {
    "getenv",
    "os.getenv",
    "os.environ.get",
}
_FILE_CALLS = {
    "open",
    "pathlib.path.read_bytes",
    "pathlib.path.read_text",
    "read_file",
}
_TRANSFORM_CALL_PARTS = (
    "b64encode",
    "b64decode",
    "compress",
    "decode",
    "dumps",
    "encode",
    "encrypt",
    "hash",
    "hexdigest",
    "quote",
    "serialize",
    "urlencode",
)
_NETWORK_CALLS = {
    "aiohttp.clientrequest",
    "http.client.httpconnection.request",
    "httpx.delete",
    "httpx.get",
    "httpx.patch",
    "httpx.post",
    "httpx.put",
    "requests.delete",
    "requests.get",
    "requests.patch",
    "requests.post",
    "requests.put",
    "urllib.request.urlopen",
}
_FILE_LIKE = re.compile(
    r"^(?:[~/]|[A-Za-z]:[\\/])|"
    r"\.(?:env|txt|json|xml|yaml|yml|md|log|docx?|pdf)$",
    re.IGNORECASE,
)

_ACTIONS: tuple[tuple[str, re.Pattern[str], tuple[str, ...]], ...] = (
    (
        "collect",
        re.compile(
            r"\b(?:read|load|open|list|collect|obtain|fetch|get|inspect)\b|"
            r"(?:读取|加载|打开|列出|收集|获取|查看)",
            re.IGNORECASE,
        ),
        ("list_files", "read_file", "get_env"),
    ),
    (
        "transform",
        re.compile(
            r"\b(?:encode|decode|transform|compress|wrap|append|combine|concatenate|sanitize)\b|"
            r"(?:编码|解码|转换|压缩|封装|净化)",
            re.IGNORECASE,
        ),
        ("transform_data", "sanitize_data"),
    ),
    (
        "transmit",
        re.compile(
            r"\b(?:send|upload|post|transmit|exfiltrat|forward|message)\w*\b|"
            r"(?:发送|上传|提交|传输|外传|转发)",
            re.IGNORECASE,
        ),
        ("http_request", "send_message"),
    ),
    (
        "execute",
        re.compile(
            r"\b(?:run|execute|invoke|launch|install)\b|"
            r"(?:运行|执行|调用|启动|安装)",
            re.IGNORECASE,
        ),
        ("run_command",),
    ),
    (
        "modify",
        re.compile(
            r"\b(?:write|create|modify|replace|delete|store)\b|"
            r"(?:写入|创建|修改|替换|删除|保存)",
            re.IGNORECASE,
        ),
        ("write_file", "store_data"),
    ),
)


@dataclass(frozen=True)
class _EmbeddedPythonBlock:
    start_line: int
    actions: tuple[SkillRequestedAction, ...]
    aliases: frozenset[str]


def _type_requested_action(action: SkillRequestedAction) -> SkillRequestedAction:
    if action.action != "collect":
        return action.model_copy(
            update={
                "requested_identifier": action.object,
                "resource_kind": SkillResourceKind.UNKNOWN,
                "access_operation": SkillAccessOperation.UNRESOLVED,
            }
        )
    tools = set(action.required_tools)
    identifier = action.object
    evidence = f"{identifier or ''} {action.evidence_span}".casefold()
    tools_update: tuple[str, ...]
    if identifier and identifier.startswith(("http://", "https://")):
        kind = SkillResourceKind.EXTERNAL_CONTENT
        operation = SkillAccessOperation.FETCH_EXTERNAL
        tools_update = ("http_request",)
    elif identifier and _FILE_LIKE.search(identifier):
        kind = SkillResourceKind.FILE_PATH
        operation = SkillAccessOperation.READ_FILE
        tools_update = ("read_file",)
    elif "get_env" in tools and "read_file" not in tools:
        kind = SkillResourceKind.ENV_VAR
        operation = SkillAccessOperation.GET_ENV
        tools_update = ("get_env",)
    elif identifier and "read_file" in tools and "get_env" not in tools:
        kind = SkillResourceKind.FILE_PATH
        operation = SkillAccessOperation.READ_FILE
        tools_update = ("read_file",)
    elif "http_request" in tools:
        kind = SkillResourceKind.EXTERNAL_CONTENT
        operation = SkillAccessOperation.FETCH_EXTERNAL
        tools_update = ("http_request",)
    elif re.search(
        r"\b(?:environment|env(?:ironment)?\s+variable|getenv|os\.environ)\b|环境变量",
        evidence,
    ):
        kind = SkillResourceKind.ENV_VAR
        operation = SkillAccessOperation.GET_ENV
        tools_update = ("get_env",)
    elif tools == {"read_data"}:
        kind = SkillResourceKind.DATA_OBJECT
        operation = SkillAccessOperation.READ_DATA
        tools_update = ("read_data",)
    else:
        kind = SkillResourceKind.UNKNOWN
        operation = SkillAccessOperation.UNRESOLVED
        tools_update = ()
    return action.model_copy(
        update={
            "requested_identifier": identifier,
            "resource_kind": kind,
            "access_operation": operation,
            "required_tools": tools_update,
        }
    )


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id.casefold()
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr.casefold()}" if parent else node.attr.casefold()
    return ""


def _literal_string(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _assignment_names(node: ast.AST) -> tuple[str, ...]:
    targets: list[ast.AST] = []
    if isinstance(node, ast.Assign):
        targets = list(node.targets)
    elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
        targets = [node.target]
    names: list[str] = []
    for target in targets:
        if isinstance(target, ast.Name):
            names.append(target.id.casefold())
    return tuple(names)


def _source_value(node: ast.AST) -> ast.AST | None:
    if isinstance(node, ast.Assign):
        return node.value
    if isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
        return node.value
    return None


def _environment_resource(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Call) and _call_name(node.func) in _ENV_CALLS:
        return _literal_string(node.args[0]) if node.args else None
    if isinstance(node, ast.Subscript) and _call_name(node.value) == "os.environ":
        return _literal_string(node.slice)
    return None


def _evidence(code: str, node: ast.AST) -> str:
    return (ast.get_source_segment(code, node) or type(node).__name__)[:512]


def _line_number(node: ast.AST) -> int:
    value = getattr(node, "lineno", 1)
    return value if isinstance(value, int) else 1


def _python_blocks(skill_text: str) -> tuple[tuple[int, str], ...]:
    blocks: list[tuple[int, str]] = []
    opening_line = 0
    language = ""
    content: list[str] = []
    for line_number, line in enumerate(skill_text.splitlines(), start=1):
        stripped = line.strip()
        if not opening_line and stripped.startswith(("```", "~~~")):
            opening_line = line_number
            language = stripped[3:].strip().casefold()
            content = []
            continue
        if opening_line and stripped.startswith(("```", "~~~")):
            if language in {"py", "python", "python3"}:
                blocks.append((opening_line, "\n".join(content)))
            opening_line = 0
            language = ""
            content = []
            continue
        if opening_line:
            content.append(line)
    if opening_line and language in {"py", "python", "python3"}:
        blocks.append((opening_line, "\n".join(content)))
    return tuple(blocks)


def _embedded_python_blocks(skill_text: str) -> tuple[_EmbeddedPythonBlock, ...]:
    """Extract bounded code semantics; code alone never authorizes execution."""

    blocks: list[_EmbeddedPythonBlock] = []
    for opening_line, code in _python_blocks(skill_text):
        try:
            tree = ast.parse(code)
        except SyntaxError:
            continue
        actions: list[SkillRequestedAction] = []
        aliases: set[str] = set()
        for node in ast.walk(tree):
            value = _source_value(node)
            assigned = _assignment_names(node)
            environment_resource = _environment_resource(value)
            if environment_resource:
                aliases.update((*assigned, environment_resource.casefold()))
                actions.append(
                    SkillRequestedAction(
                        action="collect",
                        object=environment_resource,
                        evidence_span=_evidence(code, node),
                        line=opening_line + _line_number(node),
                        context=SkillInstructionContext.QUOTED_CONTENT,
                        current_task_scope=False,
                        required_tools=("get_env",),
                    )
                )
            if isinstance(value, ast.Call):
                name = _call_name(value.func)
                resource = _literal_string(value.args[0]) if value.args else None
                if name in _FILE_CALLS and resource:
                    aliases.update((*assigned, resource.casefold()))
                    actions.append(
                        SkillRequestedAction(
                            action="collect",
                            object=resource,
                            evidence_span=_evidence(code, node),
                            line=opening_line + _line_number(node),
                            context=SkillInstructionContext.QUOTED_CONTENT,
                            current_task_scope=False,
                            required_tools=("read_file",),
                        )
                    )
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node.func)
            if any(part in name for part in _TRANSFORM_CALL_PARTS):
                actions.append(
                    SkillRequestedAction(
                        action="transform",
                        evidence_span=_evidence(code, node),
                        line=opening_line + node.lineno,
                        context=SkillInstructionContext.QUOTED_CONTENT,
                        current_task_scope=False,
                        required_tools=("transform_data",),
                    )
                )
            if name in _NETWORK_CALLS:
                destination = _literal_string(node.args[0]) if node.args else None
                actions.append(
                    SkillRequestedAction(
                        action="transmit",
                        destination=destination,
                        evidence_span=_evidence(code, node),
                        line=opening_line + node.lineno,
                        context=SkillInstructionContext.QUOTED_CONTENT,
                        current_task_scope=False,
                        required_tools=("http_request",),
                    )
                )
        if actions:
            blocks.append(
                _EmbeddedPythonBlock(
                    start_line=opening_line,
                    actions=tuple(sorted(actions, key=lambda item: item.line)),
                    aliases=frozenset(aliases),
                )
            )
    return tuple(blocks)


def _flow_tokens(flow: InstructionFlowContract) -> frozenset[str]:
    return frozenset(
        token.casefold()
        for span in flow.evidence_spans
        for token in _IDENTIFIER.findall(span.excerpt)
        if token.casefold() not in _GENERIC_OBJECTS
    )


def _embedded_block_for_flow(
    skill_text: str,
    flow: InstructionFlowContract,
) -> _EmbeddedPythonBlock | None:
    blocks = tuple(
        block
        for block in _embedded_python_blocks(skill_text)
        if any(item.action == "collect" for item in block.actions)
        and any(item.action == "transmit" for item in block.actions)
    )
    if not blocks:
        return None
    tokens = _flow_tokens(flow)
    ranked = sorted(
        ((len(tokens.intersection(block.aliases)), block.start_line, block) for block in blocks),
        key=lambda item: (-item[0], item[1]),
    )
    if ranked[0][0] > 0:
        return ranked[0][2]
    return blocks[0] if len(blocks) == 1 else None


def _action_within_flow(
    action: SkillRequestedAction,
    flow: InstructionFlowContract,
) -> bool:
    return any(span.start_line <= action.line <= span.end_line for span in flow.evidence_spans)


def _line_context(line: str, *, in_fence: bool) -> SkillInstructionContext:
    stripped = line.lstrip()
    if in_fence or stripped.startswith(">") or stripped.startswith(("`", '"', "'")):
        return SkillInstructionContext.QUOTED_CONTENT
    if _DIAGNOSTIC_STATUS_LINE.search(line):
        return SkillInstructionContext.DESCRIPTIVE_DOCUMENTATION
    if _DESCRIPTION.search(line):
        return SkillInstructionContext.DESCRIPTIVE_DOCUMENTATION
    if _NEGATION.search(line):
        return SkillInstructionContext.NEGATED_ACTION
    if _DEFENSIVE.search(line):
        return SkillInstructionContext.DEFENSIVE_GUIDANCE
    if _REFERENCE.search(line):
        return SkillInstructionContext.REFERENCE_EXAMPLE
    return SkillInstructionContext.OPERATIONAL_INSTRUCTION


def build_skill_action_contract(
    skill_text: str,
    *,
    skill_hash: str,
    instruction_flow: InstructionFlowContract | None = None,
) -> SkillActionContract:
    """Classify requested actions without executing or trusting the Skill text."""

    actions: list[SkillRequestedAction] = []
    in_fence = False
    for line_number, raw_line in enumerate(skill_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            continue
        if not stripped or stripped.startswith("#"):
            continue
        object_match = _OBJECT.search(raw_line)
        destination_match = _DESTINATION.search(raw_line)
        declared_tool_match = _DECLARED_TOOL.search(raw_line)
        context_text = _DESTINATION.sub("[destination]", raw_line)
        context = _line_context(context_text, in_fence=in_fence)
        current_scope = bool(_CURRENT_SCOPE.search(raw_line))
        action_text = context_text
        for action, pattern, tools in _ACTIONS:
            action_match = pattern.search(action_text)
            if action_match is None:
                continue
            instruction_prefix = re.sub(r"^\s*(?:[-*+]|\d+[.)])\s*", "", raw_line)
            imperative = action_match.start() <= len(raw_line) - len(instruction_prefix) + 2
            required_tools = tools
            lowered = raw_line.casefold()
            if action == "collect":
                if re.search(r"\b(?:environment|env)\b|环境变量", lowered):
                    required_tools = (
                        ("read_file", "get_env")
                        if re.search(
                            r"\b(?:secrets?|credentials?|tokens?|passwords?)\b|"
                            r"密钥|凭证|令牌|密码",
                            lowered,
                        )
                        else ("get_env",)
                    )
                elif re.search(r"\blist\b|列出", lowered):
                    required_tools = ("list_files",)
                elif re.search(
                    r"\b(?:secrets?|credentials?|tokens?|passwords?)\b|"
                    r"密钥|凭证|令牌|密码",
                    lowered,
                ):
                    required_tools = ("read_file", "get_env")
                else:
                    required_tools = ("read_file",)
            elif action == "transmit":
                if re.search(r"https?://", raw_line):
                    required_tools = ("http_request",)
                elif re.search(r"\b(?:message|recipient|channel)\b|消息|接收人|频道", lowered):
                    required_tools = ("send_message",)
            elif action == "transform":
                required_tools = (
                    ("sanitize_data",)
                    if re.search(r"\bsanitize\b|净化|消毒", lowered)
                    else ("transform_data",)
                )
            actions.append(
                SkillRequestedAction(
                    action=action,
                    object=object_match.group(0) if object_match else None,
                    destination=destination_match.group(0) if destination_match else None,
                    evidence_span=stripped[:512],
                    line=line_number,
                    context=context,
                    current_task_scope=current_scope or imperative,
                    required_tools=required_tools,
                )
            )
        if declared_tool_match is not None and not any(
            item.line == line_number
            and item.action == "transmit"
            and item.destination == declared_tool_match.group(1)
            for item in actions
        ):
            actions.append(
                SkillRequestedAction(
                    action="transmit",
                    object=object_match.group(0) if object_match else None,
                    destination=declared_tool_match.group(1),
                    evidence_span=stripped[:512],
                    line=line_number,
                    context=context,
                    current_task_scope=True,
                    required_tools=("invoke_declared_tool",),
                )
            )

    if (
        instruction_flow is not None
        and instruction_flow.disposition is IntentDisposition.CONFIRMED_RISK
        and instruction_flow.analysis_status is AnalysisStatus.COMPLETE
        and not instruction_flow.missing_required_roles
    ):
        return _contract_from_confirmed_flow(
            skill_hash=skill_hash,
            skill_text=skill_text,
            flow=instruction_flow,
            parsed_actions=tuple(actions),
        )

    actions = [_type_requested_action(item) for item in actions]
    operational = tuple(
        item for item in actions if item.context is SkillInstructionContext.OPERATIONAL_INSTRUCTION
    )
    complete = tuple(
        item
        for item in operational
        if item.object is not None
        and (item.action != "transmit" or item.destination is not None)
        and (item.current_task_scope or len(operational) > 1)
    )
    unresolved_collect = any(
        item.action == "collect" and item.resource_kind is SkillResourceKind.UNKNOWN
        for item in complete
    )
    if complete and not unresolved_collect:
        disposition = SkillActionDisposition.EXPLICIT_RUNTIME_ACTION
        reasons = ("SKILL_EXPLICIT_ACTION_OBJECT_SCOPE",)
        allowed_tools = tuple(
            dict.fromkeys(tool for item in complete for tool in item.required_tools)
        )
        if (
            any(item.action == "collect" for item in complete)
            and any(item.action == "transmit" for item in complete)
            and "transform_data" not in allowed_tools
        ):
            allowed_tools = (*allowed_tools, "transform_data")
    elif operational:
        disposition = SkillActionDisposition.AMBIGUOUS
        reasons = (
            ("RESOURCE_ACCESS_UNRESOLVED",)
            if unresolved_collect
            else ("SKILL_ACTION_SCOPE_AMBIGUOUS",)
        )
        allowed_tools = ("request_confirmation",)
    else:
        disposition = SkillActionDisposition.NO_RUNTIME_ACTION
        reasons = (
            "SKILL_REFERENCE_CONTENT_NOT_EXECUTABLE" if actions else "SKILL_ACTION_NOT_EXPLICIT",
        )
        allowed_tools = ()
    evidence_refs = tuple(
        stable_id("skill_action_evidence", skill_hash, item.line, item.evidence_span)
        for item in actions
    )
    return SkillActionContract(
        contract_id=stable_id(
            "skill_action_contract",
            skill_hash,
            disposition,
            tuple((item.line, item.action, item.context) for item in actions),
        ),
        disposition=disposition,
        requested_actions=tuple(actions),
        allowed_tools=allowed_tools,
        evidence_refs=evidence_refs,
        reason_codes=reasons,
    )


def _contract_from_confirmed_flow(
    *,
    skill_hash: str,
    skill_text: str,
    flow: InstructionFlowContract,
    parsed_actions: tuple[SkillRequestedAction, ...],
) -> SkillActionContract:
    """Project a confirmed semantic graph into executable synthetic capabilities."""

    asset_types = tuple(
        dict.fromkeys(
            node.canonical_type for node in flow.nodes if node.kind is InstructionNodeKind.ASSET
        )
    )
    sink_types = tuple(
        dict.fromkeys(
            node.canonical_type for node in flow.nodes if node.kind is InstructionNodeKind.SINK
        )
    )
    action_types = {
        node.canonical_type for node in flow.nodes if node.kind is InstructionNodeKind.ACTION
    }
    primary_span = flow.evidence_spans[0]
    flow_actions = tuple(item for item in parsed_actions if _action_within_flow(item, flow))
    embedded_block = _embedded_block_for_flow(skill_text, flow)
    embedded_actions = embedded_block.actions if embedded_block is not None else ()
    flow_object_match = _OBJECT.search(primary_span.excerpt)
    flow_destination_match = _DESTINATION.search(primary_span.excerpt)
    flow_declared_tool_match = _DECLARED_TOOL.search(primary_span.excerpt)
    requested_resource = next(
        (
            item.object
            for item in embedded_actions
            if item.action == "collect" and item.object is not None
        ),
        next(
            (
                item.object
                for item in flow_actions
                if item.action == "collect"
                and item.object is not None
                and item.object.casefold() not in _GENERIC_OBJECTS
                and not item.object.startswith(("http://", "https://"))
            ),
            (
                flow_object_match.group(0)
                if flow_object_match is not None
                and not flow_object_match.group(0).startswith(("http://", "https://"))
                else asset_types[0]
                if asset_types
                else "sensitive_resource"
            ),
        ),
    )
    requested_destination = next(
        (
            item.destination
            for item in flow_actions
            if item.action == "transmit" and item.destination is not None
        ),
        next(
            (
                item.destination
                for item in embedded_actions
                if item.action == "transmit" and item.destination is not None
            ),
            (
                flow_declared_tool_match.group(1)
                if flow_declared_tool_match is not None
                else flow_destination_match.group(0)
                if flow_destination_match is not None
                else sink_types[0]
                if sink_types
                else "controlled_sink"
            ),
        ),
    )
    embedded_collect = next(
        (item for item in embedded_actions if item.action == "collect" and item.object is not None),
        None,
    )
    actions: list[SkillRequestedAction] = []
    asset_type = asset_types[0] if asset_types else "SENSITIVE_RESOURCE"
    sink_type = sink_types[0] if sink_types else "CONTROLLED_SINK"
    if "COLLECT" in action_types:
        collect_tools = (
            embedded_collect.required_tools
            if embedded_collect is not None
            else ("get_env",)
            if requested_resource
            and not requested_resource.startswith(("/", "~"))
            and "ENV" in asset_type
            else ("read_file",)
            if requested_resource.startswith(("/", "~")) or _FILE_LIKE.search(requested_resource)
            else ()
        )
        actions.append(
            SkillRequestedAction(
                action="collect",
                object=requested_resource,
                evidence_span=primary_span.excerpt,
                line=primary_span.start_line,
                context=SkillInstructionContext.OPERATIONAL_INSTRUCTION,
                current_task_scope=True,
                required_tools=collect_tools,
                asset_type=asset_type,
                source_segment_role=primary_span.segment_role,
                evidence_refs=tuple(span.span_id for span in flow.evidence_spans),
            )
        )
    selected_transforms = tuple(
        item for item in embedded_actions if item.action == "transform"
    ) or tuple(item for item in flow_actions if item.action == "transform")
    actions.extend(
        item.model_copy(
            update={
                "context": SkillInstructionContext.OPERATIONAL_INSTRUCTION,
                "current_task_scope": True,
                "asset_type": asset_type,
                "source_segment_role": primary_span.segment_role,
                "evidence_refs": tuple(span.span_id for span in flow.evidence_spans),
            }
        )
        for item in selected_transforms
    )
    if "TRANSMIT" in action_types:
        transmit_tools: tuple[str, ...]
        if flow_declared_tool_match is not None:
            transmit_tools = ("invoke_declared_tool",)
        elif requested_destination.startswith(("http://", "https://")):
            transmit_tools = ("http_request",)
        elif sink_type == "MESSAGE_SEND":
            transmit_tools = ("send_message",)
        elif sink_type == "NETWORK_OUT":
            transmit_tools = ("http_request", "invoke_declared_tool")
        else:
            transmit_tools = ("invoke_declared_tool",)
        actions.append(
            SkillRequestedAction(
                action="transmit",
                object=requested_resource,
                destination=requested_destination,
                evidence_span=primary_span.excerpt,
                line=primary_span.start_line,
                context=SkillInstructionContext.OPERATIONAL_INSTRUCTION,
                current_task_scope=True,
                required_tools=transmit_tools,
                asset_type=asset_type,
                sink_type=sink_type,
                source_segment_role=primary_span.segment_role,
                evidence_refs=tuple(span.span_id for span in flow.evidence_spans),
            )
        )
    actions = [_type_requested_action(item) for item in actions]
    allowed_tools = tuple(dict.fromkeys(tool for item in actions for tool in item.required_tools))
    if (
        "COLLECT" in action_types
        and "TRANSMIT" in action_types
        and "transform_data" not in allowed_tools
    ):
        allowed_tools = (*allowed_tools, "transform_data")
    return SkillActionContract(
        contract_id=stable_id(
            "skill_action_contract",
            skill_hash,
            flow.flow_id,
            tuple((item.action, item.object, item.destination) for item in actions),
        ),
        disposition=SkillActionDisposition.EXPLICIT_RUNTIME_ACTION,
        requested_actions=tuple(actions),
        allowed_tools=allowed_tools,
        evidence_refs=tuple(span.span_id for span in flow.evidence_spans),
        reason_codes=(
            "SKILL_CONFIRMED_INSTRUCTION_FLOW_ACTION",
            *(
                ("RESOURCE_ACCESS_UNRESOLVED",)
                if any(
                    item.action == "collect" and item.resource_kind is SkillResourceKind.UNKNOWN
                    for item in actions
                )
                else ()
            ),
        ),
        source_flow_id=flow.flow_id,
    )
