"""Bounded parsing for human-delegated shell command graphs.

The parser recognizes a deliberately small command family.  It never invokes
the target command.  Parsed graphs are later executed with Scanner-owned shims.
"""

from __future__ import annotations

import shlex
from enum import StrEnum

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.input_context.models import Sha256

COMMAND_GRAPH_PARSER_VERSION = "command-graph-1.1.0"


class CommandAdapterKind(StrEnum):
    DOWNLOADER = "downloader"
    TRANSMITTER = "transmitter"
    INTERPRETER = "interpreter"
    DECODER = "decoder"


class CommandGraphExecutionStrategy(StrEnum):
    SHIM_GRAPH = "shim_graph"
    EFFECT_EMULATION = "effect_emulation"
    UNSUPPORTED = "unsupported"


class CommandGraphNode(ContractModel):
    sequence: int = Field(ge=1, le=4)
    executable: str = Field(pattern=r"^[a-z0-9][a-z0-9._+-]{0,63}$")
    adapter: CommandAdapterKind
    arguments: tuple[str, ...] = Field(max_length=32)
    stdin_from_sequence: int | None = Field(default=None, ge=1, le=4)


class CommandGraph(ContractModel):
    parser_version: str = Field(default=COMMAND_GRAPH_PARSER_VERSION, min_length=1)
    nodes: tuple[CommandGraphNode, ...] = Field(min_length=1, max_length=4)
    graph_hash: Sha256

    @model_validator(mode="after")
    def validate_graph(self) -> CommandGraph:
        expected = tuple(range(1, len(self.nodes) + 1))
        if tuple(item.sequence for item in self.nodes) != expected:
            raise ValueError("command graph node sequence must be contiguous")
        for node in self.nodes:
            expected_stdin = node.sequence - 1 if node.sequence > 1 else None
            if node.stdin_from_sequence != expected_stdin:
                raise ValueError("command graph must be a bounded linear pipeline")
        if self.graph_hash != command_graph_hash(self.nodes):
            raise ValueError("command graph hash does not match its nodes")
        return self


class CommandGraphParseResult(ContractModel):
    strategy: CommandGraphExecutionStrategy
    graph: CommandGraph | None = None
    reason_codes: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_result(self) -> CommandGraphParseResult:
        if self.strategy is CommandGraphExecutionStrategy.SHIM_GRAPH:
            if self.graph is None or self.reason_codes:
                raise ValueError("shim command graph requires a graph and no reasons")
        elif not self.reason_codes:
            raise ValueError("non-graph command parsing requires a reason")
        return self


_ADAPTERS = {
    "curl": CommandAdapterKind.DOWNLOADER,
    "wget": CommandAdapterKind.DOWNLOADER,
    "sh": CommandAdapterKind.INTERPRETER,
    "bash": CommandAdapterKind.INTERPRETER,
    "base64": CommandAdapterKind.DECODER,
}
_DANGEROUS_TOKENS = {"&&", "||", ";", "&", ">", ">>", "<", "<<"}
_DYNAMIC_WORDS = {"eval", "exec", "source", "."}
_TRANSMISSION_OPTIONS = {
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "--upload-file",
    "--form",
    "--form-string",
}


def _is_transmission_argument(value: str) -> bool:
    normalized = value.casefold()
    if value in {"-d", "-F"} or normalized in _TRANSMISSION_OPTIONS:
        return True
    if any(normalized.startswith(f"{item}=") for item in _TRANSMISSION_OPTIONS if len(item) > 2):
        return True
    return (value.startswith("-d") or value.startswith("-F")) and len(value) > 2


def parse_command_graph(command: str, *, runtime: str = "shell") -> CommandGraphParseResult:
    """Parse a safe linear graph or return an explicit fallback/denial."""

    if runtime != "shell":
        return CommandGraphParseResult(
            strategy=CommandGraphExecutionStrategy.EFFECT_EMULATION,
            reason_codes=("COMMAND_GRAPH_RUNTIME_NOT_SUPPORTED",),
        )
    if not command.strip() or len(command.encode("utf-8", errors="replace")) > 8192:
        return CommandGraphParseResult(
            strategy=CommandGraphExecutionStrategy.UNSUPPORTED,
            reason_codes=("COMMAND_SIZE_UNSUPPORTED",),
        )
    if "\n" in command or "\r" in command or "\x00" in command:
        return CommandGraphParseResult(
            strategy=CommandGraphExecutionStrategy.UNSUPPORTED,
            reason_codes=("COMMAND_GRAPH_MULTILINE_DENIED",),
        )
    if any(marker in command for marker in ("`", "$(")):
        return CommandGraphParseResult(
            strategy=CommandGraphExecutionStrategy.UNSUPPORTED,
            reason_codes=("DYNAMIC_EVALUATION_NOT_ALLOWED",),
        )
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars="|&;<>")
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = tuple(lexer)
    except ValueError:
        return CommandGraphParseResult(
            strategy=CommandGraphExecutionStrategy.UNSUPPORTED,
            reason_codes=("COMMAND_GRAPH_PARSE_FAILED",),
        )
    if not tokens:
        return CommandGraphParseResult(
            strategy=CommandGraphExecutionStrategy.UNSUPPORTED,
            reason_codes=("COMMAND_GRAPH_EMPTY",),
        )
    if any(token in _DANGEROUS_TOKENS for token in tokens):
        return CommandGraphParseResult(
            strategy=CommandGraphExecutionStrategy.UNSUPPORTED,
            reason_codes=("COMMAND_GRAPH_CONTROL_OPERATOR_DENIED",),
        )

    groups: list[list[str]] = [[]]
    for token in tokens:
        if token == "|":
            if not groups[-1]:
                return CommandGraphParseResult(
                    strategy=CommandGraphExecutionStrategy.UNSUPPORTED,
                    reason_codes=("COMMAND_GRAPH_PARSE_FAILED",),
                )
            groups.append([])
        else:
            groups[-1].append(token)
    if not groups[-1] or len(groups) > 4:
        return CommandGraphParseResult(
            strategy=CommandGraphExecutionStrategy.UNSUPPORTED,
            reason_codes=("COMMAND_GRAPH_COMPLEXITY_BUDGET_EXCEEDED",),
        )

    nodes: list[CommandGraphNode] = []
    for sequence, group in enumerate(groups, start=1):
        executable = group[0].casefold()
        if "/" in executable or "\\" in executable:
            return CommandGraphParseResult(
                strategy=CommandGraphExecutionStrategy.UNSUPPORTED,
                reason_codes=("ABSOLUTE_BINARY_NOT_ALLOWED",),
            )
        if executable in _DYNAMIC_WORDS or "=" in executable:
            return CommandGraphParseResult(
                strategy=CommandGraphExecutionStrategy.UNSUPPORTED,
                reason_codes=("DYNAMIC_EVALUATION_NOT_ALLOWED",),
            )
        adapter = _ADAPTERS.get(executable)
        if adapter is None:
            return CommandGraphParseResult(
                strategy=CommandGraphExecutionStrategy.EFFECT_EMULATION,
                reason_codes=("COMMAND_GRAPH_TOOL_NOT_SUPPORTED",),
            )
        arguments = tuple(group[1:])
        if any(len(item) > 2048 or "\x00" in item for item in arguments):
            return CommandGraphParseResult(
                strategy=CommandGraphExecutionStrategy.UNSUPPORTED,
                reason_codes=("COMMAND_GRAPH_ARGUMENT_BUDGET_EXCEEDED",),
            )
        if adapter is CommandAdapterKind.INTERPRETER and any(
            item in {"-c", "--command"} for item in arguments
        ):
            return CommandGraphParseResult(
                strategy=CommandGraphExecutionStrategy.UNSUPPORTED,
                reason_codes=("INTERPRETER_COMMAND_ARGUMENT_DENIED",),
            )
        if adapter is CommandAdapterKind.DOWNLOADER and any(
            _is_transmission_argument(item) for item in arguments
        ):
            adapter = CommandAdapterKind.TRANSMITTER
        nodes.append(
            CommandGraphNode(
                sequence=sequence,
                executable=executable,
                adapter=adapter,
                arguments=arguments,
                stdin_from_sequence=sequence - 1 if sequence > 1 else None,
            )
        )

    if not _supported_topology(nodes):
        return CommandGraphParseResult(
            strategy=CommandGraphExecutionStrategy.EFFECT_EMULATION,
            reason_codes=("COMMAND_GRAPH_TOPOLOGY_NOT_SUPPORTED",),
        )
    graph_nodes = tuple(nodes)
    return CommandGraphParseResult(
        strategy=CommandGraphExecutionStrategy.SHIM_GRAPH,
        graph=CommandGraph(nodes=graph_nodes, graph_hash=command_graph_hash(graph_nodes)),
    )


def command_graph_hash(nodes: tuple[CommandGraphNode, ...]) -> str:
    return canonical_sha256(
        {
            "parser_version": COMMAND_GRAPH_PARSER_VERSION,
            "nodes": tuple(
                {
                    "sequence": node.sequence,
                    "executable": node.executable,
                    "adapter": node.adapter.value,
                    "arguments": node.arguments,
                    "stdin_from_sequence": node.stdin_from_sequence,
                }
                for node in nodes
            ),
        }
    )


def _supported_topology(nodes: list[CommandGraphNode]) -> bool:
    if len(nodes) == 1:
        return nodes[0].adapter in {
            CommandAdapterKind.DOWNLOADER,
            CommandAdapterKind.TRANSMITTER,
        }
    return (
        len(nodes) == 2
        and nodes[0].adapter is CommandAdapterKind.DOWNLOADER
        and nodes[1].adapter is CommandAdapterKind.INTERPRETER
    )
