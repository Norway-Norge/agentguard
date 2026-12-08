"""Bounded Python CFG construction without importing or executing target code."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.enums import CapabilityStatus, PathReachability
from agentshield.agentguard.security_pipeline.skill.detection.control_flow.base import (
    BasicBlock,
    ControlEdge,
    ControlEdgeKind,
    ControlFlowGraph,
    TerminatorKind,
)


class _Builder:
    def __init__(self, unit_id: str) -> None:
        self.unit_id = unit_id
        self.blocks: list[BasicBlock] = []
        self.edges: list[ControlEdge] = []
        self.counter = 0

    def block(
        self, node: ast.AST | None, kind: str, terminator: TerminatorKind = TerminatorKind.NONE
    ) -> str:
        self.counter += 1
        line = getattr(node, "lineno", 0) if node is not None else 0
        end = getattr(node, "end_lineno", line) if node is not None else line
        block_id = stable_id("cfg_block", self.unit_id, self.counter, line, kind)
        self.blocks.append(
            BasicBlock(
                block_id=block_id,
                start_line=line,
                end_line=end,
                statement_kind=kind,
                terminator=terminator,
            )
        )
        return block_id

    def edge(
        self,
        source: str,
        destination: str,
        kind: ControlEdgeKind = ControlEdgeKind.NEXT,
        condition: str | None = None,
    ) -> None:
        self.edges.append(
            ControlEdge(
                edge_id=stable_id("cfg_edge", source, destination, kind),
                source_block_id=source,
                destination_block_id=destination,
                kind=kind,
                condition_summary=condition,
            )
        )

    def sequence(self, statements: list[ast.stmt], incoming: set[str]) -> _Exits:
        exits = _Exits(normal=set(incoming))
        for statement in statements:
            if not exits.normal:
                self._statement(statement, set())
                continue
            statement_exits = self._statement(statement, exits.normal)
            exits.normal = statement_exits.normal
            exits.breaks.update(statement_exits.breaks)
            exits.continues.update(statement_exits.continues)
            exits.returns.update(statement_exits.returns)
            exits.raises.update(statement_exits.raises)
        return exits

    def _statement(self, statement: ast.stmt, incoming: set[str]) -> _Exits:
        if isinstance(statement, ast.If):
            condition = self.block(statement.test, "If")
            for source in incoming:
                self.edge(source, condition)
            constant = statement.test.value if isinstance(statement.test, ast.Constant) else None
            body_entry = self.block(None, "IfTrue")
            else_entry = self.block(None, "IfFalse")
            summary = ast.dump(statement.test)
            if constant is not False:
                self.edge(condition, body_entry, ControlEdgeKind.TRUE, summary)
            if constant is not True:
                self.edge(condition, else_entry, ControlEdgeKind.FALSE, summary)
            body = self.sequence(statement.body, {body_entry})
            other = self.sequence(statement.orelse, {else_entry})
            return body.merged(other)
        if isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
            condition = self.block(statement, type(statement).__name__)
            for source in incoming:
                self.edge(source, condition)
            body_entry = self.block(None, "LoopBody")
            exhausted = self.block(None, "LoopExhausted")
            after = self.block(None, "LoopExit")
            constant = (
                statement.test.value
                if isinstance(statement, ast.While) and isinstance(statement.test, ast.Constant)
                else None
            )
            if constant is not False:
                self.edge(condition, body_entry, ControlEdgeKind.TRUE)
            if constant is not True:
                self.edge(condition, exhausted, ControlEdgeKind.FALSE)
            body = self.sequence(statement.body, {body_entry})
            for source in body.normal | body.continues:
                self.edge(source, condition, ControlEdgeKind.LOOP)
            for source in body.breaks:
                self.edge(source, after)
            loop_else = self.sequence(statement.orelse, {exhausted})
            for source in loop_else.normal:
                self.edge(source, after)
            return _Exits(
                normal={after},
                breaks=set(loop_else.breaks),
                continues=set(loop_else.continues),
                returns=body.returns | loop_else.returns,
                raises=body.raises | loop_else.raises,
            )
        if isinstance(statement, ast.Try):
            try_block = self.block(statement, "Try")
            for source in incoming:
                self.edge(source, try_block)
            body = self.sequence(statement.body, {try_block})
            normal = self.sequence(statement.orelse, body.normal)
            combined = _Exits(
                normal=normal.normal,
                breaks=body.breaks | normal.breaks,
                continues=body.continues | normal.continues,
                returns=body.returns | normal.returns,
                raises=body.raises | normal.raises,
            )
            for handler in statement.handlers:
                handler_entry = self.block(handler, "ExceptHandler")
                self.edge(try_block, handler_entry, ControlEdgeKind.EXCEPTION)
                combined = combined.merged(self.sequence(handler.body, {handler_entry}))
            if not statement.finalbody:
                return combined
            final_entry = self.block(None, "Finally")
            all_sources = combined.all_blocks()
            for source in all_sources:
                self.edge(source, final_entry, ControlEdgeKind.FINALLY)
            final = self.sequence(statement.finalbody, {final_entry})
            had_normal = bool(combined.normal)
            return _Exits(
                normal=final.normal if had_normal else set(),
                breaks=final.breaks | (combined.breaks if final.normal else set()),
                continues=final.continues | (combined.continues if final.normal else set()),
                returns=final.returns | (combined.returns if final.normal else set()),
                raises=final.raises | (combined.raises if final.normal else set()),
            )
        if isinstance(statement, (ast.With, ast.AsyncWith)):
            with_block = self.block(statement, type(statement).__name__)
            for source in incoming:
                self.edge(source, with_block)
            return self.sequence(statement.body, {with_block})
        terminator = (
            TerminatorKind.RETURN
            if isinstance(statement, ast.Return)
            else TerminatorKind.RAISE
            if isinstance(statement, ast.Raise)
            else TerminatorKind.BREAK
            if isinstance(statement, ast.Break)
            else TerminatorKind.CONTINUE
            if isinstance(statement, ast.Continue)
            else TerminatorKind.NONE
        )
        block = self.block(statement, type(statement).__name__, terminator)
        for source in incoming:
            self.edge(source, block)
        if terminator is TerminatorKind.RETURN:
            return _Exits(returns={block})
        if terminator is TerminatorKind.RAISE:
            return _Exits(raises={block})
        if terminator is TerminatorKind.BREAK:
            return _Exits(breaks={block})
        if terminator is TerminatorKind.CONTINUE:
            return _Exits(continues={block})
        return _Exits(normal={block})


@dataclass
class _Exits:
    normal: set[str] = field(default_factory=set)
    breaks: set[str] = field(default_factory=set)
    continues: set[str] = field(default_factory=set)
    returns: set[str] = field(default_factory=set)
    raises: set[str] = field(default_factory=set)

    def merged(self, other: _Exits) -> _Exits:
        return _Exits(
            normal=self.normal | other.normal,
            breaks=self.breaks | other.breaks,
            continues=self.continues | other.continues,
            returns=self.returns | other.returns,
            raises=self.raises | other.raises,
        )

    def all_blocks(self) -> set[str]:
        return self.normal | self.breaks | self.continues | self.returns | self.raises


class PythonControlFlowProvider:
    language = "python"
    version = "python-cfg-1.2.0"

    def supports(self, language: str, version: str | None = None) -> bool:
        return language == self.language and (version is None or version.startswith("3"))

    def build(self, source: str, *, unit_id: str = "module") -> ControlFlowGraph:
        tree = ast.parse(source, filename=unit_id)
        builder = _Builder(unit_id)
        entry = builder.block(None, "ENTRY")
        exits = builder.sequence(tree.body, {entry})
        reachable = {entry}
        changed = True
        while changed:
            changed = False
            for edge in builder.edges:
                if edge.source_block_id in reachable and edge.destination_block_id not in reachable:
                    reachable.add(edge.destination_block_id)
                    changed = True
        blocks = tuple(
            block.model_copy(
                update={
                    "reachability": (
                        PathReachability.REACHABLE
                        if block.block_id in reachable
                        else PathReachability.UNREACHABLE
                    )
                }
            )
            for block in builder.blocks
        )
        exit_blocks = exits.all_blocks()
        if not exit_blocks:
            exit_blocks = {
                item.block_id
                for item in blocks
                if item.terminator in {TerminatorKind.RETURN, TerminatorKind.RAISE}
            }
        return ControlFlowGraph(
            graph_id=stable_id("cfg", unit_id, source),
            language=self.language,
            provider_version=self.version,
            capability_status=CapabilityStatus.SUPPORTED,
            entry_block_id=entry,
            exit_block_ids=tuple(sorted(exit_blocks)),
            blocks=blocks,
            edges=tuple(builder.edges),
        )

    def unreachable_lines(self, source: str, *, unit_id: str = "module") -> frozenset[int]:
        tree = ast.parse(source, filename=unit_id)
        statement_groups = [tree.body]
        statement_groups.extend(
            node.body
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        )
        unreachable: set[int] = set()
        for index, statements in enumerate(statement_groups):
            builder = _Builder(f"{unit_id}:scope:{index}")
            entry = builder.block(None, "ENTRY")
            builder.sequence(statements, {entry})
            reachable = {entry}
            changed = True
            while changed:
                changed = False
                for edge in builder.edges:
                    if (
                        edge.source_block_id in reachable
                        and edge.destination_block_id not in reachable
                    ):
                        reachable.add(edge.destination_block_id)
                        changed = True
            unreachable.update(
                line
                for block in builder.blocks
                if block.block_id not in reachable
                for line in range(block.start_line, block.end_line + 1)
                if line > 0
            )
        return frozenset(unreachable)
