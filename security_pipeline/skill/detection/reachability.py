"""Language-neutral reachability projection helpers."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.common.enums import PathReachability
from agentshield.agentguard.security_pipeline.skill.detection.control_flow import ControlFlowGraph


def line_reachability(graph: ControlFlowGraph) -> dict[int, PathReachability]:
    result: dict[int, PathReachability] = {}
    for block in graph.blocks:
        for line in range(block.start_line, block.end_line + 1):
            if line <= 0:
                continue
            previous = result.get(line)
            if previous is PathReachability.REACHABLE:
                continue
            result[line] = block.reachability
    return result
