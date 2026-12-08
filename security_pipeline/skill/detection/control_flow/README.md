# Control-flow providers

`English` · [中文](README_zh.md) · Parent: [detection](../README.md)

A language-neutral control-flow graph interface. Consumers ask for a CFG and receive blocks
and edges; they never touch an AST node, so adding a language does not change the analysis.

## Contents

| File | Purpose |
| --- | --- |
| `base.py` | `ControlFlowGraph`, `BasicBlock`, `ControlEdge`, `TerminatorKind`, `ControlEdgeKind`, `ControlFlowProvider` |
| `registry.py` | `ControlFlowRegistry` — provider lookup with explicit unsupported-capability results |
| [`providers/`](providers/README.md) | Built-in providers |

## Notes

- A missing provider produces an explicit "unsupported" result that downstream code must
  handle; it never silently falls back to a linear approximation.
- Graphs are bounded in blocks and edges, and truncation is recorded, so a large target
  cannot silently change a reachability conclusion.
- The interface carries no Python-specific concept (`try`, `except`, generator), only
  terminators and edges.
