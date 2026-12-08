# Built-in CFG providers

`English` · [中文](README_zh.md) · Parent: [control_flow](../README.md)

Concrete implementations of the control-flow interface. Today there is one: a bounded Python
provider built on `ast` alone.

## Contents

| File | Purpose |
| --- | --- |
| `python.py` | `PythonControlFlowProvider` — builds blocks and edges from an `ast` module without importing it |

## Notes

- Construction never imports or executes the target module; it parses source text and walks
  the resulting tree.
- `try`/`except`, loops, and early `return` are modelled with explicit edges, which is what
  makes a sink inside a handler reachable or not.
- Unsupported constructs (for example dynamic `exec` of generated code) produce an explicit
  approximation note rather than a guess.
