# Shared foundation (M00)

`English` · [中文](README_zh.md) · Parent: [security_pipeline](../README.md)

The frozen architecture of the pipeline: the authoritative module registry, the canonical
terminology, and the dependency rules that every other module is validated against. M00
plans execution; it never runs a detector.

## Contents

| File | Purpose |
| --- | --- |
| `dependencies.py` | `topological_runtime_order`, `validate_architecture` — the module registry, ownership, data-contract endpoints, and acyclic runtime dependencies |
| `enums.py` | Canonical terms: `ModuleId`, `TargetType`, `ImplementationStatus`, `TaintState`, `TaintStepKind`, `ProofStatus` |
| `orchestrator.py` | `PipelinePlanner`, `ArchitectureError` — plans the order without executing an unimplemented module |
| [`contracts/`](contracts/README.md) | Cross-module public contracts |

## Notes

- The registry is the single source of truth for module IDs and ownership; a module that is
  not registered cannot be scheduled or reported.
- Dependency validation is acyclic and fail-closed: a new edge that would create a cycle
  breaks the build rather than being resolved at runtime.
- `ImplementationStatus` is honest by design — scaffolding is not an implementation claim.
