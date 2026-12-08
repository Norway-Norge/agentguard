# MCP dynamic runtime

`English` · [中文](README_zh.md) · Parent: [security_pipeline](../README.md)

The local, authorization-gated executor for MCP dynamic tests: it schedules jobs after a
static scan, prepares a container, runs a bounded probe, adjudicates the result through an
independent Oracle, and merges the evidence back into the decision. Everything here assumes
the target is untrusted and the authority is explicit.

## Contents

| File | Purpose |
| --- | --- |
| `application.py` | `DynamicMcpApplication` — post-static scheduling and query service |
| `worker.py` | `DynamicMcpWorker` — the independent Docker worker that claims and runs jobs |
| `probe.py` | Deterministic stdio probe; target output never controls probe flow |
| `entrypoint.py` | Resolves structured MCP entrypoints and conservative transport evidence |
| `sandbox.py` | Hardened Docker command construction (no shell interpolation) |
| `dependencies.py` | Container-only, fail-closed dependency preparation and import closures |
| `capabilities.py` | Read-only capability discovery for Docker and the runtime |
| `state_machine.py` | Pure, fail-closed job transitions |
| `storage.py` | SQLite persistence and atomic worker claims |
| `policy.py` | Argument-aware runtime policy (production enforcement and authorized scans) |
| `oracle.py` | `CompositeOracle` — independent adjudication of target-external observations |
| `injection_assessment.py` | Governed adjudication of instruction-like MCP tool output |
| `canary.py` | Task-scoped synthetic secrets for data-flow proof |
| `redecision.py` | Merges conclusive runtime evidence into the final decision |
| `artifacts.py` | Content-addressed evidence storage |
| `process_lock.py` | Cross-platform lock so only one worker runs per host |
| `cli.py` | Command line entrypoint for the worker |

## Rules

- No job runs without an authorization bound to the exact target, hash, profile, and window.
- The probe is deterministic and bounded: timeouts, oversized frames, and protocol errors are
  diagnostics, never a pass.
- A dynamic finding needs an independent Oracle observation. A target claiming success proves
  nothing.
- Rollback and cleanup are always attempted after permitted execution, and a cleanup failure
  is an explicit terminal state.
