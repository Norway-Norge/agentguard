# Skill taint model

`English` · [中文](README_zh.md) · Parent: [static](../README.md)

The data-flow vocabulary for Skill analysis, mirroring the MCP model so that one taint-path
contract can describe both.

## Contents

| File | Purpose |
| --- | --- |
| `sources.yaml` | Untrusted entry points: tool output, user input, file content, environment, network |
| `sinks.yaml` | Command execution, file writes, network egress, credential access |
| `transforms.yaml` | Encodings and conversions that must preserve labels |
| `guards.yaml` | Precondition checks that constrain a sink |
| `sanitizers.yaml` | Sink-specific sanitizers and their proof requirements |
| `declassifiers.yaml` | Explicit, auditable label removal |
| `summaries.yaml` | Bounded function-summary shapes for registered flow patterns |
| `risk_matrix.yaml` | Versioned severity per source×sink class |
| `runtime.json` | The runtime form of the same data, loaded by the taint engine |

## Notes

- A guard or sanitizer is only credited for the sink it protects; a mismatch leaves the
  label untouched.
- An unmodelled call reaching a sink yields an `UNKNOWN` label with a reason, which is
  reported as unresolved rather than safe.
- `runtime.json` and the YAML files must agree; the loader validates both and rejects a
  bundle where they diverge.
