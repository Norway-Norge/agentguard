# MCP taint model

`English` · [中文](README_zh.md) · Parent: [mcp](../README.md)

The data-flow vocabulary the MCP taint engine consumes: where untrusted data enters, where
it lands, what may transform it, and how much confidence each treatment earns.

## Contents

| File | Purpose |
| --- | --- |
| `sources.yaml` | Tool arguments, environment, configuration, remote responses |
| `sinks.yaml` | Command execution, file writes, network egress, credential reads |
| `transforms.yaml` | Encodings and conversions that must preserve labels |
| `guards.yaml` | Precondition checks that constrain a sink |
| `sanitizers.yaml` | Sink-specific sanitizers and the proof they must carry |
| `declassifiers.yaml` | Explicit, auditable label removal |
| `summaries.yaml` | Inter-procedural summary shapes the analyser may inline |
| `risk_matrix.yaml` | Versioned severity per source×sink class |

## Notes

- A treatment is only valid for the sink it names; a sanitizer for a different sink has no
  effect.
- Transforms never reduce risk. Only a sink-specific sanitizer or an explicit declassifier
  can.
- Every class here must appear in the risk matrix, otherwise the registry rejects the
  bundle.
