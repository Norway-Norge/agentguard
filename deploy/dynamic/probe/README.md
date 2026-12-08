# Sandbox probes

`English` · [中文](README_zh.md) · Parent: [dynamic](../README.md)

Scanner-owned programs that run inside the sandbox and observe the target: MCP protocol
probes, ASGI helpers, the Python and Node event observers, the command-impact supervisor,
and the inert command shims. They are copied into the images, not installed as packages.

## Contents

| File | Purpose |
| --- | --- |
| `http_probe.py` | Bounded MCP Legacy SSE and Streamable HTTP probe; enforces response/event size caps |
| `fastmcp_stdio_adapter.py` | Scanner-controlled stdio adapter that speaks MCP on the probe's behalf |
| `asgi_launcher.py`, `asgi_introspector.py` | Load and identify exactly one statically selected ASGI callable |
| `sitecustomize.py`, `skill_oracle.py` | Python event observer installed before an authorized entrypoint |
| `skill_observer.sh`, `skill_oracle_node.cjs` | Node observer and its loader |
| `command_impact_runner.py` | Trusted supervisor that executes a bounded command graph |
| `fake_command_tool.py` | Inert adapters for `curl`, `wget`, `sh`, `bash`, `base64`, and `controlled-sink` |

## Rules

- Target output never controls probe flow: the probe parses, bounds, and decides.
- Every probe fails closed — a timeout, an oversized frame, or a protocol error becomes a
  recorded diagnostic, not a pass.
- Probes print structured results to a scanner-owned file or stdout; they never write into
  the target tree.
