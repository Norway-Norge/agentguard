# Python dynamic image

`English` · [中文](README_zh.md) · Parent: [dynamic](../README.md)

`python:3.12-slim` based image that carries every Python-side probe. It is the default
image for Skill code probes, MCP stdio servers, ASGI servers, and the Command Impact Mini
Lab.

## What ships in the image

| Path in image | Source | Purpose |
| --- | --- | --- |
| `/opt/agentguard/sink_server.py` | `sink/sink_server.py` | Controlled HTTP sink for exfiltration evidence |
| `/opt/agentguard/http_probe.py` | `probe/http_probe.py` | Bounded MCP Legacy SSE / Streamable HTTP probe |
| `/opt/agentguard/fastmcp_stdio_adapter.py` | `probe/fastmcp_stdio_adapter.py` | Scanner-controlled stdio adapter |
| `/opt/agentguard/asgi_launcher.py`, `asgi_introspector.py` | `probe/` | Launch and identify one ASGI callable in isolation |
| `/opt/agentguard/oracle/skill_oracle.py`, `sitecustomize.py` | `probe/` | Event observer injected through `sitecustomize` |
| `/opt/agentguard/skill_observer.sh` | `probe/` | Shell entry point that installs the observer |
| `/opt/agentguard/command_impact_runner.py` | `probe/` | Trusted command-graph supervisor |
| `/opt/agentguard/fakebin/{curl,wget,sh,bash,base64,controlled-sink}` | `probe/fake_command_tool.py` | Inert command shims, mode `0555` |

## Rules

- Extra dependency is only `uvicorn` (pinned), so the image stays small and predictable.
- The `fakebin` shims are inert: they record intent and never reach the network or touch
  the host.
- The image runs as `10001:10001`; probes are readable and executable but not writable by
  the target user.
- Bundle labels (`command-impact-fakes-2.1.0`, `mcp-http-probe-1.1.0`) are part of the
  evidence identity — change them when the probe behaviour changes.
