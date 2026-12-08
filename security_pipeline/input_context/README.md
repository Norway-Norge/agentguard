# M01 implementation map

`English` · [中文](README_zh.md)

This directory implements
`docs/superpowers/plans-v2/01_统一输入与上下文建模/统一输入与上下文建模_实施方案_V1.1.md`.

| Plan step | Implementation |
|---|---|
| Step 1 input resolution | `resolver.py`, `hashing.py`, `models.py` |
| Step 2 safe isolation | `safety.py`, `errors.py` |
| Step 3 asset inventory | `inventory.py` |
| Step 4 Skill context | `skill.py`, `capabilities.py` |
| Step 5 MCP source context | `mcp_source.py`, `capabilities.py` |
| Step 6 MCP remote context | `remote.py` |
| Unified façade | `service.py` |

The module only resolves and models context. It does not classify malicious
behavior, calculate risk, or connect to a remote MCP server.
