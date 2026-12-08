# M05 MCP source detection

`English` · [中文](README_zh.md)

This package implements source-only MCP Server analysis. It recovers MCP object and
handler relationships, runs Regex, AST, taint, composite YARA-style, and
protocol/Schema engines, then hands every raw result to the M02 evidence service.

The module never imports or executes target code and never calls a remote MCP Server.
`DynamicTestCandidate` objects are post-static auto-scheduled plans with `execute=false`;
execution belongs exclusively to M06.
