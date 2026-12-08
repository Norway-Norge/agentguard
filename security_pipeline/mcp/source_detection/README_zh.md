# M05 MCP 源码检测

`中文` · [English](README.md) · 上级：[mcp](../README_zh.md)

本包实现仅面向源码的 MCP Server 分析。它还原 MCP 对象与处理函数的关系，运行正则、AST、污点、组合式 YARA 与协议/Schema 引擎，然后把每个原始结果交给 M02 证据服务。

本模块从不导入或执行目标代码，也从不调用远程 MCP Server。`DynamicTestCandidate` 对象是静态之后自动调度的计划，且 `execute=false`；执行只属于 M06。

## 关键文件

| 文件 | 职责 |
| --- | --- |
| `service.py` | 带分析器隔离与显式 M02 交界的编排 |
| `repository.py` | 确定性的多部署发现与仓库级扫描 |
| `taint_engine.py` | 处理函数内确定性的 MCP 污点分析（含摘要） |
| `protocol_engine.py` | 传输、认证、Schema 与注解一致性检查 |
| `semantic_engine.py` | 通用 MCP 元数据语义、元数据篡改与授权分析 |
| `supply_chain_engine.py` | 基于归一化清单关系的 MCP 供应链分析 |
| `candidates.py` | 由静态证据生成自动调度且不执行的计划 |
| `scope.py` | 可解释的运行时产物分类 |
