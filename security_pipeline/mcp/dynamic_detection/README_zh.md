# M06 MCP 远程动态检测

`中文` · [English](README.md) · 上级：[mcp](../README_zh.md)

本包实现 M06 V1.1 计划所描述的授权门控远程执行边界。

`DynamicMcpDetectionService` 只接受 M01 的 `MCP_REMOTE` 上下文以及与之匹配的执行授权。在该失败即关闭的检查之前，它不执行任何 I/O。真实的 MCP、沙箱、快照、回滚与清理操作通过 `DynamicMcpTransport` 注入，从而使检测器独立于任何目标或靶场。

该服务：

1. 强制授权时间窗、传输、策略引用、隔离策略以及总预算/单工具预算；
2. 遍历 MCP 分页并对归一化后的工具合约计算指纹；
3. 由真实 Schema 与可选 M05 候选生成确定性的基线、边界与对抗用例；
4. 使用合成 canary，并且只依据返回数据或实测副作用确认发现；
5. 比较 T0/T1/T2 快照并抑制已批准的变更；
6. 把动态观测交给 M02 证据服务，并在允许执行之后始终请求回滚/清理。

在 `safe_mode` 开启时，破坏性工具只做 Schema 层面分析。真正的破坏性调用需要同时满足 M01 的 `safe_mode=False` 与 `ExecutionAuthorization.destructive_calls_authorized=True`。

| 文件 | 职责 |
| --- | --- |
| `service.py` | 授权门控编排 |
| `authorization.py` | 失败即关闭的授权与隔离策略构建 |
| `cases.py` | 确定性、模式受限、破坏性最小的动态用例生成 |
| `http_transport.py` | 面向授权 M06 扫描的真实 MCP Streamable HTTP/SSE 传输 |
| `oracle.py` | 依据返回数据与实测副作用的独立 Oracle |
| `drift.py` | 元数据与行为 Rug Pull 比较 |
| `enumeration.py` | 分页工具枚举 |
