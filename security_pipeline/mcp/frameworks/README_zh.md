# MCP 框架适配

`中文` · [English](README.md) · 上级：[mcp](../README_zh.md)

从多种语言与框架的源码中确定性还原 MCP 注册信息的适配器。它们回答“哪个对象是工具、哪个函数处理它、声明了什么 Schema”，且不导入、不执行目标。

## 内容

| 文件 | 用途 |
| --- | --- |
| `adapters.py` | `McpFrameworkAdapter`：Python（FastMCP 与装饰器风格）、TypeScript、Go 以及包装器注册 |

## 说明

- 适配器统一归一化为 `McpSourceUnit` / `McpObjectBinding` 模型，下游引擎因此无需按语言分支。
- 无法识别的注册上报为“未解析”而非忽略；被静默跳过的服务会被误认为干净。
- 字面量与 Schema 原样保留，因为后续语义审核与元数据漂移比对依赖原始文本。
