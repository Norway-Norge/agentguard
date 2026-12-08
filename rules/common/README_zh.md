# 共享规则数据

`中文` · [English](README.md) · 上级：[rules](../README_zh.md)

Skill 与 MCP 规则族共用数据：所有规则文档必须满足的 JSON Schema，以及把证据映射到意图分类的意图投影策略。

## 内容

| 路径 | 用途 |
| --- | --- |
| [`schema/`](schema/README_zh.md) | `rule.schema.json` 与 `plus-rule.schema.json` |
| `intent-projection.yaml` | 证据形态到意图分类的确定性映射 |

## 说明

- Schema 文件是编写契约；由于 Pydantic 禁止未知字段，运行时校验比 Schema 更严格。
- 意图投影以数据驱动，使意图分类独立于消费它的门控策略。
