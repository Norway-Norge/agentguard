# 规则 Schema

`中文` · [English](README.md) · 上级：[common](../README_zh.md)

供编辑器、评审者和外部规则作者使用的 JSON Schema 文档。它们描述规则或 Plans-v2-Plus 规则允许的结构，但不是运行时校验器。

## 内容

| 文件 | 用途 |
| --- | --- |
| `rule.schema.json` | 标准规则文档的必填字段、枚举与约束 |
| `plus-rule.schema.json` | Plans-v2-Plus 语义规则及其测试规格的扩展结构 |

## 说明

- 运行时校验位于 `security_pipeline/governance/registry.py`；两者不一致时以运行时为准：拒绝该文档并修正 Schema。
- 两个 Schema 都禁止附加属性，因此编写工具无法夹带会被注册表静默丢弃的字段。
