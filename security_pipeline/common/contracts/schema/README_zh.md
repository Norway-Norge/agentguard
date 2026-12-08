# 合约 Schema

`中文` · [English](README.md) · 上级：[contracts](../README_zh.md)

供其它服务直接消费的合约 JSON Schema 导出。它们由 Pydantic 模型生成，因此 Schema 与运行时校验器不会漂移。

## 内容

| 文件 | 用途 |
| --- | --- |
| `analysis-enums.schema.json` | 共享枚举（`TaintState`、`ProofStatus` 等） |
| `instruction-flow.schema.json` | Schema 1.2 指令流证据 |
| `uncertainty-assessment.schema.json` | 不确定性记录及其原因 |
| `hybrid-attack-path.schema.json` | 仅引用式混合路径与冲突 |

## 说明

- 应重新生成而非手工编辑：这些是派生产物。
- 所有 Schema 都禁止附加属性，与运行时模型保持一致。
- 破坏性变更需要新的 `schema_version`，而不是修改已发布的文件。
