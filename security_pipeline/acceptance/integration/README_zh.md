# 跨模块集成检查

`中文` · [English](README.md) · 上级：[acceptance](../README_zh.md)

确保没有两个模块以不同方式做出同一决定的检查：架构归属、报告与门控一致性，以及完整的证据可追溯性。

## 内容

| 文件 | 用途 |
| --- | --- |
| `checks.py` | `architecture_check`、`report_gate_check`、`traceability_check` |

## 说明

- `architecture_check` 校验 M00 冻结的模块归属，拒绝任何会使某模块重新实现他人决策的导入。
- `report_gate_check` 比对渲染后的报告与门控结论；不一致会阻断发布，而不是在运行时调和。
- `traceability_check` 要求每个发现、每个评分分量与每个硬阻断都能解析到已持久化的证据标识。
