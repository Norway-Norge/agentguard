# Skill 模块

`中文` · [English](README.md) · 上级：[security_pipeline](../README_zh.md)

流水线的 Skill 一侧。检测产生证据，风险门控把证据转成安装决策，动态验证确认静态分析只能怀疑的部分。

## 内容

| 路径 | 模块 | 职责 |
| --- | --- | --- |
| [`detection/`](detection/README_zh.md) | M03 | 多引擎静态检测，将发现交给 M02 |
| [`risk_gate/`](risk_gate/README_zh.md) | M04 | 评分、硬阻断与安装建议 |
| [`dynamic_detection/`](dynamic_detection/README_zh.md) | 动态 | 授权门控的执行与 LLM 审核证据 |
| [`semantic_detection/`](semantic_detection/README_zh.md) | 语义 | 多语言指令意图分析 |

## 说明

- 四个模块共用同一份污点路径合约与 `Finding` 合约，因此输出可直接融合而无需转换。
- 只有 `risk_gate/` 可以产出安装决策，检测器不可以。
- 动态与语义模块可以提升置信度或补充证据，但都不能覆盖硬阻断。
