# 分阶段授权策略

`中文` · [English](README.md) · 上级：[mcp](../README_zh.md)

决定每种检测器输出能携带多少授权。正则命中从“注意力”起步；AST 或污点路径从“候选”起步；只有满足证明合约的规则才升格为可评分的正式证据。

## 内容

| 文件 | 用途 |
| --- | --- |
| `policies.yaml` | 策略条目：`rule_pattern`、`allowed_engines`、`stage`、`authority`、`initial_output`、`proof_contract.required`、`requested_checks`、`contributes_to_score_when` |

## 说明

- 授权在一次扫描内是单调可追溯的：证据可以升格，也可以在缺少必需证明维度时降级，但降级不会静默抹掉原始观测。
- `contributes_to_score_when: null` 表示该规则只能提升注意力并触发动态验证，永远不能独立加分。
- 引擎之间不能借用授权：LLM 结论无法冒充 AST 规则的证明。
