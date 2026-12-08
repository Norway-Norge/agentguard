# 意图分类

`中文` · [English](README.md) · 上级：[security_pipeline](../README_zh.md)

意图在这里统一分类一次，由两个门控共同消费。分离的意义在于：有风险的配置不会顺手变成“恶意意图”，攻击链也不会因为门控想要低分而变成“良性”。

## 内容

| 文件 | 用途 |
| --- | --- |
| `service.py` | `IntentAssessmentService`、`IntentProjectionPolicy`、`load_intent_projection_policy`、`uncertainty_impact` |

## 说明

- 投影是确定性且数据驱动的（`rules/common/intent-projection.yaml`），此路径不含模型调用。
- 运行风险与作者意图是两个独立的轴：存在脆弱链条不代表恶意，而完整攻击链则确实表明恶意意图。
- 决策级不确定性产生 `UNKNOWN` 意图而非默认值；门控必须显式处理 `UNKNOWN`。
