# 资产风险评估

`中文` · [English](README.md) · 上级：[detection_core](../README_zh.md)

面向融合静态与动态扫描结果的基准评测。它把已持久化的扫描报告与外部资产级真值清单比对，输出混淆矩阵指标、逐资产结论和可导出报告。

## 内容

| 文件 | 用途 |
| --- | --- |
| `models.py` | 严格合约：`EvaluationModel`、`ClassificationOutcome`、`AssetGroundTruth`、`BenchmarkManifest` |
| `service.py` | `AssetRiskEvaluationService`：把报告与真值对齐、判定结果、组装评测输出 |
| `metrics.py` | `calculate_metrics`：混淆矩阵、精确率/召回率/F1、漏报率与假阳性率 |
| `storage.py` | `SQLiteEvaluationRepository`：每次评测结果可复现地持久化 |
| `api.py` | `create_evaluation_router`：执行评测与导出报告的 HTTP 路由 |

## 说明

- 证据不完整的资产记为“不完整”，既不当作真阴性也不当作假阴性。
- 只有来自完全相同源产物的动态证据才计入动态覆盖率，扫描其他版本不能提高召回率。
- 评测对扫描状态只读：消费已存储的报告，从不重新运行检测器。
