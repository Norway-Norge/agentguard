# M08 规则治理

`中文` · [English](README.md) · 上级：[security_pipeline](../README_zh.md)

本包实现 M08 V1.1 的治理边界：

- `registry.py` 加载严格的引擎专属 YAML 元数据，校验匹配的 YARA 源与语料摘要，拒绝重复规则 ID 与不完整的处置语义，锁定规则/评分/污点矩阵/语料/校准版本，并为最终规则包签名。
- `workflow.py` 提供威胁链开发模板与合并检查：编译、单元测试、回归测试、反例、规避与处置绕过。
- `calibration.py` 由标注精确率或显式临时族先验推导规则级 `c_i`，并比较历史重放。
- `metrics.py` 从原始正确性、性能与可复现性观测计算全部发布阈值。
- `release.py` 强制 `draft -> shadow -> canary -> production`，保留上一版稳定签名包，且只有在其锁定结果可复现时才允许回滚。

实现中刻意不存在分析器可靠性系数 `a_i`。检测引擎消费已签名的 `RuleBundle`；治理流程不导入、也不执行目标内容。

| 文件 | 职责 |
| --- | --- |
| `models.py` | 规则治理、发布与指标的公共合约 |
| `semantic.py` | 受治理的语义规则文档及其可执行测试合约 |
| `corpus.py` | 确定性成对语料计划与分组 holdout 划分 |
