# M10 实现边界

`中文` · [English](README.md) · 上级：[security_pipeline](../README_zh.md)

本包负责分阶段验收与发布决策。它消费冻结的 M00 架构、M08 规则发布证据以及 M09 报告/门控结果；不重新实现分析器、评分、策略决策或规则晋升。

- `models.py` 定义带版本的 `AcceptanceReport` 与 `ReleaseDecision`。
- `module_acceptance/` 按冻结的 P1-P5 顺序聚合 M01-M09 证据。
- `integration/` 校验架构、报告与门控一致性，以及完整的证据可追溯性。
- `security/` 校验动态工作进程隔离，以及每个动态模板的隔离/Canary/回滚约束。
- `performance/` 复用 M08 的十一项实测门槛，并把必需的“单工具动态调用预算”作为第十二项门槛。
- `end_to_end/` 在确切提交与规则包版本下比较报告语义摘要。
- `release.py` 得出正式、受限、阻断或回滚结论。任何 Hard Block 样本漏报都禁止正式发布，即使总召回率仍不低于 99%。
- `reports/` 把规范验收合约渲染为 JSON 或 Markdown。

所有指标结论都要求有编目的自动化证据。只有当全部模块、里程碑、MVP 区域、安全、集成、可追溯性、可复现性与量化门槛都通过，且 M08 完成 shadow→canary→production 的晋升之后，才可能正式发布。

| 子目录 | 职责 |
| --- | --- |
| [`end_to_end/`](end_to_end/README_zh.md) | 语义摘要与报告比较 |
| [`integration/`](integration/README_zh.md) | 架构、报告/门控、可追溯性检查 |
| [`module_acceptance/`](module_acceptance/README_zh.md) | 里程碑聚合 |
| [`performance/`](performance/README_zh.md) | 十二项量化指标 |
| [`reports/`](reports/README_zh.md) | JSON 与 Markdown 渲染 |
| [`security/`](security/README_zh.md) | 动态隔离与模板安全门槛 |
