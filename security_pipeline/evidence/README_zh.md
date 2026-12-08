# M02 实现映射

`中文` · [English](README.md) · 上级：[security_pipeline](../README_zh.md)

本目录实现 `docs/superpowers/plans-v2/02_统一Finding与证据聚类/统一Finding与证据聚类_实施方案_V1.1.md`。

| 计划步骤 | 实现 |
|---|---|
| 步骤 1 统一 Finding | `models.py`、`enums.py`、`adapters.py` |
| 步骤 2 证据归一化 | `adapters.py` |
| 步骤 3 确定性聚类 | `cluster.py` |
| 步骤 4 图与攻击路径 | `graph.py` |
| 步骤 5 静态/动态融合 | `fusion.py` |
| 步骤 6 评分/审计输出 | `cluster.py`、`service.py` |

`EvidenceService` 是归一化、动态融合、聚类、建图与报告安全序列化的门面。M02 不计算最终风险评分，也不做安装/访问决策。

## 关键文件

| 文件 | 职责 |
| --- | --- |
| `models.py` | `Finding`、证据图、聚类与融合的公共合约 |
| `adapters.py` | 把每个引擎归一化为同一 `Finding` 合约 |
| `cluster.py` | 确定性的根因归并、去重与 `m_j`/`n_j` 聚合 |
| `graph.py` | 证据图与可解释攻击路径 |
| `fusion.py` | 静态/动态关联、Oracle 门控、绕过历史与漂移链 |
| `fusion_plus.py` | Schema 1.2 的仅引用式融合（指令、代码与不确定性证据） |
| `promotion.py` | 从引擎输出到决策级证据的确定性晋升 |
| `proof.py` | 证明维度与确定性晋升评估 |
| `symbols.py` | 尽力而为的源码符号归因，且不改变证据身份 |
| `artifacts.py` | 非 Finding 的检测产物（注意力提示与证据事实） |
