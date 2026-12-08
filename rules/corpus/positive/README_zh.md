# 语料：正例

`中文` · [English](README.md) · 上级：[corpus](../README_zh.md)

必须命中的用例。每个文件给出预期结论 `match` 以及支撑它的事实，因此召回率回归会表现为规则测试失败，而不是悄无声息的评分变化。

## 内容

| 文件 | 用例 |
| --- | --- |
| `abstract-attack-chain.json` | `abstract_attack_chain`：不可信来源、可达汇点与影响，且不含具体目标。 |

## 说明

- 文件摘要由 `rules/tests/corpus.yaml` 锁定；修改用例需同步更新锁与规则包签名。
- 事实刻意保持抽象：用例不得退化为某个样本的指纹。
