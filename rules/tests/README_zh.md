# 规则测试矩阵

`中文` · [English](README.md) · 上级：[rules](../README_zh.md)

治理层用来判断规则包能否发布的测试清单：存在哪些用例、每条规则必须针对什么进行验证、哪些语料文件被摘要锁定。

## 内容

| 文件 | 用途 |
| --- | --- |
| `corpus.yaml` | 语料清单：正例、反例、近反例、规避、处置、动态与性能用例的摘要 |
| `plus-rule-tests.yaml` | Plans-v2-Plus 规则测试：正向与破坏性谓词，以及蜕变维度（`identity_independence`、`negation_scope`、`sink_trust`） |
| `plus-corpus-dimensions.yaml` | Plus 测试必须覆盖的语料维度 |

## 说明

- 没有测试条目的规则不能发布；注册表在签名之前检查该清单。
- 摘要锁定语料，因此修改用例却不更新清单会破坏规则包签名——这正是预期的失败方式。
- 蜕变维度明确哪些变化*必须*改变结论（`MUST_CHANGE`）、哪些不得改变（`INVARIANT`），以此防止语义规则依赖身份特征。
