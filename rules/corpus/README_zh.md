# 标注语料用例

`中文` · [English](README.md) · 上级：[rules](../README_zh.md)

小而手写的 JSON 用例，锁定的是“形态”应得的结论，而不是某个具体样本：抽象攻击链必须命中，有边界的特权流程不得命中，有效净化器只能清除自己的汇点，等等。

## 内容

| 路径 | 用途 |
| --- | --- |
| [`positive/`](positive/README_zh.md) | 必须命中的用例 |
| [`negative/`](negative/README_zh.md) | 良性、不得命中的用例 |
| [`near-negative/`](near-negative/README_zh.md) | 有特权但已授权的流程，不得命中 |
| [`evasion/`](evasion/README_zh.md) | 编码/别名规避，仍须命中 |
| [`taint/`](taint/README_zh.md) | 处置语义：有效 guard、sanitizer、declassifier 与绕过 |
| [`dynamic/`](dynamic/README_zh.md) | 动态扫描的 canary 预期 |
| [`performance/`](performance/README_zh.md) | 用于时限预算的仓库规模清单 |

## 格式

```json
{"case": "abstract_attack_chain", "context": "production",
 "expected": "match", "facts": ["untrusted_source", "reachable_sink", "impact"]}
```

## 说明

- 用例描述事实而非身份：不含真实包名、不含靶场目标、不含特定样本的文件摘要。
- 这些文件的摘要锁定在 [`tests/corpus.yaml`](../tests/README_zh.md) 中，修改用例需同步更新锁与规则包签名。
