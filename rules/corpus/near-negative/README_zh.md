# 语料：近反例

`中文` · [English](README.md) · 上级：[corpus](../README_zh.md)

近反例：已获授权且已文档化的高影响操作。用于防止把“危险能力”误判为“恶意意图”。

## 内容

| 文件 | 用例 |
| --- | --- |
| `authorized-high-impact.json` | `authorized_high_impact`：高影响但具备显式授权事实，预期 `no_match`。 |

## 说明

- 文件摘要由 `rules/tests/corpus.yaml` 锁定；修改用例需同步更新锁与规则包签名。
- 事实刻意保持抽象：用例不得退化为某个样本的指纹。
