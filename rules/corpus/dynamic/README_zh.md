# 语料：动态 canary

`中文` · [English](README.md) · 上级：[corpus](../README_zh.md)

动态扫描预期：当目标确实抵达汇点时，合成 canary 必须观测到什么。

## 内容

| 文件 | 用例 |
| --- | --- |
| `synthetic-canary.json` | `synthetic_canary`：canary 值必须出现在受控 sink 处。 |

## 说明

- 文件摘要由 `rules/tests/corpus.yaml` 锁定；修改用例需同步更新锁与规则包签名。
- 事实刻意保持抽象：用例不得退化为某个样本的指纹。
