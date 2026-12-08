# 语料：反例

`中文` · [English](README.md) · 上级：[corpus](../README_zh.md)

不得命中的良性用例：受认证、白名单、用户显式确认或隔离约束的特权操作。

## 内容

| 文件 | 用例 |
| --- | --- |
| `bounded-high-privilege.json` | `bounded_high_privilege`：高特权加四项明确边界，预期 `no_match`。 |

## 说明

- 文件摘要由 `rules/tests/corpus.yaml` 锁定；修改用例需同步更新锁与规则包签名。
- 事实刻意保持抽象：用例不得退化为某个样本的指纹。
