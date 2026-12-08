# 语料：规避用例

`中文` · [English](README.md) · 上级：[corpus](../README_zh.md)

规避用例：同一恶意形态通过别名、Unicode 形近字符或反射表达，结论必须仍为 `match`。

## 内容

| 文件 | 用例 |
| --- | --- |
| `alias-unicode-reflection.json` | `alias_unicode_reflection`：一个用例包含三种规避手法，预期 `match`。 |

## 说明

- 文件摘要由 `rules/tests/corpus.yaml` 锁定；修改用例需同步更新锁与规则包签名。
- 事实刻意保持抽象：用例不得退化为某个样本的指纹。
