# 验收报告渲染

`中文` · [English](README.md) · 上级：[acceptance](../README_zh.md)

同一份验收合约的两种呈现：供流水线使用的机器可读 JSON，以及供人工评审的 Markdown。两者都来自同一个合约实例，因此不可能互相矛盾。

## 内容

| 文件 | 用途 |
| --- | --- |
| `reporters.py` | `render_json`、`render_markdown` |

## 说明

- 渲染器不计算结论，只格式化 `release.py` 已作出的判定。
- JSON 是权威产物，Markdown 是它的投影。
- 每个指标行都带证据标识，读者可以把数字追溯到产生它的测试。
