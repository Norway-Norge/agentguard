# Skill AST 规则

`中文` · [English](README.md) · 上级：[static](../README_zh.md)

语法级确认所需的数据：哪些 API 重要、如何识别调用，以及 AST 引擎确认后发现应呈现的形态。

## 内容

| 文件 | 用途 |
| --- | --- |
| `apis.json` | 高影响 API 族：`command_execution`、`code_execution`、`deserialization`、`dynamic_import`、`network_requests` 等 |
| `call_rules.json` | 调用模式，以及命中后在何种条件下构成汇点 |
| `reachable.yaml` | 受治理的 `S-AST-*` 元数据：源、汇、约束、排除项与测试 |
| `finding_profiles.json` | 每种 AST 发现形态的类别、影响描述、标签与严重度 |

## 说明

- `apis.json` 使用限定名，因此 `os.system` 与本地定义的 `system` 不会被混淆。
- 调用规则可要求附加条件（常量参数、特定关键字）；仅名字匹配不足以下结论。
- 此处产生的发现带有位置与源码符号，评审者无需重读仓库即可看到所在函数。
