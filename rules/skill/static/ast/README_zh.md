# Skill AST 规则

`中文` · [English](README.md) · 上级：[static](../README_zh.md)

语法级确认所需的数据：哪些 API 重要、如何识别调用，以及 AST 引擎确认后发现应呈现的形态。

## 内容

| 文件 | 用途 |
| --- | --- |
| `apis.json` | 高影响 API 族：`command_execution`、`code_execution`、`deserialization`、`dynamic_import`、`network_requests` 等 |
| `call_rules.json` | 调用模式，以及命中后在何种条件下构成汇点 |
| `conditions.json` | 代码执行、命令安全边界和持久化路径等特殊条件 |
| `reachable.yaml` | 受治理的 `S-AST-*` 元数据：源、汇、约束、排除项与测试 |
| `finding_profiles.json` | 每种 AST 发现形态的类别、影响描述、标签与严重度 |

## 说明

- `apis.json` 使用限定名，因此 `os.system` 与本地定义的 `system` 不会被混淆。
- 调用规则的 `when` 支持 `fact`、`all`、`any` 和 `not`。可新增 API 族及规则，组合引擎已提供的事实；规则按文件顺序匹配，首次命中产生一个结果。
- 可用调用事实包括参数、TLS、命令执行、嵌套调用、路径和写入模式；完整名单见 `security_pipeline/skill/detection/conditions.py` 中的 `AST_CALL_FACT_NAMES`。事实按需计算。新增事实类型需要扩展引擎。
- `conditions.json` 使用各分析阶段提供的事实，加载时检查事实名和必要证据。文件修改后需重启服务。
- 此处产生的发现带有位置与源码符号，评审者无需重读仓库即可看到所在函数。
