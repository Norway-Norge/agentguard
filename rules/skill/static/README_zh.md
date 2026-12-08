# Skill 静态规则

`中文` · [English](README.md) · 上级：[skill](../README_zh.md)

此目录集中存放 Skill 静态检测的独立规则与配置。检测器把这些文件当作数据加载；遍历、摘要与组合逻辑仍位于 `security_pipeline/skill/detection/`。

## 内容

| 路径 | 内容 |
| --- | --- |
| [`regex/`](regex/README_zh.md) | 正则规则元数据和运行时（`runtime.json`）匹配模式 |
| [`ast/`](ast/README_zh.md) | AST 可达性规则、高影响 API 名单、调用规则和检测结果配置 |
| [`dependency/`](dependency/README_zh.md) | 依赖规则、注册表策略、供应链证据规则和检测结果配置 |
| [`taint/`](taint/README_zh.md) | 污点源、汇点、传播、保护措施、降密、摘要、风险矩阵以及 `runtime.json` |
| [`yara/`](yara/README_zh.md) | YARA 规则源、元数据和 `runtime.json` 中的组合签名 |
| [`auxiliary/`](auxiliary/README_zh.md) | AST、供应链、依赖和辅助分析使用的匹配模式及能力映射 |

## 说明

- 规则包由 `security_pipeline.rules` 校验：治理注册表递归加载 YAML 并编译 YARA 源；运行时 JSON 由检测代码加载并校验。
- 新创建的治理规则包将规则资源的文件摘要纳入签名，并在验证时比较文件内容。
- 运行时规则在进程加载时读取，变更需要重启；治理签名目前不提供规则热切换或扫描快照。
- AST 遍历、其余供应链证据组合和特殊条件仍由 `security_pipeline/skill/detection/` 中的代码实现。
