# Skill 静态规则

此目录集中存放 Skill 静态检测的独立规则与配置：

- `regex/`：正则规则元数据和运行时匹配模式（`runtime.json`）。
- `ast/`：AST 规则元数据、API 名单、调用规则和检测结果配置（`finding_profiles.json`）。
- `dependency/`：依赖规则元数据、注册表策略、供应链证据规则和检测结果配置（`finding_profiles.json`）。
- `taint/`：污点源、汇点、传播、保护措施和风险矩阵；`runtime.json` 为分析器使用的数据。
- `yara/`：YARA 规则源、元数据和组合签名（`runtime.json`）。
- `auxiliary/`：AST、供应链、依赖和辅助分析使用的匹配模式及能力映射。

规则包由 `security_pipeline.rules` 校验，治理注册表递归加载 YAML 并验证 YARA 源；运行时 JSON 由检测代码加载并校验。新创建的治理规则包将规则资源的文件摘要纳入签名，并在验证时比较文件内容。运行时规则在进程加载时读取，变更需要重启；治理签名目前不提供规则热切换或扫描快照。AST 遍历、其余供应链证据组合和特殊条件仍由 `security_pipeline/skill/detection/` 中的代码实现。
