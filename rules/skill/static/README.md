# Skill 静态规则

此目录集中存放 Skill 静态检测的独立规则与配置：

- `regex/`：正则规则元数据和独立匹配模式。
- `ast/`：AST 规则元数据。
- `dependency/`：依赖规则元数据及注册表策略。
- `taint/`：污点源、汇点、传播、保护措施和风险矩阵。
- `yara/`：YARA 规则源及元数据。

规则包由 `plans_v2.rules` 校验，治理注册表递归加载 YAML 并验证 YARA 源。部分检测模式和判断逻辑仍定义在 `plans_v2/skill/detection/` 中；这些文件中的规则元数据并不代表所有检测逻辑都由配置驱动。
