# M03 Skill 静态检测

`中文` · [English](README.md) · 上级：[skill](../README_zh.md)

本包实现 M03 边界：

独立的静态规则资源位于仓库根的 `rules/skill/static/`。部分检测模式与逻辑仍以代码形式定义。

- `planner.py` 依据 M01 构建只读扫描面与入口/可达性上下文。
- `regex_engine.py`、`ast_engine.py`、`taint_engine.py`、`yara_engine.py` 分别保持召回、语法确认、数据流证明与组合签名的职责分离。
- `dependency_engine.py` 检查确切的脆弱记录、版本固定、包名相似、自动安装脚本、外部产物完整性与权限漂移。
- `context.py` 校准文档/测试/示例证据，并生成仅供建议的语义审核包。
- `service.py` 隔离分析器失败，记录版本/耗时/跳过原因，把每个结果转换为 M02 的 `Finding` 合约，并把发现交给 M02 聚类。

目标文件只被当作文本解码或解析为语法树。本模块从不导入、source、spawn 或以其它方式执行目标 Skill 代码，也从不计算风险评分或安装门控决策。

## 关键文件

| 文件 | 职责 |
| --- | --- |
| `models.py` | `ThreatCategory`、`ReachabilityKind`、`ScanUnit`、`SkillScanPlan`、`EngineStatus` |
| `command_graph.py` | 人类委派 shell 命令图的有界解析 |
| `constant_flow.py` | 有界常量解码与内嵌载荷数据流分析 |
| `content_security.py` | 有界内容归一化与授权门控的外部快照 |
| `human_command.py` | 通用的人类委派终端命令分析 |
| `function_summaries.py` | 有界、确定性的函数摘要 |
| `rule_data.py` | 静态分析器使用的已校验运行时规则数据 |
| `supply_chain_engine.py` / `supply_chain_ir.py` | 有界本地供应链分析与类型化安全 IR |
