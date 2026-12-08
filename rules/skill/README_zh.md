# Skill 规则族

`中文` · [English](README.md) · 上级：[rules](../README_zh.md)

Skill 检测规则分为两族：`static/` 面向读取 Skill 文件的确定性引擎，`semantic/` 面向 Skill 文本的多语言指令分析。

## 内容

| 路径 | 族 | 声明内容 |
| --- | --- | --- |
| [`static/`](static/README_zh.md) | 静态引擎 | 正则、AST、依赖/供应链、污点、YARA 与辅助匹配数据 |
| [`semantic/`](semantic/README_zh.md) | 语义 | 本体、语言包与基于谓词的硬阻断策略 |

## 说明

- 规则是数据。遍历、摘要与组合逻辑仍位于 `security_pipeline/skill/detection/`。
- 两族由同一注册表校验，因此 Skill 规则与 MCP 规则不会出现 ID 冲突。
- 硬阻断 `HB-01..06` 在 [`../scoring/skill_v2.yaml`](../scoring/README_zh.md) 中声明；语义硬阻断策略在其之上增加谓词规则，但不能重新编号静态硬阻断。
