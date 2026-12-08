# Skill 正则数据

`中文` · [English](README.md) · 上级：[static](../README_zh.md)

体量最大的一族规则：面向 Skill 文本与脚本的高召回、多信号正则规则。只有全部信号组都匹配时规则才触发，从而避免单个关键词变成发现。

## 内容

| 文件 | 用途 |
| --- | --- |
| `runtime.json` | 可执行规则数据：`rule_id`（`S-REG-*`）、`category`（`S01`…）、`severity`、`confidence`，以及由命名模式组成的 `signal_groups` |
| `deterministic.yaml` | 同一批规则的治理元数据：测试、排除项、修复建议与版本 |

## 说明

- `signal_groups` 是合取关系：任一组未匹配则该规则不产出，发现会记录已匹配的组。
- 模式即数据，因此新增规则是改 JSON 加升版本，而不是改代码。
- `security_pipeline/skill/detection/regex_engine.py` 中的解析器只解释这些数据，不含任何针对特定目标的模式。
