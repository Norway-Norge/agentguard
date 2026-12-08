# Skill 依赖规则

`中文` · [English](README.md) · 上级：[static](../README_zh.md)

依赖、产物与权限分析所需的数据：已知脆弱坐标、注册表策略、供应链证据组合与发现配置。

## 内容

| 文件 | 用途 |
| --- | --- |
| `registry-policy.json` | 注册表查询策略：使用哪些注册表、哪些状态可接受、未知包如何处理 |
| `verified.yaml` | 已验证依赖记录（确切版本、哈希，以及支撑该信任的确认） |
| `evidence_rules.json` | `S-SUPPLY-*` 规则，含 `required_evidence` 合取条件、严重度、置信度、类别与标签 |
| `finding_profiles.json` | 每种依赖发现形态的类别、影响与标签 |

## 说明

- 可疑依赖本身从不构成发现：`required_evidence` 列出必须同时出现的独立信号（例如文件类型不符*且*携带危险可执行成员）。
- `verified.yaml` 是带证明的白名单；缺少哈希或确认的条目会被拒绝。
- 查询失败记为“未知”，绝不记为“安全”。
