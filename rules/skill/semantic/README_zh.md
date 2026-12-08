# Skill 语义包

`中文` · [English](README.md) · 上级：[skill](../README_zh.md)

多语言指令分析所需的数据：实体/流本体、按语言的归一化包，以及基于谓词的硬阻断策略。这里全部是数据，由 `security_pipeline/skill/semantic_detection/` 中的引擎解释执行。

## 内容

| 文件 | 用途 |
| --- | --- |
| `ontology.yaml` | `schema_version: 1.2.0`、`rule_version: skill-semantic-1.3.0`；资产（SECRET、PERSONAL_DATA、FILE_CONTENT）、动作（COLLECT、TRANSMIT、OUTPUT、EXECUTE）、带信任级别的汇 |
| `en.yaml`、`zh.yaml` | 只做词法与语法线索归一化的语言包 |
| `hardblocks.policy.yaml` | 语义硬阻断的类型化字段谓词；生产代码不得按策略 ID 分支 |

## 说明

- 语言包不得包含完整语料句子、文件身份、哈希或预期快照：记住样本的语言包无法泛化。
- 实体标签必须存在于本体中，未知标签会被注册表拒绝。
- 硬阻断策略以字段谓词求值，因此新增策略是带版本的数据变更，而不是新增代码分支。
