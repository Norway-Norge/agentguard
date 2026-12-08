# 语义检测

`中文` · [English](README.md) · 上级：[skill](../README_zh.md)

多语言指令意图分析。它切分 Skill 文本、判定上下文（执行、否定、引用、防御）、依据本体在实体之间构建类型化关系，并产出流与发现——全程确定性，无模型调用。

## 内容

| 文件 | 用途 |
| --- | --- |
| `segmentation.py` | 带精确原始偏移的 Markdown 切分，使证据能映射回源字节 |
| `context.py` | `classify_context`、`split_clauses`：执行、否定、引用与防御上下文 |
| `language_packs.py` | 按语言归一化词法与语法线索 |
| `ontology.py` | `OntologyRegistry`：以数据加载的带版本实体与流规格 |
| `relations.py` | 在已注册实体之上构建类型化关系图 |
| `service.py` | `SkillSemanticDetectionService`、`SemanticScanResult` |

## 说明

- 切分保留原始偏移：发现指向确切字符，而不是文本重新序列化后的副本。
- 否定与引用会改变关系，文档中作为示例引用的攻击语句不得变成已确认的流。
- 一切由 `rules/skill/semantic/` 数据驱动；新增语言是新增语言包，而不是新增代码路径。
- 无网络、无模型、无执行：本模块只读文本。
