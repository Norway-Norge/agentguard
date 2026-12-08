# 版本化 M08 规则包

`中文` · [English](README.md) · 上级：[AgentGuard](../README_zh.md)

本目录中的 YAML、JSON 与 YARA 文档都是 `governance.RuleRegistry` 的数据输入；它们不会被作为 Python 模块导入，也不包含任何靶场专用目标。

- `skill/static/regex/`、`skill/static/ast/`、`mcp/regex/`、`mcp/ast/`、`mcp/protocol/` 存放各引擎的严格规则元数据。
- `skill/static/taint/` 与 `mcp/taint/` 都包含完整的 Source/Sink/Transform/Guard/Sanitizer/Declassifier/Summary 族，以及带版本的风险矩阵。
- `skill/static/yara/` 与 `mcp/yara/` 存放受治理的 `.yar` 源及对应元数据；任一侧缺失或格式错误都会导致加载失败。
- `mcp/dynamic/` 存放动态规则元数据与隔离的 Canary/回滚模板。
- `scoring/` 存放 V1.1 权重、阈值、硬阻断与上下文系数。
- `tests/corpus.yaml` 以摘要锁定正例、反例、近反例、规避、处置、动态与性能用例。
- `calibration/calibration.yaml` 将每个 `c_i` 绑定到标注数据。
- `common/schema/rule.schema.json` 是对外规则编写 Schema；运行时以 Pydantic 为权威校验，禁止未知字段。

## 目录结构

| 路径 | 内容 |
| --- | --- |
| [`skill/`](skill/README_zh.md) | Skill 规则族（静态引擎、语义包） |
| [`mcp/`](mcp/README_zh.md) | MCP 规则族（静态引擎、协议、动态、运行时阶段） |
| [`corpus/`](corpus/README_zh.md) | 治理语料引用的最小标注用例 |
| [`scoring/`](scoring/README_zh.md) | 带版本的评分配置 |
| [`calibration/`](calibration/README_zh.md) | 规则级置信度校准数据 |
| [`common/`](common/README_zh.md) | 共享 Schema 与意图投影 |
| [`tests/`](tests/README_zh.md) | 语料摘要锁与规则测试矩阵 |

## 约定

- 规则是数据而非代码。无法用数据表达的行为放在 `security_pipeline/`，不放在这里。
- 每条规则都带 ID、版本、严重度与至少一条测试引用；重复 ID 在加载时被拒绝。
- 修改本目录任何文件都会改变已签名包的摘要，因此必须经 `governance/release.py` 走发布流程。
