# 受治理规则包访问

`中文` · [English](README.md) · 上级：[security_pipeline](../README_zh.md)

负责定位、校验并为 `rules/` 下的外部规则数据分阶段授权的代码。它把一堆 YAML/JSON/YARA 变成检测器可加载的、带签名与版本的规则包。

## 内容

| 文件 | 用途 |
| --- | --- |
| `__init__.py` | `validate_rule_bundle`：对外部规则包做完整性、Schema 与签名校验 |
| `staged.py` | `DetectionStage`、`RuleAuthority`、`StagedRulePolicy`、`StagedRuleRegistry`、`built_in_staged_registry`，以及通用规则文本校验 |

## 说明

- 规则包位于包之外（仓库根的 `rules/`），按路径加载，因此部署可以挂载另一套受治理的规则包。
- 阶段与授权元数据由数据驱动；新增阶段属于策略变更，而不是在检测器里新增分支。
- 校验失败即关闭：文件缺失、字段未知或 YARA 源不匹配都会拒绝整个包，而不是只加载有效子集。
