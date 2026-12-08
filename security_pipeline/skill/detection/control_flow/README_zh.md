# 控制流提供方

`中文` · [English](README.md) · 上级：[detection](../README_zh.md)

语言无关的控制流图接口。消费方只请求 CFG 并拿到基本块与边，从不接触 AST 节点，因此新增语言不改变分析逻辑。

## 内容

| 文件 | 用途 |
| --- | --- |
| `base.py` | `ControlFlowGraph`、`BasicBlock`、`ControlEdge`、`TerminatorKind`、`ControlEdgeKind`、`ControlFlowProvider` |
| `registry.py` | `ControlFlowRegistry`：提供方查找，并显式返回“不支持该能力” |
| [`providers/`](providers/README_zh.md) | 内置提供方 |

## 说明

- 缺少提供方时返回显式的“不支持”结果，下游必须处理；绝不静默退化为线性近似。
- 图在块数与边数上都有界，截断会被记录，因此大型目标无法悄悄改变可达性结论。
- 接口不含 Python 专有概念（`try`、`except`、生成器），只有终止符与边。
