# MCP YARA 特征族

`中文` · [English](README.md) · 上级：[mcp](../README_zh.md)

只有当多个独立原子在有界局部上下文中同时出现时才触发的特征族签名。YARA 提供佐证，但不构造数据流路径。

## 内容

| 文件 | 用途 |
| --- | --- |
| `implementation.yar` | 含原子组的签名源 |
| `metadata.yaml` | `M-YARA-*` 规则元数据：约束 `multiple_independent_atoms`、排除 `single_atom_or_documentation_only` |

## 说明

- 单个原子永远不能产生严重发现；信号组少于两组时编译器直接拒绝该规则。
- `.yar` 源与其元数据一起校验：元数据条目缺少可编译的对应规则会导致注册表加载失败。
- 该引擎的发现带严重度与位置，但不含污点主张，因此下游融合只能把它当作佐证。
