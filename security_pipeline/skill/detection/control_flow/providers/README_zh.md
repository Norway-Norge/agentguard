# 内置 CFG 提供方

`中文` · [English](README.md) · 上级：[control_flow](../README_zh.md)

控制流接口的具体实现。目前只有一个：仅基于 `ast` 的有界 Python 提供方。

## 内容

| 文件 | 用途 |
| --- | --- |
| `python.py` | `PythonControlFlowProvider`：从 `ast` 模块构建基本块与边，且不导入该模块 |

## 说明

- 构建过程从不导入或执行目标模块，只解析源码文本并遍历生成的语法树。
- `try`/`except`、循环与提前 `return` 都以显式边建模，这正是判断处理函数内汇点是否可达的依据。
- 不支持的构造（例如动态执行的生成代码）会给出显式的近似说明，而不是猜测。
