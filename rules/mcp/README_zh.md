# MCP 规则族

`中文` · [English](README.md) · 上级：[rules](../README_zh.md)

MCP 服务端检测的规则数据：静态引擎（正则、AST、协议、污点、YARA、依赖）、决定信号权重的分阶段授权策略、动态测试模板、运行时参数策略，以及离线配置/会话策略。

## 内容

| 路径 | 引擎 / 阶段 | 声明内容 |
| --- | --- | --- |
| [`regex/`](regex/README_zh.md) | 正则 | 高召回的元数据/描述模式（`M-REG-*`） |
| [`ast/`](ast/README_zh.md) | AST | 从已注册工具处理函数到高影响 API 的可达性（`M-AST-*`） |
| [`protocol/`](protocol/README_zh.md) | 协议 | 传输、认证、Schema 与注解一致性合约 |
| [`taint/`](taint/README_zh.md) | 污点 | 源、汇、变换、guard、sanitizer、declassifier、摘要与风险矩阵 |
| [`yara/`](yara/README_zh.md) | YARA | 由多个原子协同构成的实现特征族（`M-YARA-*`） |
| [`config/`](config/README_zh.md) | 离线 | MCP 配置/会话策略：服务键名、启动器、敏感环境变量名、危险片段 |
| [`stages/`](stages/README_zh.md) | 分阶段 | `static_attention` → 候选 → 正式授权及其证明合约 |
| [`dynamic/`](dynamic/README_zh.md) | 动态 | 隔离 Canary 模板与实时会话规则集 |
| [`runtime/`](runtime/README_zh.md) | 运行时 | 探针执行期间强制执行的参数策略（`RP-*`） |

## 约定

- 每条静态规则都带 `c_i`、严重度与测试清单（正例/反例/近反例/规避/性能）。
- 正则命中只是*注意力*，不构成可评分簇；由 `stages/` 说明哪些引擎输出可以升格、需要什么证明。
- 规则 ID 全局唯一；`MHB-01..08` 硬阻断在 `scoring/` 中引用，不在代码中重定义。
