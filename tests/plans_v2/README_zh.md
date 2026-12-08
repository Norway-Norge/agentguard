# Plans-v2 测试套件

`中文` · [English](README.md) · 上级：[tests](../README_zh.md)

M00–M10 套件按“断言什么”而非按模块组织：合约测试锁定共享结构，单元测试锁定单模块行为，集成测试跑真实 API，验收测试决定发布。

## 内容

| 路径 | 套件 |
| --- | --- |
| [`contract/`](contract/README_zh.md) | `test_m00`–`test_m10`：公共合约结构与不变量 |
| [`unit/`](unit/README_zh.md) | 逐模块行为，含运行时规则数据加载器 |
| [`integration/`](integration/README_zh.md) | 在真实检测器栈上跑真实 HTTP API（上传与远程流水线） |
| [`acceptance/`](acceptance/README_zh.md) | `test_m00`–`test_m10`：里程碑验收与发布证据 |
| `conftest.py` | `skill_source` 与 `mcp_source` fixture |
| `m02_helpers.py` … `m10_helpers.py` | 各模块输入与预期输出的构建器 |

## 说明

- 辅助函数只构造合法合约；需要*非法*取值的测试显式构造它，使失败模式保持可见。
- 每个套件都能在无网络环境下运行；集成测试使用进程内客户端。
- M00 测试断言未实现的模块会被上报为未实现——脚手架从不计入交付。
