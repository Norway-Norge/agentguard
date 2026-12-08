# 维护脚本

`中文` · [English](README.md) · 上级：[AgentGuard](../README_zh.md)

由维护者运行（而非测试套件运行）的仓库卫生检查。脚本短小、只读且失败即报错，可直接接入 CI 或推送前钩子。

## 内容

| 文件 | 用途 |
| --- | --- |
| `audit_plans_v2_runtime_hardcoding.py` | 当流水线运行时代码出现特定目标身份或本机绝对路径时失败 |

## 用法

```bash
python scripts/audit_plans_v2_runtime_hardcoding.py
```

## 约定

- 本目录脚本不得导入可选第三方依赖：它们在依赖安装之前就要能运行。
- 非零退出码表示仓库违反了自身规则，输出会指出文件与行号。
- 基准运行器与评测脚本位于 [`tools/`](../tools/README_zh.md)，不放在这里。
