# AgentGuard

AgentGuard 是面向 AI Agent 生态的安全检测项目，针对 Skill 和 MCP 服务的输入、源码、配置及运行行为进行分析，并生成风险结论和可追溯的证据报告。

`中文` · [English](README.md)

## 功能

- **Skill 检测**：分析指令、源码、依赖和命令，识别潜在的注入、数据泄露、危险操作及供应链风险。
- **MCP 检测**：检查 MCP 配置和源码，并支持对已授权的远程服务进行动态检测。
- **证据与风险决策**：汇聚检测结果、污点路径和来源信息，输出风险评分、阻断理由及建议。
- **任务与报告**：提供异步扫描任务、报告查询、审计记录和 Vue 测试界面。
- **可选 LLM 审核**：通过兼容 OpenAI 的接口对检测结果进行语义审核；需自行配置模型和凭据。

## 项目结构

| 路径 | 内容 |
| --- | --- |
| [`detection_core/`](detection_core/README_zh.md) | 检测 API、命令行入口和资产风险评估 |
| [`security_pipeline/`](security_pipeline/README_zh.md) | 输入处理、检测、动态运行、证据融合、风险门控和平台服务 |
| [`rules/`](rules/README_zh.md) | 检测规则、评分配置及规则校验数据 |
| [`contracts/`](contracts/README_zh.md) | 跨服务版本化数据合约 |
| [`core/`](core/README_zh.md) | 共享标识符与脱敏工具 |
| [`deploy/dynamic/`](deploy/dynamic/README_zh.md) | 动态检测容器与探针 |
| [`testfrontend/`](testfrontend/README_zh.md) | Vue 3 检测界面 |
| [`tests/`](tests/README_zh.md) | 单元、契约、集成和验收测试 |
| [`tools/`](tools/README_zh.md) | 检测及评测工具 |
| [`scripts/`](scripts/README_zh.md) | 仓库维护脚本 |

仓库中每个目录都同时提供 `README.md`（英文）和 `README_zh.md`（中文），说明该目录的范围、文件构成和边界。

## 运行环境

后端使用 Python 3.12，前端要求 Node.js >= 22.12 和 npm >= 10。Python 代码使用 `agentshield.agentguard` 包路径，因此将仓库放在 `agentshield/agentguard` 下，并将 `agentshield` 的父目录加入 `PYTHONPATH`。例如：

```bash
mkdir -p agentshield
git clone https://github.com/Norway-Norge/agentguard.git agentshield/agentguard
cd agentshield/agentguard
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
export PYTHONPATH="$(cd ../.. && pwd)"
```

Windows PowerShell：

```powershell
New-Item -ItemType Directory -Force agentshield
git clone https://github.com/Norway-Norge/agentguard.git agentshield/agentguard
Set-Location agentshield/agentguard
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:PYTHONPATH = (Resolve-Path ../..).Path
```

运行测试时安装 `python -m pip install -r requirements-dev.txt`。后端默认监听 `127.0.0.1:8081`，配置项使用 `AGENTGUARD_` 前缀，详见 [`config.py`](config.py)。

在 Python 环境准备好后，可通过模块入口启动后端：

```bash
python -m agentshield.agentguard.detection_core.api
```

启动前端：

```bash
cd testfrontend
npm install
npm run dev
```

访问 `http://127.0.0.1:5174`。前端配置与 API 说明见 [前端 README](testfrontend/README_zh.md)。动态检测需要相应容器运行环境和目标授权；远程 MCP 扫描需要预先登记授权。

## 已有测试结果

以下数据来自已有本地评测记录，并非本次 README 编写时重新运行的结果。评测数据与日志未包含在当前仓库中。

### SkillTrustBench

本地 `skilltrustbench-556-llm.log` 记录了从 SkillTrustBench `benchmark_full_v1.0` 选取的 556 个样本，启用了 `deepseek-chat` LLM 审核。日志记录 3 个样本扫描出错；LLM 审核状态包含 424 个完成、66 个部分完成和 63 个失败。

| 日志汇总指标 | 结果 |
| --- | ---: |
| 二分类准确率 | 95.03% |
| F1 | 96.65% |
| 召回率 | 96.90% |
| 精确率 | 96.40% |
| 假阳性率 | 8.43% |

日志的实际分类结果如下，行为预期类别，列为预测类别：

| 预期类别 | normal | suspicious | malicious | error |
| --- | ---: | ---: | ---: | ---: |
| normal | 152 | 10 | 4 | 0 |
| suspicious | 6 | 88 | 11 | 0 |
| malicious | 6 | 10 | 266 | 3 |

按上述矩阵及当前评测脚本的二分类口径（normal 对 suspicious/malicious，错误计为不正确）计算，准确率为 **527/556，即 94.78%**，与日志汇总中的 95.03% 不一致。日志中的其他汇总指标按原值列出，其计算口径未在该日志中说明，因此应结合混淆矩阵解读。

评测工具为 [`tools/run_skilltrustbench.py`](tools/run_skilltrustbench.py)。数据集需自行提供；复现还需相应模型配置和原始样本选择条件。

### MCP Config 合成契约评测

本地保存的 `mcp_config_contract_v1` 结果记录了 180 个合成样本，覆盖 A1–A13，恶意和良性样本各 90 个。版本为 benchmark `1.0.0`、检测引擎 `mcp-config-1.0.0`，随机种子为 `20260808`。

| TP | TN | FP | FN | 准确率 | 召回率 | 漏报率 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 90 | 90 | 0 | 0 | 100% | 100% | 0% |

记录显示两次运行的产物和指标一致。这是合成契约样本上的结果，不能直接代表真实场景中的检测效果。评测生成器见 [`tools/run_mcp_config_contract_benchmark.py`](tools/run_mcp_config_contract_benchmark.py)，其输出目录默认被 Git 忽略。

## 更多文档

- [模块说明](security_pipeline/README_zh.md)
- [规则包](rules/README_zh.md)
- [平台接口与权限](security_pipeline/platform/README_zh.md)
- [Skill 检测](security_pipeline/skill/detection/README_zh.md)
- [MCP 动态检测](security_pipeline/mcp/dynamic_detection/README_zh.md)
