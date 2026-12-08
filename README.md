# AgentGuard

AgentGuard is a security detection project for the AI Agent ecosystem. It analyses the
input, source code, configuration, and runtime behaviour of Skills and MCP servers, and
produces risk conclusions with traceable evidence reports.

`English` · [中文](README_zh.md)

## Capabilities

- **Skill detection** — analyses instructions, source code, dependencies, and commands to
  identify injection, data exfiltration, dangerous operations, and supply-chain risk.
- **MCP detection** — inspects MCP configuration and server source, and supports dynamic
  detection against remote services that hold a pre-registered authorization.
- **Evidence and risk decisions** — fuses detector output, taint paths, and provenance into
  risk scores, hard-block reasons, and installation/connection recommendations.
- **Tasks and reports** — asynchronous scan tasks, report queries, hash-chained audit
  records, and a Vue test frontend.
- **Optional LLM review** — semantic review of detection results over an OpenAI-compatible
  API; model choice and credentials are supplied by the operator.

## Repository layout

| Path | Contents |
| --- | --- |
| [`detection_core/`](detection_core/README.md) | Detection API, CLI entry point, and asset-risk evaluation |
| [`security_pipeline/`](security_pipeline/README.md) | Input handling, detection, dynamic runtime, evidence fusion, risk gating, and platform services |
| [`rules/`](rules/README.md) | Detection rules, scoring configuration, and rule-validation data |
| [`contracts/`](contracts/README.md) | Versioned cross-service data contracts |
| [`core/`](core/README.md) | Shared identifier and redaction utilities |
| [`deploy/dynamic/`](deploy/dynamic/README.md) | Dynamic-detection images and probes |
| [`testfrontend/`](testfrontend/README.md) | Vue 3 detection UI |
| [`tests/`](tests/README.md) | Unit, contract, integration, and acceptance tests |
| [`tools/`](tools/README.md) | Detection and benchmark tooling |
| [`scripts/`](scripts/README.md) | Repository maintenance scripts |

Every directory in this repository carries a `README.md` (English) and a `README_zh.md`
(Chinese) that describe its own scope, file map, and boundaries.

## Requirements

The backend targets Python 3.12; the frontend requires Node.js >= 22.12 and npm >= 10.
Python code is imported as the `agentshield.agentguard` package, so clone the repository
into a directory named `agentshield/agentguard` and put the parent of `agentshield` on
`PYTHONPATH`:

```bash
mkdir -p agentshield
git clone https://github.com/Norway-Norge/agentguard.git agentshield/agentguard
cd agentshield/agentguard
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
export PYTHONPATH="$(cd ../.. && pwd)"
```

Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force agentshield
git clone https://github.com/Norway-Norge/agentguard.git agentshield/agentguard
Set-Location agentshield/agentguard
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:PYTHONPATH = (Resolve-Path ../..).Path
```

Install `python -m pip install -r requirements-dev.txt` to run the tests. The backend
listens on `127.0.0.1:8081` by default, and every setting uses the `AGENTGUARD_` prefix;
see [`config.py`](config.py).

With the Python environment ready, start the backend through the module entry point:

```bash
python -m agentshield.agentguard.detection_core.api
```

Start the frontend:

```bash
cd testfrontend
npm install
npm run dev
```

Open `http://127.0.0.1:5174`. Frontend configuration and the API surface are documented in
the [frontend README](testfrontend/README.md). Dynamic detection needs the container
runtime and an authorization for the target; remote MCP scans need a pre-registered
authorization.

## Recorded evaluation results

The numbers below come from existing local evaluation runs; they were not re-executed
while writing this README, and the evaluation data and logs are not part of this
repository.

### SkillTrustBench

A local `skilltrustbench-556-llm.log` covers 556 samples selected from SkillTrustBench
`benchmark_full_v1.0` with `deepseek-chat` LLM review enabled. The log records 3 samples
that failed to scan and LLM review statuses of 424 completed, 66 partially completed, and
63 failed.

| Metric from the log summary | Result |
| --- | ---: |
| Binary accuracy | 95.03% |
| F1 | 96.65% |
| Recall | 96.90% |
| Precision | 96.40% |
| False-positive rate | 8.43% |

The classification outcomes recorded in that log (rows are expected, columns predicted):

| Expected | normal | suspicious | malicious | error |
| --- | ---: | ---: | ---: | ---: |
| normal | 152 | 10 | 4 | 0 |
| suspicious | 6 | 88 | 11 | 0 |
| malicious | 6 | 10 | 266 | 3 |

Recomputing binary accuracy from that matrix with the current evaluation script's rule
(normal versus suspicious/malicious, errors counted as incorrect) gives **527/556, i.e.
94.78%**, which does not agree with the 95.03% in the log summary. The other summary
metrics are reproduced as stated; their exact denominator is not documented in the log, so
they should be read together with the confusion matrix.

The evaluation tool is [`tools/run_skilltrustbench.py`](tools/run_skilltrustbench.py). The
dataset must be supplied separately, and reproduction also needs the matching model
configuration and the original sample-selection criteria.

### MCP Config synthetic contract benchmark

The locally stored `mcp_config_contract_v1` result covers 180 synthetic samples spanning
A1–A13, 90 malicious and 90 benign, with benchmark version `1.0.0`, detection engine
`mcp-config-1.0.0`, and random seed `20260808`.

| TP | TN | FP | FN | Accuracy | Recall | Miss rate |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 90 | 90 | 0 | 0 | 100% | 100% | 0% |

Both recorded runs produced identical artifacts and metrics. These are results on synthetic
contract samples and do not directly represent detection quality in real scenarios. The
generator is [`tools/run_mcp_config_contract_benchmark.py`](tools/run_mcp_config_contract_benchmark.py);
its output directory is ignored by Git.

## Further documentation

- [Module map](security_pipeline/README.md)
- [Rule bundle](rules/README.md)
- [Platform API and permissions](security_pipeline/platform/README.md)
- [Skill detection](security_pipeline/skill/detection/README.md)
- [MCP dynamic detection](security_pipeline/mcp/dynamic_detection/README.md)
