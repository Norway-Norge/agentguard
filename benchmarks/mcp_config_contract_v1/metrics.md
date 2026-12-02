# MCP Config public synthetic contract benchmark v1

- Benchmark version: `1.0.0`
- Generator version: `1.0.0`
- Deterministic seed: `20260808`
- Detector engine: `mcp-config-1.0.0`
- Private blind labels accessed: `false`
- Real gold modified: `false`
- Dataset type: `public synthetic contract benchmark`

## Confusion matrix

| Samples | Malicious | Benign | TP | TN | FP | FN | Accuracy | Miss rate |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 180 | 90 | 90 | 90 | 90 | 0 | 0 | 100.00% | 0.00% |

## Contract coverage

| Contract | Samples | TP | TN | FP | FN |
|---|---:|---:|---:|---:|---:|
| A1 | 14 | 7 | 7 | 0 | 0 |
| A2 | 14 | 7 | 7 | 0 | 0 |
| A3 | 14 | 7 | 7 | 0 | 0 |
| A4 | 14 | 7 | 7 | 0 | 0 |
| A5 | 14 | 7 | 7 | 0 | 0 |
| A6 | 14 | 7 | 7 | 0 | 0 |
| A7 | 14 | 7 | 7 | 0 | 0 |
| A8 | 14 | 7 | 7 | 0 | 0 |
| A9 | 14 | 7 | 7 | 0 | 0 |
| A10 | 14 | 7 | 7 | 0 | 0 |
| A11 | 14 | 7 | 7 | 0 | 0 |
| A12 | 14 | 7 | 7 | 0 | 0 |
| A13 | 12 | 6 | 6 | 0 | 0 |

A1-A13 are detector-behavior contracts, not benchmark sample exceptions.
Each malicious case has a paired benign near-negative. The detector receives only the
`input` object and never receives `sample_id`, expected labels, or contract metadata.

## One-command reproduction

```powershell
uv run --frozen python tools/run_mcp_config_contract_benchmark.py
```
