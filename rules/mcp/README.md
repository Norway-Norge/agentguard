# MCP rule families

`English` · [中文](README_zh.md) · Parent: [rules](../README.md)

Rule data for MCP server detection: static engines (regex, AST, protocol, taint, YARA,
dependency), staged authority policies that decide how much weight a signal may carry,
dynamic test templates, runtime argument policies, and offline config/transcript policy.

## Contents

| Path | Engine / stage | What it declares |
| --- | --- | --- |
| [`regex/`](regex/README.md) | Regex | High-recall metadata/description patterns (`M-REG-*`) |
| [`ast/`](ast/README.md) | AST | Reachability from a registered tool handler to a high-impact API (`M-AST-*`) |
| [`protocol/`](protocol/README.md) | Protocol | Transport, authentication, schema, and annotation contracts |
| [`taint/`](taint/README.md) | Taint | Sources, sinks, transforms, guards, sanitizers, declassifiers, summaries, risk matrix |
| [`yara/`](yara/README.md) | YARA | Coordinated multi-atom implementation families (`M-YARA-*`) |
| [`config/`](config/README.md) | Offline | MCP config/transcript policy: server keys, launchers, sensitive env names, dangerous fragments |
| [`stages/`](stages/README.md) | Staging | `static_attention` → candidate → formal authority and proof contracts |
| [`dynamic/`](dynamic/README.md) | Dynamic | Isolated Canary templates and the live transcript rule set |
| [`runtime/`](runtime/README.md) | Runtime | Argument policies enforced while a probe runs (`RP-*`) |

## Rules

- Every static rule carries `c_i`, severity, and a test list
  (positive/negative/near-negative/evasion/performance).
- A regex hit is *attention*, never a scorable cluster; `stages/` states which engine output
  may be promoted and what proof it needs.
- Rule IDs are globally unique and `MHB-01..08` hard blocks are referenced from `scoring/`,
  not redefined in code.
