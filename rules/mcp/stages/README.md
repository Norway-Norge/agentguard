# Staged authority policies

`English` · [中文](README_zh.md) · Parent: [mcp](../README.md)

Decides how much authority each detector output carries. A regex hit starts as attention;
an AST or taint path starts as a candidate; only a rule with a satisfied proof contract is
promoted to formal evidence that can be scored.

## Contents

| File | Purpose |
| --- | --- |
| `policies.yaml` | Policy items: `rule_pattern`, `allowed_engines`, `stage`, `authority`, `initial_output`, `proof_contract.required`, `requested_checks`, `contributes_to_score_when` |

## Notes

- Authority is monotonic within a scan: evidence can be promoted, and can be demoted when a
  required proof dimension is missing, but a downgrade never silently erases the original
  observation.
- `contributes_to_score_when: null` means the rule may raise attention and trigger dynamic
  validation but can never add score on its own.
- Engines cannot borrow authority: an LLM verdict cannot claim an AST rule's proof.
