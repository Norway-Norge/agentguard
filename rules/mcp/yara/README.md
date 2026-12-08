# MCP YARA families

`English` · [中文](README_zh.md) · Parent: [mcp](../README.md)

Family-level signatures that only fire when several independent atoms co-occur in a bounded
local context. YARA supplies corroboration; it never fabricates a data-flow path.

## Contents

| File | Purpose |
| --- | --- |
| `implementation.yar` | Signature source with atom groups |
| `metadata.yaml` | `M-YARA-*` rule metadata: constraint `multiple_independent_atoms`, exclusion `single_atom_or_documentation_only` |

## Notes

- A single atom can never produce a critical finding; the compiler rejects rules with fewer
  than two signal groups.
- The `.yar` source and its metadata are validated together: a metadata entry without a
  matching compilable rule fails the registry load.
- Findings from this engine carry severity and location but no taint claim, so downstream
  fusion can treat them as supporting evidence only.
