# Supply-chain enrichment

`English` · [中文](README_zh.md) · Parent: [security_pipeline](../README.md)

Target-neutral dependency resolution shared by the Skill and MCP pipelines: one registry
interface, one set of statuses, and one coordinate model, so both families describe a
dependency the same way.

## Contents

| File | Purpose |
| --- | --- |
| `registry.py` | `RegistryCoordinate`, `RegistryEntry`, `RegistryResolution`, `RegistryLookupStatus`, `RegistryResolver`, `RegistryScanner` |

## Notes

- Lookup results carry a status (`resolved`, `not_found`, `unavailable`, …), so a failed
  lookup can never be mistaken for a clean dependency.
- The module resolves metadata only; it never downloads or executes a package.
- Providers are pluggable, which is why the two pipelines can share the enrichment without
  sharing a target model.
