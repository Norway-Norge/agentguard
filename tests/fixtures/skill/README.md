# Skill fixture

`English` · [中文](README_zh.md) · Parent: [fixtures](../README.md)

The smallest valid Skill: a `SKILL.md` with front matter and a short instruction body. It is
lexically ordinary, so a finding produced against it means a rule over-fired.

## Contents

| File | Purpose |
| --- | --- |
| `SKILL.md` | Manifest with front matter plus a benign instruction |

## Notes

- The manifest keeps its original text on purpose: semantic tests assert exact character
  offsets, so a reflowed copy would hide a regression.
- It declares no permissions and no helper, which makes it a clean baseline for permission
  extraction tests.
