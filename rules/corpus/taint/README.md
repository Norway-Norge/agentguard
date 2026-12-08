# Corpus: taint treatment

`English` · [中文](README_zh.md) · Parent: [corpus](../README.md)

Cases that pin taint *semantics*: which treatments may clear a label, which may only
transform it, and which must leave it in place. They are the reference for the
treatment-contract tests.

## Contents

| File | Expected | Meaning |
| --- | --- | --- |
| `guard-valid.json` | validates | A guard that checks the sink precondition before the sink |
| `sanitizer-valid.json` | validates | A sanitizer specific to the sink it protects |
| `declassifier-valid.json` | validates | An explicit, auditable declassification |
| `transform-preserves-labels.json` | preserves | A transform may change the encoding but never the labels |
| `wrong-sink.json` | no effect | A sanitizer for a different sink must not clear this one |
| `missing-precondition.json` | no effect | A guard without the sink precondition proves nothing |
| `bypass.json` | tainted | A treatment that the attacker can bypass keeps the label |

## Notes

- A transform can never make a value "safe"; only a sink-specific sanitizer with proof can.
- An unknown or unreachable treatment leaves the label `unknown`, which is never reported as
  safe.
