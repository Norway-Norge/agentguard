# 语料：污点处置

`中文` · [English](README.md) · 上级：[corpus](../README_zh.md)

锁定污点*语义*的用例：哪些处置可以清除标签，哪些只能变换，哪些必须保留标签。它们是处置合约测试的参照。

## 内容

| 文件 | 预期 | 含义 |
| --- | --- | --- |
| `guard-valid.json` | 成立 | 在汇点之前校验汇点前置条件的 guard |
| `sanitizer-valid.json` | 成立 | 只对它所保护的汇点有效的 sanitizer |
| `declassifier-valid.json` | 成立 | 显式且可审计的降密 |
| `transform-preserves-labels.json` | 保留 | 变换可以改编码，但绝不改变标签 |
| `wrong-sink.json` | 无效 | 面向其他汇点的 sanitizer 不得清除本汇点污点 |
| `missing-precondition.json` | 无效 | 缺少汇点前置条件的 guard 什么也证明不了 |
| `bypass.json` | 仍为污点 | 可被攻击者绕过的处置必须保留标签 |

## 说明

- 变换永远不能使取值“安全”；只有带证明的、面向具体汇点的 sanitizer 才可以。
- 未知或不可达的处置会把标签留为 `unknown`，而 `unknown` 从不作为安全上报。
