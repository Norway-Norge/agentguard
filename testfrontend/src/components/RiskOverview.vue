<script setup lang="ts">
import { computed } from 'vue'

import type { ScanResult } from '../types'

const props = defineProps<{ result: ScanResult }>()

const score = computed(() => Math.max(0, Math.min(100, props.result.report.overall_score)))
const ringStyle = computed(() => ({
  background: `conic-gradient(var(--risk-color) ${score.value * 3.6}deg, #e7ecf2 0deg)`,
}))
const malicious = computed(
  () =>
    props.result.report.hard_block ||
    ['DO_NOT_INSTALL', 'BLOCK_CONNECTION'].includes(props.result.report.recommendation),
)
const decisionStatus = computed(() => {
  if (malicious.value) return 'blocked'
  if (props.result.report.recommendation === 'MANUAL_REVIEW') return 'suspicious'
  if (props.result.report.recommendation === 'SAFE_WITH_WARNING') return 'warning'
  return 'safe'
})
const severityClass = computed(() => props.result.report.risk_level.toLowerCase())

function recommendationLabel(value: string): string {
  const labels: Record<string, string> = {
    SAFE: '可以安装',
    SAFE_WITH_WARNING: '警告后安装',
    MANUAL_REVIEW: '需要人工复核',
    DO_NOT_INSTALL: '禁止安装',
    ALLOW_MONITORED: '允许并持续监控',
    CONNECT_WITH_GUARDRAILS: '受限连接',
    BLOCK_CONNECTION: '阻断连接',
  }
  return labels[value] ?? value
}
</script>

<template>
  <section class="risk-overview panel" :class="severityClass">
    <div class="risk-ring-wrap">
      <div class="risk-ring" :style="ringStyle">
        <div>
          <strong>{{ Math.round(score) }}</strong>
          <small>/ 100</small>
        </div>
      </div>
      <span class="risk-label">{{ result.report.risk_level }} RISK</span>
    </div>

    <div class="decision-copy">
      <span class="eyebrow">FINAL GATE DECISION</span>
      <h2>{{ recommendationLabel(result.report.recommendation) }}</h2>
      <p v-if="result.report.hard_block">
        结构化证据已满足 Hard Block 的全部必要条件，Gate 已强制拒绝该目标。
      </p>
      <p v-else-if="result.report.hard_block_candidates.length">
        检测到尚未满足全部证明条件的 Hard Block 候选；当前结论由风险分和策略模式决定，并非已验证强制阻断。
      </p>
      <p v-else-if="malicious">
        当前风险分超过策略阈值，因此 Gate 已拒绝该目标；本次决定未触发 Hard Block。
      </p>
      <p v-else-if="decisionStatus === 'suspicious'">
        当前证据存在未闭合或无法静态证明的风险关系，结论为可疑，需人工复核后再决定是否安装。
      </p>
      <p v-else-if="decisionStatus === 'warning'">
        当前证据未达到阻断阈值，但仍存在明确风险信号；仅建议在隔离、最小权限和持续监控下使用。
      </p>
      <p v-else>
        当前证据未触发强制阻断；请结合下方风险项、缓解建议和监控策略执行。
      </p>
      <div class="decision-tags">
        <span :class="['gate-badge', decisionStatus]">
          {{ decisionStatus.toUpperCase() }}
        </span>
        <span v-if="result.report.hard_block" class="hard-block-badge">HARD BLOCK</span>
        <span v-else-if="result.report.hard_block_candidates.length" class="hard-block-badge">
          HB CANDIDATE · {{ result.report.hard_block_candidates.length }}
        </span>
        <span>{{ result.task.target_type.replace('_', ' ').toUpperCase() }}</span>
      </div>
    </div>

    <div class="metric-stack">
      <div>
        <span>活跃风险</span>
        <strong>{{ result.report.finding_counts.active }}</strong>
        <small>/ {{ result.report.finding_counts.raw }} findings</small>
      </div>
      <div>
        <span>证据聚类</span>
        <strong>{{ result.report.clusters.length }}</strong>
        <small>{{ result.report.attack_paths.length }} attack paths</small>
      </div>
      <div>
        <span>污点路径</span>
        <strong>{{ result.report.taint_paths.length }}</strong>
        <small>{{ result.report.taint_paths.filter((path) => path.analysis_complete).length }} 条完整</small>
      </div>
    </div>
  </section>
</template>
