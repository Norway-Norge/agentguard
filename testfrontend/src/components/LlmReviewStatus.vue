<script setup lang="ts">
import type { LlmDetectionReviewBatch } from '../types'

defineProps<{
  review?: LlmDetectionReviewBatch | null
  analysisSummary?: Record<string, string | number | boolean | null>
}>()
</script>

<template>
  <section class="llm-card">
    <span>LLM DETECTION REVIEW</span>
    <h3>检测复核：{{ review?.status ?? 'DISABLED' }}</h3>
    <p v-if="review?.model">{{ review.model }} · {{ review.prompt_version }} · {{ Math.round(review.latency_ms) }}ms</p>
    <p v-else>确定性结果保持有效；LLM 未参与或未完成复核。</p>
    <p v-if="review">
      覆盖率 {{ Math.round(review.coverage_ratio * 100) }}% ·
      {{ review.reviewed_subject_count }}/{{ review.eligible_subject_count }} 个复核对象 ·
      失败 {{ review.failed_subject_count }}
    </p>
    <p v-if="review?.degraded" class="warning">已降级：{{ review.degradation_reason }}</p>
    <p v-if="analysisSummary?.dynamic_override_applied === true" class="dynamic-override">
      此处 LLM 结论仅基于动态执行前的静态证据；最终检测结果已由后续确认的动态 Oracle
      证据和完整攻击链覆盖。
    </p>
    <ul v-if="review?.reviews.length"><li v-for="item in review.reviews" :key="item.finding_id">
      {{ item.finding_id }} · {{ item.verdict }} {{ Math.round(item.probability * 100) }}% · {{ item.reason }}
    </li></ul>
    <small>HIGH/CRITICAL 始终保留；复核不能修改严重度或证据路径。</small>
  </section>
</template>

<style scoped>
.llm-card{background:#f3f7ff;border:1px solid #cbd9f3;border-radius:14px;padding:18px;margin-bottom:18px}.llm-card>span{font-size:10px;letter-spacing:.14em;color:#325b9c}.llm-card h3{margin:6px 0}.llm-card p{color:#53647d}.warning{color:#9b3c28!important}.dynamic-override{color:#8a3b12!important;font-weight:700}.llm-card small{font-weight:700}.llm-card ul{padding-left:20px}
</style>
