<script setup lang="ts">
import type { ResolutionAdvice as Advice } from '../types'

defineProps<{ advice?: Advice | null }>()
</script>

<template>
  <section class="advice-card">
    <span>LLM RESOLUTION ADVICE</span>
    <h3>个性化解决建议：{{ advice?.advice_status ?? 'DISABLED' }}</h3>
    <p v-if="advice?.summary">{{ advice.summary }}</p>
    <p v-else>未生成 LLM 个性化建议。安全决策不受影响。</p>
    <article v-for="action in advice?.recommended_actions ?? []" :key="`${action.action_type}-${action.title}`">
      <strong>{{ action.title }}</strong><small>{{ action.action_type }}</small>
      <p>{{ action.rationale }}</p><p>验证：{{ action.verification }}</p>
      <p v-if="action.server_ids?.length">Server：{{ action.server_ids.join('、') }}</p>
      <p v-if="action.cluster_ids?.length">根因簇：{{ action.cluster_ids.join('、') }}</p>
    </article>
    <footer>{{ advice?.disclaimer ?? '建议不参与评分或 Gate，也不会自动执行。' }}</footer>
  </section>
</template>

<style scoped>
.advice-card{background:#f5fbf8;border:1px solid #bedccb;border-radius:14px;padding:18px;margin-bottom:18px}.advice-card>span{font-size:10px;letter-spacing:.14em;color:#17684f}.advice-card h3{margin:6px 0}.advice-card article{border-top:1px solid #cfe3d8;padding:12px 0}.advice-card article small{margin-left:10px;color:#60786e}.advice-card footer{font-size:12px;font-weight:700;color:#52665e}
</style>
