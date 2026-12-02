<script setup lang="ts">
import type { UncertaintyAssessment } from '../types'

defineProps<{ assessments: UncertaintyAssessment[] }>()
</script>

<template>
  <section v-if="assessments.length" class="uncertainty-panel">
    <header><span>ANALYSIS LIMITS</span><h2>不确定性与分析缺口</h2></header>
    <article v-for="item in assessments" :key="item.assessment_id">
      <strong>{{ item.disposition }}</strong>
      <span>{{ item.reason_codes.join(' · ') }}</span>
      <p>分析：{{ item.analysis_status }} · 可达性：{{ item.reachability }} · 执行证明：{{ item.execution_proof }}</p>
      <p v-if="item.missing_required_roles.length">缺失：{{ item.missing_required_roles.join('、') }}</p>
    </article>
    <footer>UNKNOWN 不是安全结论；SUSPICIOUS 也不表示风险已被确定证明。</footer>
  </section>
</template>

<style scoped>
.uncertainty-panel{border:1px solid #e3bc72;background:#fffaf0;border-radius:16px;padding:22px;margin-bottom:20px}.uncertainty-panel header span{font-size:11px;letter-spacing:.14em;color:#986514}.uncertainty-panel h2{margin:5px 0 14px}.uncertainty-panel article{border-top:1px solid #ead9b7;padding:12px 0}.uncertainty-panel article span{margin-left:12px;color:#8a5a12}.uncertainty-panel p{margin:5px 0;color:#6c6253}.uncertainty-panel footer{font-size:12px;font-weight:700;color:#8a4c11}
</style>
