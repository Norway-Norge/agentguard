<script setup lang="ts">
import type { HybridAttackPath } from '../types'

defineProps<{ paths: HybridAttackPath[] }>()
</script>

<template>
  <section class="plus-panel">
    <header><span>HYBRID EVIDENCE</span><h2>混合攻击路径</h2></header>
    <p v-if="!paths.length" class="empty">当前没有跨证据类型的混合路径。</p>
    <article v-for="path in paths" :key="path.hybrid_path_id">
      <strong>{{ path.root_cause }}</strong>
      <small>{{ path.proof_level }} · {{ path.reachability }} · {{ Math.round(path.confidence * 100) }}%</small>
      <div>指令图 {{ path.instruction_flow_ids.length }} 条 → 代码链 {{ path.taint_path_ids.length }} 条</div>
      <p v-for="conflict in path.conflicts" :key="conflict.conflict_id" class="conflict">
        冲突（{{ conflict.dimension }}）：{{ conflict.explanation }}
      </p>
    </article>
  </section>
</template>

<style scoped>
.plus-panel{background:#fff;border:1px solid #dce6df;border-radius:16px;padding:24px;margin-bottom:20px}.plus-panel header span{font-size:11px;letter-spacing:.16em;color:#16715b}.plus-panel h2{margin:6px 0 18px}.plus-panel article{display:grid;gap:6px;border-left:4px solid #287a64;background:#f6faf8;padding:14px;margin-top:10px}.plus-panel small{color:#63766e}.conflict{color:#a32b2b;background:#fff0f0;padding:8px}.empty{color:#788780}
</style>
