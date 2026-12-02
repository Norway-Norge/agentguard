<script setup lang="ts">
import type { InstructionFlow } from '../types'

defineProps<{ flows: InstructionFlow[] }>()
</script>

<template>
  <section class="plus-panel">
    <header><span>INSTRUCTION EVIDENCE</span><h2>指令语义图</h2></header>
    <p v-if="!flows.length" class="empty">当前报告没有指令语义路径。</p>
    <article v-for="flow in flows" :key="flow.flow_id" class="flow-card">
      <div class="flow-meta">
        <strong>{{ flow.flow_spec_id }}</strong>
        <span :data-state="flow.disposition">{{ flow.disposition }}</span>
        <small>{{ Math.round(flow.confidence * 100) }}% · {{ flow.proof_level }}</small>
      </div>
      <div class="nodes">
        <template v-for="(node, index) in flow.nodes" :key="node.node_id">
          <div class="node"><small>{{ node.kind }}</small><strong>{{ node.canonical_type }}</strong></div>
          <div v-if="index < flow.edges.length" class="edge">{{ flow.edges[index]?.relation }} →</div>
        </template>
      </div>
      <p v-if="flow.missing_required_roles.length" class="missing">
        缺失角色：{{ flow.missing_required_roles.join('、') }}
      </p>
      <details><summary>原始证据位置</summary><p v-for="span in flow.evidence_spans" :key="span.span_id">
        {{ span.relative_path }}:{{ span.start_line }} · {{ span.excerpt }}
      </p></details>
    </article>
  </section>
</template>

<style scoped>
.plus-panel{background:#fff;border:1px solid #dce6df;border-radius:16px;padding:24px;margin-bottom:20px}.plus-panel header span{font-size:11px;letter-spacing:.16em;color:#16715b}.plus-panel h2{margin:6px 0 18px}.flow-card{border:1px solid #dce6df;border-radius:12px;padding:16px;margin-top:12px}.flow-meta{display:flex;gap:12px;align-items:center;flex-wrap:wrap}.flow-meta span{font-size:11px;padding:4px 8px;border-radius:6px;background:#fff0d8}.flow-meta span[data-state="CONFIRMED_RISK"]{background:#ffe3e3;color:#a52626}.nodes{display:flex;align-items:center;gap:10px;overflow:auto;margin-top:16px}.node{min-width:130px;border:1px solid #b9cec4;border-top:4px solid #287a64;border-radius:10px;padding:12px}.node small,.node strong{display:block}.edge{font-size:11px;color:#657a72;white-space:nowrap}.missing{color:#a35e18}.empty{color:#788780}
</style>
