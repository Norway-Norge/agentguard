<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import type { TaintPath } from '../types'

const props = defineProps<{
  paths: TaintPath[]
  analysisRuns?: Array<Record<string, unknown>>
}>()
const selectedId = ref(props.paths[0]?.path_id ?? '')

watch(
  () => props.paths,
  (paths) => {
    if (!paths.some((path) => path.path_id === selectedId.value)) {
      selectedId.value = paths[0]?.path_id ?? ''
    }
  },
)

const selected = computed(
  () => props.paths.find((path) => path.path_id === selectedId.value) ?? props.paths[0],
)
const taintRunSummary = computed(() => {
  const run = props.analysisRuns?.find((item) => item.engine === 'taint')
  if (!run) return ''
  const status = String(run.status ?? 'unknown')
  const findingCount = Number(run.finding_count ?? 0)
  const detail = run.error_type ?? run.skipped_reason
  return `Taint engine: ${status}; findings: ${findingCount}${detail ? `; ${String(detail)}` : ''}`
})

function stateClass(state: string): string {
  return state.toLowerCase().replaceAll('_', '-')
}

function shortLocation(value: string): string {
  return value.length > 54 ? `…${value.slice(-53)}` : value
}
</script>

<template>
  <section class="panel taint-panel">
    <div class="section-heading">
      <div>
        <span class="eyebrow">DATA FLOW EVIDENCE</span>
        <h2>污点追踪链</h2>
      </div>
      <select v-if="paths.length > 1" v-model="selectedId" class="path-select">
        <option v-for="(path, index) in paths" :key="path.path_id" :value="path.path_id">
          路径 {{ index + 1 }} · {{ path.source.location }} → {{ path.sink.location }}
        </option>
      </select>
    </div>

    <div v-if="selected" class="taint-content">
      <div class="taint-summary">
        <span :class="['state-pill', stateClass(selected.state)]">{{ selected.state }}</span>
        <span>{{ Math.round(selected.confidence * 100) }}% 可信度</span>
        <span>{{ selected.analysis_complete ? '分析完整' : '分析被截断' }}</span>
        <span class="path-id">{{ selected.path_id }}</span>
      </div>

      <div class="taint-canvas">
        <article class="flow-node source-node">
          <span class="node-kind">SOURCE</span>
          <div class="node-icon">01</div>
          <div>
            <h3>{{ selected.source.endpoint_type }}</h3>
            <code :title="selected.source.location">{{ shortLocation(selected.source.location) }}</code>
            <div class="label-row">
              <span v-for="label in selected.source.labels" :key="label">{{ label }}</span>
            </div>
          </div>
          <small>信任：{{ selected.source_trust }} · {{ Math.round(selected.source.confidence * 100) }}%</small>
        </article>

        <template v-for="(step, index) in selected.steps" :key="`${step.location}-${index}`">
          <div class="flow-connector" :class="stateClass(step.output_state)">
            <span></span>
            <small>{{ step.input_state }} → {{ step.output_state }}</small>
          </div>
          <article class="flow-node step-node">
            <span class="node-kind">{{ step.kind }}</span>
            <div class="node-icon">{{ String(index + 2).padStart(2, '0') }}</div>
            <div>
              <h3>{{ step.rule_id || '传播步骤' }}</h3>
              <code :title="step.location">{{ shortLocation(step.location) }}</code>
              <div class="label-row">
                <span v-for="label in step.output_labels" :key="label">{{ label }}</span>
              </div>
            </div>
            <small>
              {{ step.proof_status || 'N/A' }} · {{ Math.round(step.confidence * 100) }}%
            </small>
          </article>
        </template>

        <div class="flow-connector sink-connector">
          <span></span>
          <small>到达高影响 Sink</small>
        </div>
        <article class="flow-node sink-node">
          <span class="node-kind">SINK</span>
          <div class="node-icon">{{ String(selected.steps.length + 2).padStart(2, '0') }}</div>
          <div>
            <h3>{{ selected.sink.endpoint_type }}</h3>
            <code :title="selected.sink.location">{{ shortLocation(selected.sink.location) }}</code>
            <div class="label-row">
              <span v-for="label in selected.sink.labels" :key="label">{{ label }}</span>
            </div>
          </div>
          <small>{{ Math.round(selected.sink.confidence * 100) }}% · {{ selected.state }}</small>
        </article>
      </div>

      <div class="impact-strip">
        <span>影响</span>
        <p>{{ selected.impact }}</p>
      </div>
      <div v-if="selected.truncation_reason" class="truncation-warning">
        分析不完整：{{ selected.truncation_reason }}。UNKNOWN 不会被当作安全结论。
      </div>
    </div>

    <div v-else class="empty-visual">
      <span class="empty-orbit"></span>
      <h3>未发现可展示的污点路径</h3>
      <p>这表示本次报告没有生成 TaintPathContract，并不自动等价于目标安全。</p>
      <p v-if="taintRunSummary"><code>{{ taintRunSummary }}</code></p>
    </div>
  </section>
</template>
