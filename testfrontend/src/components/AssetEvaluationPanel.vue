<script setup lang="ts">
import { computed, ref } from 'vue'

import {
  ApiError,
  createAssetEvaluation,
  downloadAssetEvaluation,
  finalizeAssetEvaluation,
  refreshAssetEvaluation,
} from '../api'
import type { AssetEvaluationRun, AuthSettings } from '../types'

interface TaskOption {
  taskId: string
  sourceLabel: string
  targetType: string
}

const props = defineProps<{
  settings: AuthSettings
  tasks: TaskOption[]
}>()

const manifestFile = ref<File | null>(null)
const skillBindingsText = ref('{}')
const mcpTaskId = ref('')
const run = ref<AssetEvaluationRun | null>(null)
const busy = ref(false)
const error = ref('')

const metrics = computed(() => run.value?.report.overall ?? null)
const canFinalize = computed(() => run.value?.report.status === 'ready')

function percent(value: number | null | undefined): string {
  return value === null || value === undefined ? 'N/A' : `${(value * 100).toFixed(2)}%`
}

async function selectManifest(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement
  manifestFile.value = input.files?.[0] ?? null
  if (!manifestFile.value || !manifestFile.value.name.toLowerCase().endsWith('.json')) return
  try {
    const parsed = JSON.parse(await manifestFile.value.text()) as {
      assets?: Array<{ asset_id: string; asset_type: string; display_name: string }>
    }
    const bindings: Record<string, string> = {}
    for (const asset of parsed.assets ?? []) {
      if (asset.asset_type !== 'skill') continue
      const identity = asset.asset_id.split(':', 2)[1]?.toLowerCase() ?? ''
      const matched = props.tasks.find((task) =>
        task.targetType === 'skill' &&
        (task.sourceLabel.toLowerCase().includes(identity) ||
          task.sourceLabel.toLowerCase().includes(asset.display_name.toLowerCase()))
      )
      bindings[asset.asset_id] = matched?.taskId ?? ''
    }
    skillBindingsText.value = JSON.stringify(bindings, null, 2)
    const mcp = props.tasks.find((task) => task.targetType === 'mcp_source')
    if (mcp) mcpTaskId.value = mcp.taskId
  } catch {
    // The backend performs authoritative validation and also accepts YAML manifests.
  }
}

function message(value: unknown): string {
  if (value instanceof ApiError) return `${value.message}${value.code ? ` (${value.code})` : ''}`
  return value instanceof Error ? value.message : '评测请求失败'
}

async function create(): Promise<void> {
  if (!manifestFile.value) {
    error.value = '请先选择 JSON 或 YAML 真值清单。'
    return
  }
  busy.value = true
  error.value = ''
  try {
    const bindings = JSON.parse(skillBindingsText.value) as Record<string, string>
    run.value = await createAssetEvaluation(
      props.settings,
      manifestFile.value,
      bindings,
      mcpTaskId.value.trim(),
    )
  } catch (value) {
    error.value = message(value)
  } finally {
    busy.value = false
  }
}

async function refresh(): Promise<void> {
  if (!run.value) return
  busy.value = true
  error.value = ''
  try {
    run.value = await refreshAssetEvaluation(props.settings, run.value.report.evaluation_id)
  } catch (value) {
    error.value = message(value)
  } finally {
    busy.value = false
  }
}

async function finalize(): Promise<void> {
  if (!run.value) return
  busy.value = true
  error.value = ''
  try {
    run.value = await finalizeAssetEvaluation(props.settings, run.value.report.evaluation_id)
  } catch (value) {
    error.value = message(value)
  } finally {
    busy.value = false
  }
}

async function download(format: 'json' | 'csv' | 'markdown'): Promise<void> {
  if (!run.value) return
  try {
    const blob = await downloadAssetEvaluation(
      props.settings,
      run.value.report.evaluation_id,
      format,
    )
    const href = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = href
    anchor.download = `${run.value.report.benchmark_id}.${format === 'markdown' ? 'md' : format}`
    anchor.click()
    URL.revokeObjectURL(href)
  } catch (value) {
    error.value = message(value)
  }
}
</script>

<template>
  <section class="asset-evaluation panel">
    <header>
      <div>
        <span class="eyebrow">STATIC + DYNAMIC BENCHMARK</span>
        <h2>全靶场资产风险评测</h2>
      </div>
      <span v-if="run" :class="['evaluation-state', run.report.status]">
        {{ run.report.status }}
      </span>
    </header>

    <p class="evaluation-note">
      真值仅用于最终评测，不参与检测规则。只有静态任务和全部必要动态候选完成后，才能冻结准确率与漏报率。
    </p>

    <div class="evaluation-form">
      <label>
        <span>真值清单（JSON/YAML）</span>
        <input type="file" accept=".json,.yaml,.yml,application/json" @change="selectManifest">
      </label>
      <label>
        <span>MCP Repository 任务 ID</span>
        <input v-model="mcpTaskId" placeholder="task_..." spellcheck="false">
      </label>
      <label class="bindings-field">
        <span>Skill 资产到任务 ID 的绑定（JSON）</span>
        <textarea v-model="skillBindingsText" rows="9" spellcheck="false"></textarea>
      </label>
    </div>

    <details v-if="tasks.length" class="session-tasks">
      <summary>本次会话可用任务（{{ tasks.length }}）</summary>
      <ul>
        <li v-for="task in tasks" :key="task.taskId">
          <code>{{ task.taskId }}</code>
          <span>{{ task.targetType }} · {{ task.sourceLabel }}</span>
        </li>
      </ul>
    </details>

    <div class="evaluation-actions">
      <button type="button" :disabled="busy" @click="create">
        {{ busy ? '处理中…' : '创建/重建评测' }}
      </button>
      <button v-if="run" type="button" :disabled="busy" @click="refresh">刷新动态状态</button>
      <button v-if="run" type="button" :disabled="busy || !canFinalize" @click="finalize">
        冻结最终指标
      </button>
    </div>

    <p v-if="error" class="evaluation-error">{{ error }}</p>

    <template v-if="run && metrics">
      <div class="metric-grid">
        <article><span>资产完成</span><strong>{{ metrics.completed_assets }}/{{ metrics.total_assets }}</strong></article>
        <article><span>TP / TN</span><strong>{{ metrics.tp }} / {{ metrics.tn }}</strong></article>
        <article><span>FP / FN</span><strong>{{ metrics.fp }} / {{ metrics.fn }}</strong></article>
        <article><span>准确率</span><strong>{{ percent(metrics.accuracy) }}</strong></article>
        <article><span>漏报率</span><strong>{{ percent(metrics.false_negative_rate) }}</strong></article>
        <article><span>动态完成资产</span><strong>{{ metrics.completed_assets }}</strong></article>
      </div>

      <div v-if="run.report.blocking_reasons.length" class="blocking-reasons">
        <strong>尚不能冻结：</strong>
        <ul><li v-for="reason in run.report.blocking_reasons" :key="reason"><code>{{ reason }}</code></li></ul>
      </div>

      <div class="asset-table-wrap">
        <table>
          <thead>
            <tr><th>资产</th><th>真值</th><th>最终预测</th><th>结果</th><th>分数</th><th>动态覆盖</th><th>建议</th></tr>
          </thead>
          <tbody>
            <tr v-for="asset in run.report.assets" :key="asset.asset_id" :class="asset.outcome.toLowerCase()">
              <td><strong>{{ asset.display_name }}</strong><small>{{ asset.asset_id }}</small></td>
              <td>{{ asset.ground_truth_risky ? '风险' : '非风险' }}</td>
              <td>{{ asset.predicted_risky == null ? '未完成' : asset.predicted_risky ? '风险' : '非风险' }}</td>
              <td><b>{{ asset.outcome }}</b></td>
              <td>{{ asset.final_score == null ? 'N/A' : asset.final_score.toFixed(1) }}</td>
              <td>{{ asset.dynamic_coverage.completed_candidates }}/{{ asset.dynamic_coverage.required_candidates }}</td>
              <td><code>{{ asset.final_recommendation || 'N/A' }}</code></td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="export-row">
        <button type="button" @click="download('json')">导出 JSON</button>
        <button type="button" @click="download('csv')">导出 CSV</button>
        <button type="button" @click="download('markdown')">导出 Markdown</button>
      </div>
    </template>
  </section>
</template>

<style scoped>
.asset-evaluation { display: grid; gap: 18px; margin-top: 24px; }
.asset-evaluation > header { display: flex; align-items: start; justify-content: space-between; gap: 16px; }
.asset-evaluation h2 { margin: 4px 0 0; }
.evaluation-note { margin: 0; color: var(--muted, #64736a); }
.evaluation-form { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
.evaluation-form label { display: grid; gap: 7px; font-size: .84rem; font-weight: 700; }
.evaluation-form input, .evaluation-form textarea { border: 1px solid #d8dfdb; border-radius: 8px; padding: 10px 12px; background: #fff; font: inherit; }
.bindings-field { grid-column: 1 / -1; }
.bindings-field textarea { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: .8rem; }
.session-tasks { color: var(--muted, #64736a); }
.session-tasks ul { display: grid; gap: 5px; padding-left: 18px; }
.session-tasks li { display: flex; flex-wrap: wrap; gap: 10px; }
.evaluation-actions, .export-row { display: flex; flex-wrap: wrap; gap: 10px; }
.evaluation-actions button, .export-row button { border: 0; border-radius: 8px; padding: 10px 14px; background: #173f35; color: #fff; cursor: pointer; }
.evaluation-actions button:disabled { opacity: .45; cursor: not-allowed; }
.evaluation-state { border-radius: 999px; padding: 6px 10px; font: 700 .76rem ui-monospace, monospace; text-transform: uppercase; }
.evaluation-state.incomplete { background: #f7e5df; color: #9b352b; }
.evaluation-state.ready { background: #fff1c8; color: #795600; }
.evaluation-state.finalized { background: #dcefe5; color: #17643f; }
.evaluation-error { margin: 0; padding: 10px 12px; border-radius: 8px; background: #fff0ed; color: #9b352b; }
.metric-grid { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 10px; }
.metric-grid article { display: grid; gap: 5px; padding: 13px; border-radius: 9px; background: #f3f7f5; }
.metric-grid span { color: var(--muted, #64736a); font-size: .76rem; }
.metric-grid strong { font-size: 1.2rem; }
.blocking-reasons { padding: 12px 14px; border-left: 4px solid #d18a20; background: #fff8e7; }
.blocking-reasons ul { margin-bottom: 0; }
.asset-table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: .83rem; }
th, td { padding: 10px; border-bottom: 1px solid #e0e6e2; text-align: left; vertical-align: top; }
td:first-child { display: grid; gap: 3px; }
td small { color: var(--muted, #64736a); }
tr.fn, tr.fp { background: #fff1ed; }
tr.tp, tr.tn { background: #f4faf7; }
tr.incomplete { background: #f4f4f4; color: #68716c; }
@media (max-width: 900px) {
  .evaluation-form { grid-template-columns: 1fr; }
  .bindings-field { grid-column: auto; }
  .metric-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
</style>
