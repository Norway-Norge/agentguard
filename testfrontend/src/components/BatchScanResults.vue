<script setup lang="ts">
import { computed } from 'vue'

import type { ScanResult, SkillBatchRunState, SkillBatchViewItem } from '../types'

const props = defineProps<{
  batch: SkillBatchRunState
  busy: boolean
}>()

const emit = defineEmits<{
  select: [result: ScanResult]
  cancel: []
  reset: []
}>()

const completed = computed(() => props.batch.items.filter((item) => item.result).length)
const rejectedOrFailed = computed(
  () => props.batch.items.filter((item) => item.client_error).length,
)
const hardBlocked = computed(
  () => props.batch.items.filter((item) => item.result?.report.hard_block).length,
)

function itemState(item: SkillBatchViewItem): string {
  if (!item.accepted) return 'rejected'
  if (item.client_error) return 'failed'
  if (item.result) return 'completed'
  return item.task?.status ?? 'waiting'
}

function stateLabel(item: SkillBatchViewItem): string {
  const state = itemState(item)
  return {
    waiting: '等待扫描',
    running: '扫描中',
    completed: '已完成',
    failed: '失败',
    rejected: '已拒绝',
    budget_terminated: '预算终止',
    policy_blocked: '策略阻断',
  }[state] ?? state
}
</script>

<template>
  <section class="batch-results panel">
    <header>
      <div>
        <span class="eyebrow">BATCH SKILL INSPECTION</span>
        <h2>批量扫描结果</h2>
        <p>{{ batch.batch_id }} · 每个 SKILL.md 使用独立任务、报告和 Gate 决策</p>
      </div>
      <div class="batch-actions">
        <button v-if="busy" type="button" class="secondary-button" @click="emit('cancel')">
          停止等待
        </button>
        <button v-else type="button" class="primary-button" @click="emit('reset')">
          新建检测
        </button>
      </div>
    </header>

    <div class="batch-summary">
      <article><strong>{{ batch.total_count }}</strong><span>批次文件</span></article>
      <article><strong>{{ completed }}</strong><span>报告完成</span></article>
      <article><strong>{{ hardBlocked }}</strong><span>Hard Block</span></article>
      <article><strong>{{ rejectedOrFailed }}</strong><span>拒绝或失败</span></article>
    </div>

    <div v-if="busy" class="batch-progress">
      <span class="spinner"></span>
      后端正在逐项执行多引擎扫描，已完成 {{ completed }} / {{ batch.accepted_count }}。
    </div>

    <div class="batch-table" role="table" aria-label="批量 Skill 扫描任务">
      <div class="batch-table-head" role="row">
        <span>文件</span><span>状态</span><span>风险分</span><span>Gate 结论</span><span>操作</span>
      </div>
      <article v-for="item in batch.items" :key="item.index" role="row">
        <div class="batch-file-cell">
          <span>{{ String(item.index + 1).padStart(2, '0') }}</span>
          <div>
            <strong :title="item.source_label">{{ item.source_label }}</strong>
            <small>{{ item.task?.task_id || item.upload_hash.slice(0, 18) }}</small>
          </div>
        </div>
        <span :class="['batch-state', itemState(item)]">{{ stateLabel(item) }}</span>
        <strong class="batch-score">
          {{ item.result ? item.result.report.overall_score.toFixed(1) : '—' }}
        </strong>
        <div class="batch-decision">
          <strong v-if="item.result">{{ item.result.report.recommendation }}</strong>
          <small v-if="item.result?.report.hard_block">
            {{ item.result.report.hard_block_reasons.map((reason) => reason.code).join(' · ') }}
          </small>
          <small v-else-if="item.result?.report.hard_block_candidates.length">
            HB 候选：{{ item.result.report.hard_block_candidates.map((candidate) => candidate.code).join(' · ') }}
          </small>
          <small v-else-if="item.client_error">{{ item.error_code || item.client_error }}</small>
          <small v-else>等待后端报告</small>
        </div>
        <button
          type="button"
          class="text-button"
          :disabled="!item.result"
          @click="item.result && emit('select', item.result)"
        >
          查看报告 →
        </button>
        <p v-if="item.client_error" class="batch-item-error">{{ item.client_error }}</p>
      </article>
    </div>
  </section>
</template>

<style scoped>
.batch-results{padding:28px}.batch-results>header{display:flex;justify-content:space-between;align-items:flex-start;gap:24px}.batch-results h2{margin:5px 0 6px}.batch-results header p{margin:0;color:#718077;font-size:10px}.batch-actions{display:flex;gap:10px}.batch-summary{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;margin:24px 0;background:#dce5de;border:1px solid #dce5de;border-radius:11px;overflow:hidden}.batch-summary article{display:flex;flex-direction:column;gap:3px;padding:16px;background:#f8faf8}.batch-summary strong{font-size:24px}.batch-summary span{color:#77847b;font-size:9px}.batch-progress{display:flex;align-items:center;gap:10px;margin-bottom:14px;padding:11px 13px;color:#416452;font-size:10px;background:#eef7f1;border:1px solid #cfe3d5;border-radius:8px}.batch-table{border:1px solid #dce5de;border-radius:11px;overflow:hidden}.batch-table-head,.batch-table>article{display:grid;grid-template-columns:minmax(260px,2fr) 105px 80px minmax(190px,1.2fr) 105px;align-items:center;gap:12px}.batch-table-head{padding:10px 14px;color:#819087;font-size:8px;font-weight:800;letter-spacing:.08em;background:#f3f6f3}.batch-table>article{position:relative;min-height:70px;padding:12px 14px;border-top:1px solid #e3e9e4}.batch-file-cell{display:flex;min-width:0;align-items:center;gap:10px}.batch-file-cell>span{display:grid;width:30px;height:30px;flex:0 0 30px;place-items:center;color:#37624d;font-family:monospace;font-size:8px;background:#eaf2ed;border-radius:7px}.batch-file-cell>div{display:flex;min-width:0;flex-direction:column;gap:4px}.batch-file-cell strong{overflow:hidden;font-size:10px;text-overflow:ellipsis;white-space:nowrap}.batch-file-cell small{color:#8a958d;font-family:monospace;font-size:7px}.batch-state{justify-self:start;padding:5px 7px;color:#775f18;font-family:monospace;font-size:8px;background:#fff2c9;border-radius:5px}.batch-state.completed{color:#236b46;background:#dff2e6}.batch-state.failed,.batch-state.rejected,.batch-state.policy_blocked,.batch-state.budget_terminated{color:#9c3535;background:#f8dfdd}.batch-score{font-size:18px}.batch-decision{display:flex;min-width:0;flex-direction:column;gap:4px}.batch-decision strong{font-size:9px}.batch-decision small{overflow:hidden;color:#8a958d;font-size:8px;text-overflow:ellipsis;white-space:nowrap}.batch-table button:disabled{opacity:.35;cursor:not-allowed}.batch-item-error{grid-column:1/-1;margin:0;padding:7px 9px;color:#943d3d;font-size:8px;background:#fff3f2;border-radius:5px}@media(max-width:900px){.batch-results>header{flex-direction:column}.batch-summary{grid-template-columns:repeat(2,1fr)}.batch-table{overflow-x:auto}.batch-table-head,.batch-table>article{min-width:800px}}
</style>
