<script setup lang="ts">
import { computed } from 'vue'

import type { ScanResult } from '../types'

const props = defineProps<{ result: ScanResult }>()

const malicious = computed(
  () =>
    props.result.report.hard_block ||
    ['DO_NOT_INSTALL', 'BLOCK_CONNECTION'].includes(props.result.report.recommendation),
)
const verdictState = computed(() => {
  if (malicious.value) return 'malicious'
  if (props.result.report.recommendation === 'MANUAL_REVIEW') return 'suspicious'
  if (props.result.report.recommendation === 'SAFE_WITH_WARNING') return 'warning'
  return 'acceptable'
})
const verdictLabel = computed(() => ({
  malicious: 'MALICIOUS / BLOCKED',
  suspicious: 'SUSPICIOUS / REVIEW REQUIRED',
  warning: 'SAFE WITH WARNING',
  acceptable: 'NO RELEVANT RISK DETECTED',
}[verdictState.value]))

const engines = computed(() => {
  const grouped = new Map<string, { count: number; maxConfidence: number }>()
  for (const finding of props.result.findings) {
    const current = grouped.get(finding.engine) ?? { count: 0, maxConfidence: 0 }
    current.count += 1
    current.maxConfidence = Math.max(current.maxConfidence, finding.calibrated_confidence)
    grouped.set(finding.engine, current)
  }
  return [...grouped.entries()].map(([name, value]) => ({ name, ...value }))
})

const analysisRuns = computed(() =>
  (props.result.report.analysis_runs ?? []).map((run) => ({
    engine: String(run.engine ?? run.schema_version ?? 'dynamic'),
    status: String(run.status ?? run.termination ?? 'completed'),
    reason: String(run.error_type ?? run.skipped_reason ?? run.reason ?? ''),
    findings: Number(run.finding_count ?? 0),
  })),
)

const processSteps = computed(() => {
  const report = props.result.report
  return [
    {
      module: 'M01',
      title: '输入解析与上下文建模',
      detail: `目标 ${report.target_hash.slice(0, 12)}… 已绑定规则与评分版本`,
      state: 'done',
    },
    {
      module: 'P02 / P03',
      title: '语义、CFG 与多引擎检测',
      detail: `${report.instruction_flows.length} 个指令图，${report.finding_counts.raw} 条原始 Finding，${analysisRuns.value.filter((run) => run.status === 'failed').length} 个引擎失败`,
      state: 'done',
    },
    {
      module: 'P04',
      title: '路径、不确定性与证据融合',
      detail: `${report.hybrid_attack_paths.length} 条混合路径，${report.uncertainty_assessments.length} 个不确定项，${report.evidence_conflicts.length} 个冲突`,
      state: 'done',
    },
    {
      module: 'P05',
      title: 'LLM 检测复核',
      detail: `${report.llm_detection_review?.status ?? 'DISABLED'} · 覆盖 ${Math.round((report.llm_detection_review?.coverage_ratio ?? 0) * 100)}% · ${report.llm_detection_review?.reviewed_subject_count ?? 0}/${report.llm_detection_review?.eligible_subject_count ?? 0} 个复核对象`,
      state: report.llm_detection_review?.status === 'FAILED' ? 'blocked' : 'done',
    },
    {
      module: 'P06',
      title: '风险评分与强制 Gate',
      detail: `${report.overall_score.toFixed(1)} 分 · ${report.recommendation}`,
      state: malicious.value ? 'blocked' : verdictState.value === 'suspicious' ? 'review' : 'done',
    },
    {
      module: 'P07',
      title: 'LLM 个性化建议（后置）',
      detail: `${report.resolution_advice?.advice_status ?? 'DISABLED'} · 不参与评分与 Gate`,
      state: 'done',
    },
    {
      module: 'P08',
      title: '报告与审计证据固化',
      detail: `${report.report_id} · ${report.generated_at}`,
      state: 'done',
    },
  ]
})
</script>

<template>
  <section class="panel process-panel">
    <div class="section-heading">
      <div>
        <span class="eyebrow">DECISION EXPLAINABILITY</span>
        <h2>后端检测过程与判定理由</h2>
      </div>
      <span :class="['verdict-chip', verdictState]">
        {{ verdictLabel }}
      </span>
    </div>

    <div class="process-layout">
      <div class="pipeline-timeline">
        <article
          v-for="(step, index) in processSteps"
          :key="step.module"
          :class="['pipeline-step', step.state]"
        >
          <div class="timeline-index">{{ String(index + 1).padStart(2, '0') }}</div>
          <div>
            <span>{{ step.module }}</span>
            <h3>{{ step.title }}</h3>
            <p>{{ step.detail }}</p>
          </div>
        </article>
      </div>

      <div class="process-evidence">
        <div class="engine-grid">
          <article v-for="run in analysisRuns" :key="`${run.engine}-${run.status}`">
            <span class="engine-status"></span>
            <div>
              <strong>{{ run.engine }} · {{ run.status }}</strong>
              <small>{{ run.findings }} findings<span v-if="run.reason"> · {{ run.reason }}</span></small>
            </div>
          </article>
          <article v-for="engine in analysisRuns.length ? [] : engines" :key="engine.name">
            <span class="engine-status"></span>
            <div>
              <strong>{{ engine.name }}</strong>
              <small>{{ engine.count }} findings · 最高 {{ Math.round(engine.maxConfidence * 100) }}%</small>
            </div>
          </article>
          <article v-if="!analysisRuns.length && !engines.length" class="muted-engine">
            <span class="engine-status"></span>
            <div>
              <strong>检测引擎</strong>
              <small>未生成 Finding</small>
            </div>
          </article>
        </div>

        <div v-if="result.report.hard_block_reasons.length" class="block-reasons">
          <h3>强制阻断理由</h3>
          <article v-for="reason in result.report.hard_block_reasons" :key="reason.code">
            <span>{{ reason.code }}</span>
            <div>
              <strong>{{ reason.explanation }}</strong>
              <small v-if="reason.finding_ids?.length">
                关联 Finding：{{ reason.finding_ids.join('、') }}
              </small>
              <small v-if="reason.call_ids?.length">
                关联调用：{{ reason.call_ids.join('、') }}
              </small>
            </div>
          </article>
        </div>

        <div v-if="!result.report.hard_block_reasons.length" class="gate-reason">
          <span>{{ result.gate.passed ? '✓' : '!' }}</span>
          <div>
            <strong>{{ result.gate.passed ? '未触发 Hard Block' : '策略 Gate 未通过' }}</strong>
            <p>
              {{
                result.gate.reasons.length
                  ? result.gate.reasons.map((reason) => reason.explanation).join('；')
                  : `最终建议：${result.gate.recommendation}`
              }}
            </p>
          </div>
        </div>

        <div v-if="result.report.hard_block_candidates.length" class="block-reasons">
          <h3>Hard Block 候选（未验证，不等同强制阻断）</h3>
          <article
            v-for="candidate in result.report.hard_block_candidates"
            :key="`${candidate.code}-${candidate.cluster_id}`"
          >
            <span>{{ candidate.code }} · {{ candidate.status }}</span>
            <div>
              <strong>{{ candidate.explanation }}</strong>
              <small>证据等级：{{ candidate.evidence_level }}</small>
              <small v-if="candidate.missing_predicates.length">
                缺失条件：{{ candidate.missing_predicates.join('、') }}
              </small>
              <small v-if="candidate.context_exclusions.length">
                上下文排除：{{ candidate.context_exclusions.join('、') }}
              </small>
            </div>
          </article>
        </div>
      </div>
    </div>

    <div class="trace-section">
      <h3>原始计算轨迹</h3>
      <ol>
        <li v-for="(trace, index) in result.report.calculation_trace" :key="`${trace}-${index}`">
          <span>{{ String(index + 1).padStart(2, '0') }}</span>
          <code>{{ trace }}</code>
        </li>
      </ol>
    </div>

    <div v-if="result.report.remediations.length" class="remediation-section">
      <h3>修复与处置建议</h3>
      <div>
        <article v-for="(item, index) in result.report.remediations" :key="item">
          <span>{{ index + 1 }}</span>
          <p>{{ item }}</p>
        </article>
      </div>
    </div>

    <div v-if="result.dynamicEvidence.length" class="dynamic-section">
      <h3>MCP 动态探测证据</h3>
      <div>
        <article v-for="invocation in result.dynamicEvidence" :key="invocation.call_id || invocation.case_id">
          <header>
            <strong>{{ invocation.tool_name }}</strong>
            <span>{{ invocation.oracle.status }}</span>
          </header>
          <dl>
            <div><dt>Case / Call</dt><dd>{{ invocation.case_id }} / {{ invocation.call_id || '未执行' }}</dd></div>
            <div><dt>参数摘要</dt><dd>{{ invocation.parameter_summary }}</dd></div>
            <div v-if="invocation.return_summary">
              <dt>返回摘要</dt><dd>{{ invocation.return_summary }}</dd>
            </div>
            <div v-if="invocation.oracle.successes.length">
              <dt>Oracle 证据</dt>
              <dd>{{ invocation.oracle.successes.map((item) => item.evidence_summary).join('、') }}</dd>
            </div>
            <div><dt>Oracle 理由</dt><dd>{{ invocation.oracle.reason }}</dd></div>
          </dl>
        </article>
      </div>
    </div>
  </section>
</template>
