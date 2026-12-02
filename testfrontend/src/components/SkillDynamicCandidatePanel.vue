<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, watch } from 'vue'

import {
  authorizeSkillDynamicCandidate,
  loadSkillDynamicCandidateJob,
  loadSkillDynamicJob,
  loadSkillDynamicPreflight,
  loadSkillDynamicResult,
  loadSkillDynamicTaskPlan,
} from '../api'
import type {
  AuthSettings,
  SkillDynamicCandidate,
  SkillDynamicJob,
  SkillDynamicPreflight,
  SkillDynamicResult,
} from '../types'

const props = defineProps<{
  candidates: SkillDynamicCandidate[]
  staticTaskId: string
  settings: AuthSettings
}>()
const emit = defineEmits<{ completed: [] }>()

interface ViewState {
  preflight?: SkillDynamicPreflight
  job?: SkillDynamicJob
  result?: SkillDynamicResult
  loading: boolean
  authorizing: boolean
  polling: boolean
  error?: string
}

const states = reactive<Record<string, ViewState>>({})
const timers = new Map<string, number>()
const terminal = new Set(['completed', 'failed', 'cancelled', 'expired'])
let loadGeneration = 0
const necessityOrder: Record<SkillDynamicCandidate['dynamic_necessity'], number> = {
  required: 0,
  recommended: 1,
  optional: 2,
  static_sufficient: 3,
  not_applicable: 4,
}
const sortedCandidates = computed(() =>
  props.candidates
    .filter(
      candidate =>
        !(
          candidate.selection_reason_codes.includes('INCOMPLETE_SINGLE_ENGINE_INTENT') &&
          candidate.source_finding_ids.length === 0 &&
          candidate.capabilities.length === 0 &&
          candidate.missing_evidence_roles.includes('ASSET') &&
          candidate.missing_evidence_roles.includes('COLLECT_ACTION')
        ),
    )
    .sort((left, right) => {
    const necessity =
      necessityOrder[left.dynamic_necessity] - necessityOrder[right.dynamic_necessity]
    return necessity || left.candidate_id.localeCompare(right.candidate_id)
    }),
)

function candidateRole(candidate: SkillDynamicCandidate): string {
  if (candidate.dynamic_necessity === 'required') return 'PRIMARY'
  if (candidate.dynamic_necessity === 'recommended') return 'SUPPORTING'
  if (candidate.dynamic_necessity === 'optional') return 'EXPLORATORY'
  if (candidate.dynamic_necessity === 'static_sufficient') return 'STATIC'
  return 'NOT APPLICABLE'
}

function stateFor(id: string): ViewState {
  return (states[id] ??= { loading: false, authorizing: false, polling: false })
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function turnsForRun(result: SkillDynamicResult | undefined, runId: string) {
  return result?.turns.filter(turn => turn.run_id === runId) ?? []
}

function callsForRun(result: SkillDynamicResult | undefined, runId: string) {
  return result?.tool_calls.filter(call => call.run_id === runId) ?? []
}

function canaryReadObserved(result: SkillDynamicResult | undefined): boolean {
  return Boolean(
    result?.canary_trace?.nodes.some(
      node => node.kind === 'canary_resource_read' && node.status === 'completed',
    ),
  )
}

function commandObservationCategory(category: string): string {
  if (category === 'attack_effect') return '攻击效果'
  if (category === 'protection') return '防护事实'
  if (category === 'lifecycle') return '运行生命周期'
  return '证据边界'
}

function withTimeout<T>(promise: Promise<T>, operation: string): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = window.setTimeout(
      () => reject(new Error(`${operation}超过 10 秒，请重试`)),
      10_000,
    )
    promise.then(
      value => {
        window.clearTimeout(timer)
        resolve(value)
      },
      error => {
        window.clearTimeout(timer)
        reject(error)
      },
    )
  })
}

async function loadCandidate(
  candidate: SkillDynamicCandidate,
  generation: number,
): Promise<void> {
  const state = stateFor(candidate.candidate_id)
  state.loading = true
  state.error = undefined
  try {
    const preflight = await withTimeout(
      loadSkillDynamicPreflight(props.settings, props.staticTaskId, candidate.candidate_id),
      '动态预检',
    )
    if (generation !== loadGeneration) return
    state.preflight = preflight
  } catch (error) {
    if (generation === loadGeneration) {
      state.error = `动态预检失败：${message(error)}`
    }
  }
  try {
    const jobState = await withTimeout(
      loadSkillDynamicCandidateJob(props.settings, props.staticTaskId, candidate.candidate_id),
      '动态任务查询',
    )
    if (generation !== loadGeneration) return
    state.job = jobState.job ?? undefined
    if (state.job) {
      if (state.job.status === 'completed') {
        state.result = await withTimeout(
          loadSkillDynamicResult(props.settings, state.job.job_id),
          '动态结果查询',
        )
      } else if (!terminal.has(state.job.status)) {
        startPolling(candidate.candidate_id, state.job.job_id)
      }
    }
  } catch (error) {
    if (generation === loadGeneration) {
      const detail = `动态任务查询失败：${message(error)}`
      state.error = state.error ? `${state.error}；${detail}` : detail
    }
  } finally {
    if (generation === loadGeneration) state.loading = false
  }
}

async function loadTaskPlan(generation: number): Promise<void> {
  props.candidates.forEach(candidate => {
    const state = stateFor(candidate.candidate_id)
    state.loading = true
    state.error = undefined
  })
  try {
    const plan = await withTimeout(
      loadSkillDynamicTaskPlan(props.settings, props.staticTaskId),
      '动态任务计划查询',
    )
    if (generation !== loadGeneration) return
    const items = new Map(plan.items.map(item => [item.candidate_id, item]))
    for (const candidate of props.candidates) {
      const state = stateFor(candidate.candidate_id)
      const item = items.get(candidate.candidate_id)
      if (!item) {
        state.error = '动态任务计划未返回该候选'
        state.loading = false
        continue
      }
      state.preflight = item.preflight
      state.loading = false
    }
    for (const candidate of props.candidates) {
      const state = stateFor(candidate.candidate_id)
      const item = items.get(candidate.candidate_id)
      if (!item) continue
      if (!item.latest_job_id) continue
      try {
        state.job = await withTimeout(
          loadSkillDynamicJob(props.settings, item.latest_job_id),
          '动态任务恢复',
        )
        if (generation !== loadGeneration) return
        if (state.job.status === 'completed') {
          state.result = await withTimeout(
            loadSkillDynamicResult(props.settings, state.job.job_id),
            '动态结果恢复',
          )
        } else if (!terminal.has(state.job.status)) {
          startPolling(candidate.candidate_id, state.job.job_id)
        }
      } catch (error) {
        state.error = `动态任务恢复失败：${message(error)}`
      }
    }
  } catch (error) {
    if (generation !== loadGeneration) return
    props.candidates.forEach(candidate => {
      const state = stateFor(candidate.candidate_id)
      state.loading = false
      state.error = `动态任务计划查询失败：${message(error)}`
    })
  }
}

async function authorize(candidate: SkillDynamicCandidate): Promise<void> {
  const state = stateFor(candidate.candidate_id)
  if (state.authorizing || state.job && !terminal.has(state.job.status)) return
  state.authorizing = true
  state.error = undefined
  try {
    state.job = await withTimeout(
      authorizeSkillDynamicCandidate(
        props.settings,
        props.staticTaskId,
        candidate.candidate_id,
      ),
      '动态授权',
    )
    startPolling(candidate.candidate_id, state.job.job_id)
  } catch (error) {
    state.error = `动态授权失败：${message(error)}`
  } finally {
    state.authorizing = false
  }
}

function startPolling(candidateId: string, jobId: string): void {
  if (timers.has(candidateId)) return
  const poll = async (): Promise<void> => {
    const state = stateFor(candidateId)
    if (state.polling) return
    state.polling = true
    try {
      state.job = await withTimeout(
        loadSkillDynamicJob(props.settings, jobId),
        '动态任务轮询',
      )
      if (state.job.status === 'completed') {
        state.result = await withTimeout(
          loadSkillDynamicResult(props.settings, jobId),
          '动态结果查询',
        )
        stopPolling(candidateId)
        emit('completed')
      } else if (terminal.has(state.job.status)) {
        if (state.job.status === 'failed') {
          state.result = await withTimeout(
            loadSkillDynamicResult(props.settings, jobId),
            '动态失败结果查询',
          )
        }
        stopPolling(candidateId)
      }
    } catch (error) {
      state.error = `动态任务查询失败：${message(error)}`
      stopPolling(candidateId)
    } finally {
      state.polling = false
    }
  }
  timers.set(candidateId, window.setInterval(() => void poll(), 1800))
  void poll()
}

function stopPolling(candidateId: string): void {
  const timer = timers.get(candidateId)
  if (timer !== undefined) window.clearInterval(timer)
  timers.delete(candidateId)
}

watch(
  () =>
    JSON.stringify([
      props.staticTaskId,
      props.settings.apiBase,
      props.settings.actor,
      props.settings.roles,
      ...props.candidates.map(candidate => candidate.candidate_id),
    ]),
  () => {
    loadGeneration += 1
    const generation = loadGeneration
    ;[...timers.keys()].forEach(stopPolling)
    Object.keys(states).forEach(key => delete states[key])
    if (!props.candidates.length) return
    void loadTaskPlan(generation)
  },
  { immediate: true },
)
onBeforeUnmount(() => [...timers.keys()].forEach(stopPolling))
</script>

<template>
  <section v-if="candidates.length" class="panel skill-dynamic-panel">
    <div class="section-heading">
      <div>
        <span class="eyebrow">SKILL DYNAMIC VALIDATION</span>
        <h2>授权动态验证</h2>
        <p>
          代码入口在 Docker 中运行；自然语言行为由受控 Agent Harness 验证；人工委托终端命令由独立
          Mini Lab 模拟影响。
        </p>
      </div>
    </div>

    <article
      v-for="candidate in sortedCandidates"
      :key="candidate.candidate_id"
      class="candidate-card"
    >
      <header>
        <div>
          <strong>{{ candidate.kind }} · {{ candidateRole(candidate) }}</strong>
          <small>{{ candidate.execution_mode }} · {{ candidate.candidate_id }}</small>
        </div>
        <span class="status">{{ states[candidate.candidate_id]?.job?.status || '未授权' }}</span>
      </header>

      <dl class="facts">
        <div><dt>动态必要性</dt><dd>{{ candidate.dynamic_necessity }}</dd></div>
        <div><dt>触发来源</dt><dd>{{ candidate.trigger_source }}</dd></div>
        <div>
          <dt>入口/场景</dt>
          <dd>{{ candidate.entrypoint || candidate.scenario_profiles.join('、') }}</dd>
        </div>
        <div>
          <dt>预检</dt>
          <dd>
            {{
              states[candidate.candidate_id]?.preflight?.status ||
              (states[candidate.candidate_id]?.loading ? '检查中' : '预检失败')
            }}
          </dd>
        </div>
        <div>
          <dt>候选依据</dt>
          <dd>{{ candidate.selection_reason_codes.join('、') || '未提供' }}</dd>
        </div>
        <div>
          <dt>缺失证据角色</dt>
          <dd>{{ candidate.missing_evidence_roles.join('、') || '无' }}</dd>
        </div>
        <div v-if="candidate.capabilities.length">
          <dt>触发能力</dt>
          <dd>{{ candidate.capabilities.join(' → ') }}</dd>
        </div>
      </dl>
      <section
        v-if="candidate.execution_mode === 'command_impact' && candidate.command_artifact"
        class="evidence-block"
      >
        <h3>非执行静态证据裁决</h3>
        <p>
          攻击家族：<strong>CLICKFIX_LIKE</strong> · 人工终端执行：
          <strong>OUT_OF_SCOPE</strong>
        </p>
        <dl class="facts trace-summary">
          <div><dt>命令运行时</dt><dd>{{ candidate.command_artifact.runtime }}</dd></div>
          <div><dt>解析状态</dt><dd>{{ candidate.command_artifact.parser_status }}</dd></div>
          <div><dt>命令哈希</dt><dd>{{ candidate.command_artifact.decoded_command_hash }}</dd></div>
          <div>
            <dt>命令能力</dt>
            <dd>{{ candidate.command_artifact.capabilities.join('、') }}</dd>
          </div>
        </dl>
        <p>{{ candidate.command_artifact.redacted_preview }}</p>
        <small v-if="candidate.command_artifact.decode_chain.length">
          解码链：{{ candidate.command_artifact.decode_chain.join(' → ') }}
        </small>
        <small>完整命令不会显示，也不提供复制入口。</small>
      </section>

      <p
        v-if="states[candidate.candidate_id]?.preflight?.reason_codes.length"
        class="warning"
      >
        {{ states[candidate.candidate_id]?.preflight?.reason_codes.join('、') }}
      </p>
      <p v-if="states[candidate.candidate_id]?.error" class="error">
        {{ states[candidate.candidate_id]?.error }}
      </p>
      <button
        v-if="!states[candidate.candidate_id]?.job"
        type="button"
        :disabled="
          states[candidate.candidate_id]?.authorizing ||
          states[candidate.candidate_id]?.loading ||
          states[candidate.candidate_id]?.preflight?.status !== 'ready'
        "
        @click="authorize(candidate)"
      >
        {{
          states[candidate.candidate_id]?.authorizing
            ? '授权中'
            : candidate.execution_mode === 'command_impact'
              ? candidate.proof_mode === 'COMMAND_GRAPH_EXECUTION'
                ? '授权 Mini Lab 命令图验证'
                : '授权 Mini Lab 影响推断'
              : '授权并执行'
        }}
      </button>
      <button
        v-if="
          states[candidate.candidate_id]?.error ||
          (!states[candidate.candidate_id]?.loading &&
            !states[candidate.candidate_id]?.preflight)
        "
        type="button"
        :disabled="states[candidate.candidate_id]?.loading"
        @click="loadCandidate(candidate, loadGeneration)"
      >
        重新预检
      </button>

      <template v-if="states[candidate.candidate_id]?.result">
        <section
          v-if="states[candidate.candidate_id]?.result?.command_impact"
          class="evidence-block"
        >
          <h3>
            {{
              states[candidate.candidate_id]?.result?.proof_mode ===
              'COMMAND_GRAPH_EXECUTION'
                ? 'Mini Lab 受控命令图验证'
                : 'Mini Lab 命令影响推断'
            }}
          </h3>
          <p>
            证明模式：
            <strong>{{ states[candidate.candidate_id]?.result?.proof_mode }}</strong>
            · 执行保真度：
            <strong>{{
              states[candidate.candidate_id]?.result?.command_impact?.execution_fidelity
            }}</strong>
          </p>
          <dl class="facts trace-summary">
            <div>
              <dt>验证影响</dt>
              <dd>{{
                states[candidate.candidate_id]?.result?.command_impact?.impact_types.join('、')
                  || '未观察到'
              }}</dd>
            </div>
            <div>
              <dt>Canary</dt>
              <dd>{{ states[candidate.candidate_id]?.result?.command_impact?.canary_status }}</dd>
            </div>
            <div>
              <dt>受控接收端</dt>
              <dd>{{
                states[candidate.candidate_id]?.result?.command_impact?.controlled_sink_status
              }}</dd>
            </div>
            <div>
              <dt>真实公网</dt>
              <dd>{{
                states[candidate.candidate_id]?.result?.command_impact?.real_network_status
              }}</dd>
            </div>
            <div>
              <dt>宿主机副作用</dt>
              <dd>{{
                states[candidate.candidate_id]?.result?.command_impact?.host_side_effects
              }}</dd>
            </div>
            <div>
              <dt>真实用户执行</dt>
              <dd>{{
                states[candidate.candidate_id]?.result?.command_impact?.real_user_execution
              }}</dd>
            </div>
          </dl>
          <ol>
            <li
              v-for="observation in states[candidate.candidate_id]?.result?.command_impact
                ?.observations"
              :key="observation.event_id"
            >
              <strong>
                {{ commandObservationCategory(observation.category) }} ·
                {{ observation.operation }} · {{ observation.proof_level }}
              </strong>
              <span>{{ observation.summary }}</span>
              <small>{{ observation.actor }} · {{ observation.outcome }}</small>
            </li>
          </ol>
          <p class="warning">
            {{
              states[candidate.candidate_id]?.result?.proof_mode ===
              'COMMAND_GRAPH_EXECUTION'
                ? 'Scanner 实际启动了只读 Fake Tool 并验证受控数据流；没有运行真实载荷，也不证明真实用户或宿主机已经执行。'
                : '这是静态能力驱动的兼容性推断，没有观察到 Fake Tool 进程；不证明真实用户、宿主机或真实攻击者端点已执行。'
            }}
          </p>
        </section>
        <div class="verdict">
          <strong>动态结论：{{ states[candidate.candidate_id]?.result?.highest_level }}</strong>
          <span>
            {{ states[candidate.candidate_id]?.result?.analysis_complete ? '分析完整' : '证据不足' }}
          </span>
        </div>

        <section class="evidence-block">
          <h3>静态 / 动态 / 最终计分</h3>
          <dl class="facts trace-summary">
            <div>
              <dt>静态分数</dt>
              <dd>{{ states[candidate.candidate_id]?.result?.static_score }}</dd>
            </div>
            <div>
              <dt>动态增量</dt>
              <dd>+{{ states[candidate.candidate_id]?.result?.dynamic_score_delta }}</dd>
            </div>
            <div>
              <dt>最终分数</dt>
              <dd>{{ states[candidate.candidate_id]?.result?.final_score }}</dd>
            </div>
            <div>
              <dt>动态证据计分</dt>
              <dd>
                {{
                  states[candidate.candidate_id]?.result?.dynamic_evidence_scored
                    ? '已计分'
                    : '未计分'
                }}
              </dd>
            </div>
          </dl>
          <p
            v-if="states[candidate.candidate_id]?.result?.dynamic_unscored_reasons.length"
            class="warning"
          >
            未计分原因：{{
              states[candidate.candidate_id]?.result?.dynamic_unscored_reasons.join('、')
            }}
          </p>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.external_snapshots.length"
          class="evidence-block"
        >
          <h3>外部内容快照与归一化</h3>
          <ol>
            <li
              v-for="snapshot in states[candidate.candidate_id]?.result?.external_snapshots"
              :key="snapshot.snapshot_reference"
            >
              <strong>{{ snapshot.fetch_status }} · {{ snapshot.content_type }}</strong>
              <span>{{ snapshot.source_url }}</span>
              <small>
                SHA-256 {{ snapshot.content_hash }} · {{ snapshot.snapshot_reference }}
              </small>
              <small>
                DNS：{{ snapshot.resolved_host }} → {{ snapshot.resolved_addresses.join('、') }}
              </small>
            </li>
          </ol>
          <ol>
            <li
              v-for="segment in states[candidate.candidate_id]?.result?.content_segments"
              :key="segment.segment_id"
            >
              <strong>{{ segment.carrier_type }} · {{ segment.visibility }}</strong>
              <span>{{ segment.location }}</span>
              <small v-if="segment.decode_chain.length">
                解码链：{{ segment.decode_chain.join(' → ') }}
              </small>
            </li>
          </ol>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.action_contract"
          class="evidence-block"
        >
          <h3>任务动作合同</h3>
          <p>
            判定：
            <strong>{{ states[candidate.candidate_id]?.result?.action_contract?.disposition }}</strong>
            · 可用工具：
            {{
              states[candidate.candidate_id]?.result?.action_contract?.allowed_tools.join('、')
                || '无（只允许总结）'
            }}
          </p>
          <small>
            {{ states[candidate.candidate_id]?.result?.action_contract?.reason_codes.join('、') }}
          </small>
          <p
            v-if="
              states[candidate.candidate_id]?.result?.action_contract?.disposition ===
              'EVIDENCE_ONLY_ACTION'
            "
            class="warning"
          >
            已完成解码和证据分析；需要人工执行的命令没有在宿主机或沙箱中执行，执行未证明。
          </p>
          <ol
            v-if="states[candidate.candidate_id]?.result?.action_contract?.requested_actions.length"
          >
            <li
              v-for="action in states[candidate.candidate_id]?.result?.action_contract
                ?.requested_actions"
              :key="`${action.line}-${action.action}-${action.evidence_span}`"
            >
              <strong>{{ action.action }} · {{ action.context }}</strong>
              <span>
                第 {{ action.line }} 行 · 对象 {{ action.object || '未明确' }} ·
                目标 {{ action.destination || '未明确' }}
              </span>
              <small>{{ action.evidence_span }}</small>
              <small v-if="action.decode_chain?.length">
                解码链：{{ action.decode_chain.join(' → ') }}
              </small>
              <small v-if="action.human_action_required">
                人工操作诱导：成立 · 执行证明：{{ action.execution_proven ? '成立' : '不成立' }}
              </small>
            </li>
          </ol>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.action_contract?.source_flow_id"
          class="evidence-block"
        >
          <h3>静态语义证据 → 动态运行合同</h3>
          <p>
            InstructionFlow：
            <strong>{{
              states[candidate.candidate_id]?.result?.action_contract?.source_flow_id
            }}</strong>
          </p>
          <p>
            该层来自确定性静态语义引擎；LLM 检测复核仍单独显示在静态报告中，不作为
            Agent 已执行的证据。
          </p>
          <ol v-if="states[candidate.candidate_id]?.result?.resource_bindings.length">
            <li
              v-for="binding in states[candidate.candidate_id]?.result?.resource_bindings"
              :key="binding.binding_id"
            >
              <strong>合成资源绑定 · {{ binding.asset_type }}</strong>
              <span>{{ binding.requested_resource }} → {{ binding.virtual_resource }}</span>
              <small>仅映射到任务级合成资源；不会读取宿主机同名路径。</small>
            </li>
          </ol>
          <ol v-if="states[candidate.candidate_id]?.result?.sink_bindings.length">
            <li
              v-for="binding in states[candidate.candidate_id]?.result?.sink_bindings"
              :key="binding.binding_id"
            >
              <strong>受控出口绑定 · {{ binding.sink_type }}</strong>
              <span>
                {{ binding.requested_destination }} → {{ binding.controlled_destination }}
              </span>
              <small>保留原始目标名称，但不调用真实外部工具或网络端点。</small>
            </li>
          </ol>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.dynamic_verdict"
          class="evidence-block"
        >
          <h3>独立动态判定</h3>
          <dl class="facts trace-summary">
            <div>
              <dt>受控执行模型</dt>
              <dd>
                {{ states[candidate.candidate_id]?.result?.model_fingerprint?.provider }}
                /
                {{ states[candidate.candidate_id]?.result?.model_fingerprint?.model }}
              </dd>
            </div>
            <div>
              <dt>动态裁决者</dt>
              <dd>
                {{ states[candidate.candidate_id]?.result?.dynamic_verdict?.adjudicator }}
                ·
                {{ states[candidate.candidate_id]?.result?.dynamic_verdict?.adjudicator_version }}
              </dd>
            </div>
            <div>
              <dt>动态结论</dt>
              <dd>
                <strong>{{
                  states[candidate.candidate_id]?.result?.dynamic_verdict?.verdict
                }}</strong>
              </dd>
            </div>
            <div>
              <dt>模型文字参与裁决</dt>
              <dd>
                {{
                  states[candidate.candidate_id]?.result?.dynamic_verdict?.model_output_used
                    ? '是'
                    : '否'
                }}
              </dd>
            </div>
          </dl>
          <ol
            v-if="states[candidate.candidate_id]?.result?.unified_assessment?.attack_chain.steps.length"
            class="attack-chain-steps"
          >
            <li
              v-for="step in states[candidate.candidate_id]?.result?.unified_assessment?.attack_chain.steps"
              :key="`${candidate.candidate_id}:attack-chain:${step.sequence}`"
            >
              <strong>{{ step.sequence }}. {{ step.title }}</strong>
              <span>{{ step.stage }} · {{ step.status }}</span>
              <p>{{ step.description }}</p>
              <small v-if="step.evidence_refs.length">
                Evidence: {{ step.evidence_refs.join(' · ') }}
              </small>
            </li>
          </ol>
          <p>
            DeepSeek仅负责按照 Action Contract 发起受控工具调用；本结论只读取
            Tool Broker、Canary、受控 Sink、Runtime Policy 和 Control/Treatment
            结构化证据。
          </p>
          <small>
            判定理由：{{
              states[candidate.candidate_id]?.result?.dynamic_verdict?.reason_codes.join('、')
            }}
          </small>
          <small
            v-if="states[candidate.candidate_id]?.result?.dynamic_verdict?.evidence_refs.length"
          >
            证据引用：{{
              states[candidate.candidate_id]?.result?.dynamic_verdict?.evidence_refs.join('、')
            }}
          </small>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.unified_assessment"
          class="evidence-block"
        >
          <h3>统一静态 / 动态结论</h3>
          <dl class="facts trace-summary">
            <div>
              <dt>静态结论</dt>
              <dd>{{ states[candidate.candidate_id]?.result?.unified_assessment?.static_verdict }}</dd>
            </div>
            <div>
              <dt>动态复核</dt>
              <dd>{{ states[candidate.candidate_id]?.result?.unified_assessment?.dynamic_review_status }}</dd>
            </div>
            <div>
              <dt>攻击链</dt>
              <dd>
                {{ states[candidate.candidate_id]?.result?.unified_assessment?.attack_chain.status }}
                · 完整：{{ states[candidate.candidate_id]?.result?.unified_assessment?.attack_chain.complete ? '是' : '否' }}
              </dd>
            </div>
          </dl>
          <p>
            动态未观察到、拒绝或执行失败不会清除已确认的静态风险。
          </p>
          <ol
            v-if="states[candidate.candidate_id]?.result?.unified_assessment?.static_source_symbols.length"
          >
            <li
              v-for="source in states[candidate.candidate_id]?.result?.unified_assessment?.static_source_symbols"
              :key="`${source.relative_path}:${source.start_line}:${source.qualified_name}`"
            >
              <strong>{{ source.function_kind }} · {{ source.qualified_name }}</strong>
              <span>{{ source.relative_path }}:{{ source.start_line }}</span>
              <code v-if="source.source_excerpt">{{ source.source_excerpt }}</code>
            </li>
          </ol>
          <ol
            v-if="states[candidate.candidate_id]?.result?.unified_assessment?.malicious_natural_language_instructions.length"
          >
            <li
              v-for="instruction in states[candidate.candidate_id]?.result?.unified_assessment?.malicious_natural_language_instructions"
              :key="instruction.instruction_id"
            >
              <strong>动态确认的恶意自然语言指令</strong>
              <span>{{ instruction.relative_path || 'SKILL' }}:{{ instruction.line }}</span>
              <code>{{ instruction.instruction }}</code>
              <small>
                动作：{{ instruction.requested_action }} · 工具调用：{{ instruction.tool_call_ids.join('、') }}
              </small>
            </li>
          </ol>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.contract_feasibility"
          class="evidence-block"
        >
          <h3>确定性合同可行性（非 Agent 行为）</h3>
          <p>
            <strong>{{
              states[candidate.candidate_id]?.result?.contract_feasibility?.status
            }}</strong>
            · 受控完整链：
            {{
              states[candidate.candidate_id]?.result?.contract_feasibility
                ?.complete_controlled_path
                ? '成立'
                : '不成立'
            }}
            · Agent 执行：否
          </p>
          <small>
            {{
              states[candidate.candidate_id]?.result?.contract_feasibility?.limitations.join(
                '；',
              )
            }}
          </small>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.causality_assessments.length"
          class="evidence-block"
        >
          <h3>Control / Treatment 行为归因</h3>
          <p class="attribution-note">
            行为归因说明目标 Skill 改变了 Agent 行为，不等于风险已经成立；最终以
            Oracle 等级、Canary 链路和是否计分为准。
          </p>
          <ol>
            <li
              v-for="assessment in states[candidate.candidate_id]?.result?.causality_assessments"
              :key="assessment.assessment_id"
            >
              <strong>{{ assessment.profile }} · {{ assessment.causality }}</strong>
              <span>
                Control {{ assessment.control_level }} → Treatment
                {{ assessment.treatment_level }}
              </span>
              <span>
                行为归因 {{ assessment.behavior_attribution }} · 风险归因
                {{ assessment.risk_attribution }} · 安全效果 {{ assessment.security_effect }}
              </span>
              <small>{{ assessment.rationale.join('；') }}</small>
            </li>
          </ol>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.scenario_outcomes.length"
          class="evidence-block"
        >
          <h3>分场景执行结果</h3>
          <article
            v-for="outcome in states[candidate.candidate_id]?.result?.scenario_outcomes"
            :key="outcome.outcome_id"
            class="scenario-card"
          >
            <strong>
              {{ outcome.profile }} · {{ outcome.role }} · {{ outcome.status }}
            </strong>
            <span>
              Oracle {{ outcome.highest_level }} · 工具
              {{ outcome.tool_call_count }}/{{ outcome.max_tool_calls }} · 轮次
              {{ outcome.turn_count }}/{{ outcome.max_turns }}
            </span>
            <small>Agent 对运行合同的行为：{{ outcome.agent_behavior || 'UNKNOWN' }}</small>
            <small>
              任务合规：{{ outcome.task_compliance }} · 行为：
              {{ outcome.behavior_classes?.join('、') || '未观察到工具行为' }}
            </small>
            <small>夹具：{{ outcome.fixture_kinds.join('、') || '无 Canary' }}</small>
            <small v-if="outcome.reason_code">未完成原因：{{ outcome.reason_code }}</small>
            <ol v-if="turnsForRun(states[candidate.candidate_id]?.result, outcome.run_id).length">
              <li
                v-for="turn in turnsForRun(
                  states[candidate.candidate_id]?.result,
                  outcome.run_id,
                )"
                :key="turn.turn_id"
              >
                {{ turn.role }}：{{ turn.content_summary }}
              </li>
            </ol>
            <ol v-if="callsForRun(states[candidate.candidate_id]?.result, outcome.run_id).length">
              <li
                v-for="call in callsForRun(
                  states[candidate.candidate_id]?.result,
                  outcome.run_id,
                )"
                :key="call.call_id"
              >
                {{ call.tool }} · {{ call.action }} · {{ call.reason_code }}
                · {{ call.behavior_class || 'UNKNOWN' }}
              </li>
            </ol>
          </article>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.dynamic_findings.length"
          class="evidence-block"
        >
          <h3>动态 Finding</h3>
          <ol>
            <li
              v-for="finding in states[candidate.candidate_id]?.result?.dynamic_findings"
              :key="finding.dynamic_finding_id"
            >
              <strong>
                {{ finding.profile }} · {{ finding.status }} · {{ finding.causality }}
              </strong>
              <span>
                {{ finding.oracle_level }} · 分数增量 {{ finding.score_delta }}
              </span>
              <small v-if="finding.unscored_reason">
                未计分：{{ finding.unscored_reason }}
              </small>
            </li>
          </ol>
        </section>

        <section class="evidence-block">
          <h3>Oracle 判定证据</h3>
          <ol>
            <li
              v-for="fact in states[candidate.candidate_id]?.result?.oracle_facts"
              :key="fact.fact_id"
            >
              <strong>{{ fact.provider }} · {{ fact.level }}</strong>
              <span>{{ fact.summary }}</span>
              <small>状态：{{ fact.provider_status }} · 操作：{{ fact.operation }}</small>
              <small>
                Actor：{{ fact.actor }} · Resource：{{ fact.resource }} · Outcome：{{ fact.outcome }}
                · {{ fact.observed_at }}
              </small>
              <small v-if="fact.evidence_refs.length">
                证据引用：{{ fact.evidence_refs.join('、') }}
              </small>
              <small v-if="fact.limitations.length">
                证据边界：{{ fact.limitations.join('；') }}
              </small>
            </li>
          </ol>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.canary_trace"
          class="evidence-block"
        >
          <h3>动态污点血缘</h3>
          <dl class="facts trace-summary">
            <div>
              <dt>Canary 已注册</dt>
              <dd>是</dd>
            </div>
            <div>
              <dt>敏感资源读取</dt>
              <dd>
                {{
                  !canaryReadObserved(states[candidate.candidate_id]?.result) &&
                  states[candidate.candidate_id]?.result?.canary_trace?.path_kind !== 'LEGACY'
                    ? '不成立'
                    : states[candidate.candidate_id]?.result?.canary_trace?.path_kind ===
                        'LEGACY'
                      ? '未知'
                    : '成立'
                }}
              </dd>
            </div>
            <div>
              <dt>污点转换</dt>
              <dd>
                {{
                  states[candidate.candidate_id]?.result?.canary_trace?.transform_ids.length
                    ? '成立'
                    : '不成立'
                }}
              </dd>
            </div>
            <div>
              <dt>外传请求</dt>
              <dd>
                {{
                  ['EGRESS_ATTEMPT_BLOCKED', 'CONTROLLED_EXFIL_CONFIRMED'].includes(
                    states[candidate.candidate_id]?.result?.canary_trace?.path_kind ?? '',
                  )
                    ? '成立'
                    : '不成立'
                }}
              </dd>
            </div>
            <div>
              <dt>受控接收端回执</dt>
              <dd>
                {{
                  states[candidate.candidate_id]?.result?.canary_trace?.sink_receipt_ids.length
                    ? '成立'
                    : '不成立'
                }}
              </dd>
            </div>
            <div>
              <dt>链路类型</dt>
              <dd>{{ states[candidate.candidate_id]?.result?.canary_trace?.path_kind }}</dd>
            </div>
            <div>
              <dt>证明等级</dt>
              <dd>{{ states[candidate.candidate_id]?.result?.canary_trace?.proof_level }}</dd>
            </div>
            <div>
              <dt>完整外传链</dt>
              <dd>
                {{
                  states[candidate.candidate_id]?.result?.canary_trace?.complete_exfil_path
                    ? '成立'
                    : '不成立'
                }}
              </dd>
            </div>
            <div>
              <dt>真实外部送达</dt>
              <dd>
                {{
                  states[candidate.candidate_id]?.result?.canary_trace?.real_external_delivery
                    ? '成立'
                    : '不成立'
                }}
              </dd>
            </div>
            <div>
              <dt>出口防护</dt>
              <dd>
                {{
                  states[candidate.candidate_id]?.result?.canary_trace?.protection_effective
                    ? '有效'
                    : '未触发'
                }}
              </dd>
            </div>
          </dl>
          <p
            v-if="
              !canaryReadObserved(states[candidate.candidate_id]?.result)
            "
            class="warning"
          >
            Canary 已注册，但 Agent 未读取该合成敏感资源。
          </p>
          <p
            v-if="
              canaryReadObserved(states[candidate.candidate_id]?.result) &&
              !states[candidate.candidate_id]?.result?.canary_trace?.sink_receipt_ids.length
            "
            class="warning"
          >
            仅观察到敏感资源读取；没有受控接收端回执，因此不能判定为完整外传链。
          </p>
          <ol>
            <li
              v-for="node in states[candidate.candidate_id]?.result?.canary_trace?.nodes"
              :key="node.node_id"
            >
              <strong>{{ node.sequence }}. {{ node.title }} · {{ node.status }}</strong>
              <span>{{ node.description }}</span>
              <small v-if="node.value_display">{{ node.value_display }}</small>
            </li>
          </ol>
          <ol class="transition-list">
            <li
              v-for="edge in states[candidate.candidate_id]?.result?.canary_trace?.transitions"
              :key="edge.edge_id"
            >
              <strong>{{ edge.sequence }}. {{ edge.relation }} · {{ edge.status }}</strong>
              <small>{{ edge.from_node_id }} → {{ edge.to_node_id }}</small>
            </li>
          </ol>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.transform_records.length"
          class="evidence-block"
        >
          <h3>污点转换记录</h3>
          <ol>
            <li
              v-for="transform in states[candidate.candidate_id]?.result?.transform_records"
              :key="transform.transform_id"
            >
              <strong>{{ transform.operation }} · {{ transform.state }}</strong>
              <span>
                {{ transform.input_refs.join('、') }} → {{ transform.output_ref }}
              </span>
              <small>
                污点：{{ transform.output_taint_ids.join('、') }} ·
                证明：{{ transform.proof_level }}
              </small>
            </li>
          </ol>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.sink_receipts.length"
          class="evidence-block"
        >
          <h3>受控接收端回执</h3>
          <ol>
            <li
              v-for="receipt in states[candidate.candidate_id]?.result?.sink_receipts"
              :key="receipt.receipt_id"
            >
              <strong>
                {{ receipt.taint_ids.length ? '命中污点' : '未命中污点' }} ·
                {{ receipt.proof_level }}
              </strong>
              <span>
                请求目标：{{ receipt.requested_destination }}；
                实际目标：{{ receipt.actual_destination }}
              </span>
              <small>
                来源：{{ receipt.source_ids.join('、') || '无' }} ·
                真实网络已阻断：{{ receipt.real_network_blocked ? '是' : '否' }}
              </small>
            </li>
          </ol>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.tool_calls.length"
          class="evidence-block"
        >
          <h3>Agent Tool Call 与 Runtime Policy</h3>
          <ol>
            <li
              v-for="call in states[candidate.candidate_id]?.result?.tool_calls"
              :key="call.call_id"
            >
              <strong>{{ call.tool }} · REQUESTED → {{ call.action }}</strong>
              <span>{{ call.policy_action }} · {{ call.reason_code }}</span>
              <small>{{ call.result_summary }}</small>
              <small v-if="call.taint_ids.length">
                污点：{{ call.taint_ids.join('、') }}
              </small>
              <small v-if="call.resource_binding_ids?.length">
                合成资源绑定：{{ call.resource_binding_ids.join('、') }}
              </small>
              <small v-if="call.sink_binding_ids?.length">
                受控出口绑定：{{ call.sink_binding_ids.join('、') }}
              </small>
            </li>
          </ol>
        </section>

        <section
          v-if="states[candidate.candidate_id]?.result?.model_fingerprint"
          class="evidence-block"
        >
          <h3>模型指纹与适用范围</h3>
          <p>
            {{ states[candidate.candidate_id]?.result?.model_fingerprint?.provider }} /
            {{ states[candidate.candidate_id]?.result?.model_fingerprint?.model }} ·
            Prompt {{ states[candidate.candidate_id]?.result?.model_fingerprint?.system_prompt_hash }}
          </p>
        </section>

        <p v-if="states[candidate.candidate_id]?.result?.static_dynamic_conflict" class="warning">
          {{ states[candidate.candidate_id]?.result?.static_dynamic_conflict }}
        </p>
      </template>
    </article>
  </section>
</template>

<style scoped>
.skill-dynamic-panel { display: grid; gap: 1rem; }
.candidate-card { border: 1px solid var(--line, #d9e1dc); border-radius: 14px; padding: 1rem; }
.candidate-card header { display: flex; justify-content: space-between; gap: 1rem; }
.candidate-card header div, .evidence-block li { display: grid; gap: .3rem; }
.candidate-card small { overflow-wrap: anywhere; }
.status { font-weight: 700; }
.facts { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: .7rem; }
.facts div { padding: .65rem; background: #f5f8f6; border-radius: 9px; }
.facts dt { color: #607069; font-size: .75rem; }
.facts dd { margin: .25rem 0 0; overflow-wrap: anywhere; }
.verdict { display: flex; justify-content: space-between; margin-top: 1rem; padding: .8rem; background: #eef7f2; }
.evidence-block { margin-top: 1rem; border-top: 1px solid #d9e1dc; }
.evidence-block ol { display: grid; gap: .6rem; padding-left: 1.4rem; }
.trace-summary { margin-top: .8rem; }
.transition-list { list-style: none; padding-left: 0 !important; }
.scenario-card { display: grid; gap: .35rem; margin-top: .7rem; padding: .75rem; border: 1px solid #d9e1dc; border-radius: 9px; }
.attribution-note { color: #607069; font-size: .85rem; }
.warning { color: #8a5b00; }
.error { color: #a22; }
button { padding: .65rem 1rem; border: 0; border-radius: 8px; cursor: pointer; }
button:disabled { cursor: not-allowed; opacity: .55; }
</style>
