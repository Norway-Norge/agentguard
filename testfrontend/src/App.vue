<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import { ApiError, authorizeRemote, loadResult, runScan, runSkillBatch, sha256 } from './api'
import BatchScanResults from './components/BatchScanResults.vue'
import AssetEvaluationPanel from './components/AssetEvaluationPanel.vue'
import DetectionProcess from './components/DetectionProcess.vue'
import DynamicCandidatePanel from './components/DynamicCandidatePanel.vue'
import SkillDynamicCandidatePanel from './components/SkillDynamicCandidatePanel.vue'
import FindingList from './components/FindingList.vue'
import HybridAttackTrace from './components/HybridAttackTrace.vue'
import InstructionFlowGraph from './components/InstructionFlowGraph.vue'
import LlmReviewStatus from './components/LlmReviewStatus.vue'
import McpRepositoryPanel from './components/McpRepositoryPanel.vue'
import ResolutionAdvice from './components/ResolutionAdvice.vue'
import RiskFunctionPanel from './components/RiskFunctionPanel.vue'
import RiskOverview from './components/RiskOverview.vue'
import ScanInputPanel from './components/ScanInputPanel.vue'
import TaintTrace from './components/TaintTrace.vue'
import UncertaintyPanel from './components/UncertaintyPanel.vue'
import type {
  AuthSettings,
  ScanInput,
  ScanResult,
  ScanTask,
  SkillBatchRunState,
} from './types'

type ResultTab = 'overview' | 'intent' | 'taint' | 'findings' | 'process' | 'raw'

interface ScanHistoryItem {
  id: string
  sourceLabel: string
  uploadHash: string
  result: ScanResult
}

const defaultApiBase = import.meta.env.VITE_AGENTGUARD_API_BASE ?? ''
const legacyLocalApiBases = new Set([
  'http://127.0.0.1:8080',
  'http://localhost:8080',
])
const storedSettings = localStorage.getItem('agentguard-testfrontend-settings')
let initialSettings: Partial<AuthSettings> = {}
if (storedSettings) {
  try {
    initialSettings = JSON.parse(storedSettings) as Partial<AuthSettings>
  } catch {
    localStorage.removeItem('agentguard-testfrontend-settings')
  }
}

function migrateStoredApiBase(value: string | undefined): string {
  if (value === undefined) return defaultApiBase
  const normalized = value.trim().replace(/\/+$/, '')
  return legacyLocalApiBases.has(normalized) ? '' : value
}

const settings = ref<AuthSettings>({
  apiBase: migrateStoredApiBase(initialSettings.apiBase),
  actor: initialSettings.actor ?? 'testfrontend@agentguard.local',
  roles:
    initialSettings.roles ?? 'admin',
})
if (
  initialSettings.apiBase !== undefined &&
  settings.value.apiBase !== initialSettings.apiBase
) {
  localStorage.setItem(
    'agentguard-testfrontend-settings',
    JSON.stringify(settings.value),
  )
}
const input = ref<ScanInput>({
  targetKind: 'skill',
  inputMode: 'upload',
  file: null,
  batchFiles: [],
  sourceUrl: '',
  remoteUrl: '',
  transport: 'streamable-http',
  authorizationId: '',
  threatProfile: 'default',
  targetHash: '',
  ruleVersion: 'rules-bundle-1.1.0',
  scoringVersion: 'skill-scoring-1.1.0',
})
const busy = ref(false)
const currentTask = ref<ScanTask | null>(null)
const result = ref<ScanResult | null>(null)
const batch = ref<SkillBatchRunState | null>(null)
const scanHistory = ref<ScanHistoryItem[]>([])
const evaluationTaskOptions = computed(() =>
  scanHistory.value.map((item) => ({
    taskId: item.result.task.task_id,
    sourceLabel: item.sourceLabel,
    targetType: item.result.task.target_type,
  })),
)
const error = ref('')
const errorCode = ref('')
const activeTab = ref<ResultTab>('overview')
const settingsOpen = ref(false)
const apiState = ref<'checking' | 'online' | 'offline'>('checking')
const authorizing = ref(false)
const authorizationNotice = ref('')
let controller: AbortController | null = null

const tabs = computed(() => [
  { id: 'overview' as const, label: '总览', count: null },
  {
    id: 'intent' as const,
    label: '指令与混合路径',
    count:
      (result.value?.report.instruction_flows.length ?? 0) +
      (result.value?.report.hybrid_attack_paths.length ?? 0),
  },
  { id: 'taint' as const, label: '污点链', count: result.value?.report.taint_paths.length ?? 0 },
  { id: 'findings' as const, label: '风险发现', count: result.value?.findings.length ?? 0 },
  { id: 'process' as const, label: '检测过程', count: null },
  { id: 'raw' as const, label: '原始报告', count: null },
])

const targetLabel = computed(() =>
  result.value?.task.target_type === 'skill'
    ? 'Skill'
    : result.value?.task.target_type === 'mcp_remote'
      ? 'MCP Remote'
      : 'MCP Source',
)

function saveSettings(): void {
  localStorage.setItem(
    'agentguard-testfrontend-settings',
    JSON.stringify(settings.value),
  )
  settingsOpen.value = false
  void checkApi()
}

async function checkApi(): Promise<void> {
  apiState.value = 'checking'
  try {
    const response = await fetch(
      `${settings.value.apiBase.replace(/\/+$/, '')}/health/ready`,
      {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(5_000),
      },
    )
    apiState.value = response.ok ? 'online' : 'offline'
  } catch {
    apiState.value = 'offline'
  }
}

async function startScan(): Promise<void> {
  error.value = ''
  errorCode.value = ''
  result.value = null
  batch.value = null
  currentTask.value = null
  busy.value = true
  activeTab.value = 'overview'
  controller = new AbortController()
  try {
    if (input.value.inputMode === 'batch-upload') {
      batch.value = await runSkillBatch(
        input.value,
        settings.value,
        controller.signal,
        (state) => {
          batch.value = state
        },
      )
      for (const item of batch.value.items) {
        if (item.result) recordHistory(item.result, item.source_label, item.upload_hash)
      }
    } else {
      const sourceLabel = scanSourceLabel()
      const uploadHash = input.value.file
        ? await sha256(input.value.file)
        : input.value.targetHash
      const completed = await runScan(
        input.value,
        settings.value,
        controller.signal,
        (task) => {
          currentTask.value = task
        },
      )
      result.value = completed
      recordHistory(completed, sourceLabel, uploadHash || completed.task.target_hash)
    }
  } catch (caught) {
    if (caught instanceof DOMException && caught.name === 'AbortError') {
      error.value = '已停止等待。后端任务未被删除，可通过任务 ID 继续查询。'
      errorCode.value = 'client_wait_cancelled'
    } else if (caught instanceof ApiError) {
      error.value = caught.message
      errorCode.value = caught.code ?? `http_${caught.status}`
    } else {
      error.value = caught instanceof Error ? caught.message : '检测请求失败'
      errorCode.value = 'unexpected_error'
    }
  } finally {
    busy.value = false
    controller = null
  }
}

function scanSourceLabel(): string {
  if (input.value.file) return input.value.file.name
  if (input.value.inputMode === 'source-url') return input.value.sourceUrl
  if (input.value.inputMode === 'remote') return input.value.remoteUrl
  return input.value.targetHash || 'unknown target'
}

function recordHistory(
  completed: ScanResult,
  sourceLabel: string,
  uploadHash: string,
): void {
  const item: ScanHistoryItem = {
    id: completed.task.task_id,
    sourceLabel,
    uploadHash,
    result: completed,
  }
  scanHistory.value = [
    item,
    ...scanHistory.value.filter((entry) => entry.id !== item.id),
  ].slice(0, 25)
}

function selectHistory(item: ScanHistoryItem): void {
  result.value = item.result
  batch.value = null
  currentTask.value = item.result.task
  activeTab.value = 'overview'
}

async function createRemoteAuthorization(): Promise<void> {
  error.value = ''
  errorCode.value = ''
  authorizationNotice.value = ''
  authorizing.value = true
  try {
    const authorization = await authorizeRemote(input.value, settings.value)
    input.value = {
      ...input.value,
      remoteUrl: authorization.normalized_url,
      transport: authorization.transport,
      threatProfile: authorization.threat_profile,
      authorizationId: authorization.authorization_id,
      targetHash: authorization.target_hash,
    }
    authorizationNotice.value = `授权已创建，有效至 ${formatTime(authorization.expires_at)}`
  } catch (caught) {
    if (caught instanceof ApiError) {
      error.value = caught.message
      errorCode.value = caught.code ?? `http_${caught.status}`
    } else {
      error.value = caught instanceof Error ? caught.message : '动态授权创建失败'
      errorCode.value = 'authorization_failed'
    }
  } finally {
    authorizing.value = false
  }
}

function cancelScan(): void {
  controller?.abort()
}

async function refreshAfterDynamicCompletion(): Promise<void> {
  if (!result.value) return
  const signal = new AbortController().signal
  try {
    result.value = await loadResult(result.value.task, settings.value, signal)
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '动态结果刷新失败'
    errorCode.value = 'dynamic_refresh_failed'
  }
}

function reset(): void {
  cancelScan()
  result.value = null
  batch.value = null
  currentTask.value = null
  error.value = ''
  errorCode.value = ''
  activeTab.value = 'overview'
}

function selectBatchResult(selected: ScanResult): void {
  result.value = selected
  activeTab.value = 'overview'
}

function leaveResult(): void {
  result.value = null
  currentTask.value = null
  error.value = ''
  errorCode.value = ''
  activeTab.value = 'overview'
}

function exportReport(): void {
  if (!result.value) return
  const blob = new Blob([JSON.stringify(result.value.report, null, 2)], {
    type: 'application/json',
  })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `${result.value.report.report_id}.json`
  link.click()
  URL.revokeObjectURL(url)
}

function formatTime(value: string): string {
  return new Intl.DateTimeFormat('zh-CN', {
    dateStyle: 'medium',
    timeStyle: 'medium',
  }).format(new Date(value))
}

onMounted(() => void checkApi())
onBeforeUnmount(() => controller?.abort())
</script>

<template>
  <div class="app-shell">
    <header class="topbar">
      <a class="brand" href="#" aria-label="AgentGuard 检测实验室" @click.prevent="reset">
        <span class="brand-mark">
          <svg viewBox="0 0 32 36" aria-hidden="true">
            <path d="M16 2 29 8v9c0 8-5.5 14.5-13 17C8.5 31.5 3 25 3 17V8L16 2Z" />
            <path d="m10 18 4 4 8-9" />
          </svg>
        </span>
        <span>
          <strong>AgentGuard</strong>
          <small>DETECTION LAB</small>
        </span>
      </a>

      <div class="topbar-center">
        <span class="workspace-label">PLANS-V2 SECURITY WORKBENCH</span>
      </div>

      <div class="topbar-actions">
        <button class="api-status" type="button" @click="checkApi">
          <i :class="apiState"></i>
          {{
            apiState === 'checking'
              ? '检查后端'
              : apiState === 'online'
                ? 'API 已连接'
                : 'API 未连接'
          }}
        </button>
        <button class="icon-button" type="button" aria-label="API 设置" @click="settingsOpen = true">
          <svg viewBox="0 0 24 24">
            <path d="M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Z" />
            <path d="M19.4 15a1.7 1.7 0 0 0 .34 1.88l.06.06-2.83 2.83-.06-.06A1.7 1.7 0 0 0 15 19.38a1.7 1.7 0 0 0-1 .62 1.7 1.7 0 0 0-.4 1.1V21h-4v-.09A1.7 1.7 0 0 0 8.55 19.4a1.7 1.7 0 0 0-1.88.34l-.06.06-2.83-2.83.06-.06A1.7 1.7 0 0 0 4.17 15a1.7 1.7 0 0 0-.62-1 1.7 1.7 0 0 0-1.1-.4H2.4v-4h.09A1.7 1.7 0 0 0 4 8.55a1.7 1.7 0 0 0-.34-1.88l-.06-.06 2.83-2.83.06.06A1.7 1.7 0 0 0 8.4 4.17a1.7 1.7 0 0 0 1-.62 1.7 1.7 0 0 0 .4-1.1V2.4h4v.09A1.7 1.7 0 0 0 14.85 4a1.7 1.7 0 0 0 1.88-.34l.06-.06 2.83 2.83-.06.06a1.7 1.7 0 0 0-.33 1.91 1.7 1.7 0 0 0 .62 1 1.7 1.7 0 0 0 1.1.4H21v4h-.09A1.7 1.7 0 0 0 19.4 15Z" />
          </svg>
        </button>
      </div>
    </header>

    <main>
      <section class="hero">
        <div>
          <span class="hero-kicker"><i></i> SUPPLY CHAIN & RUNTIME SECURITY</span>
          <h1>看清每一条<span>风险路径</span></h1>
          <p>
            上传 Skill 或 MCP 源码，或连接受控远程端点。通过多引擎证据、污点传播、
            风险评分与强制 Gate，还原后端每一步安全判定。
          </p>
        </div>
        <div class="hero-stats" aria-label="检测能力">
          <div><strong>5+</strong><span>静态检测引擎</span></div>
          <div><strong>6D</strong><span>风险评分维度</span></div>
          <div><strong>100%</strong><span>计算轨迹覆盖</span></div>
        </div>
      </section>

      <template v-if="!result && !batch">
        <ScanInputPanel
          v-model="input"
          :busy="busy"
          :task="currentTask"
          :authorizing="authorizing"
          :authorization-notice="authorizationNotice"
          @submit="startScan"
          @cancel="cancelScan"
          @authorize="createRemoteAuthorization"
        />

        <div v-if="error" class="error-banner" role="alert">
          <span>!</span>
          <div>
            <strong>检测未完成</strong>
            <p>{{ error }}</p>
            <code>{{ errorCode }}</code>
            <small v-if="currentTask">任务 ID：{{ currentTask.task_id }}</small>
          </div>
          <button type="button" aria-label="关闭错误" @click="error = ''">×</button>
        </div>

        <section class="capability-strip">
          <article>
            <span>01</span>
            <div><strong>统一输入建模</strong><small>安全解析、清单、能力与上下文</small></div>
          </article>
          <article>
            <span>02</span>
            <div><strong>多引擎检测</strong><small>Regex · AST · Taint · YARA · Protocol</small></div>
          </article>
          <article>
            <span>03</span>
            <div><strong>证据融合</strong><small>Finding 归一化、根因聚类与攻击路径</small></div>
          </article>
          <article>
            <span>04</span>
            <div><strong>Risk Gate</strong><small>六维评分、Hard Block 与安装建议</small></div>
          </article>
        </section>

        <section v-if="scanHistory.length" class="scan-history panel">
          <header>
            <div>
              <span class="eyebrow">SESSION SCAN HISTORY</span>
              <h2>本次会话检测记录</h2>
            </div>
            <small>按任务 ID、原始文件哈希与后端目标哈希区分结果</small>
          </header>
          <div class="scan-history-list">
            <button
              v-for="item in scanHistory"
              :key="item.id"
              type="button"
              @click="selectHistory(item)"
            >
              <span>
                <strong>{{ item.sourceLabel }}</strong>
                <small>{{ item.id }}</small>
              </span>
              <code :title="item.uploadHash">{{ item.uploadHash.slice(0, 12) }}</code>
              <code :title="item.result.report.target_hash">
                {{ item.result.report.target_hash.slice(0, 12) }}
              </code>
              <b>{{ item.result.report.overall_score.toFixed(1) }}</b>
              <em :class="item.result.report.recommendation.toLowerCase()">
                {{ item.result.report.recommendation }}
              </em>
            </button>
          </div>
        </section>
      </template>

      <BatchScanResults
        v-else-if="!result && batch"
        :batch="batch"
        :busy="busy"
        @select="selectBatchResult"
        @cancel="cancelScan"
        @reset="reset"
      />

      <template v-else-if="result">
        <div class="result-toolbar">
          <div>
            <button type="button" class="back-button" @click="batch ? leaveResult() : reset()">
              {{ batch ? '← 返回批量结果' : '← 新建检测' }}
            </button>
            <span></span>
            <div>
              <strong>{{ targetLabel }} 检测报告</strong>
              <small>{{ result.task.task_id }} · {{ formatTime(result.report.generated_at) }}</small>
            </div>
          </div>
          <button type="button" class="export-button" @click="exportReport">
            <svg viewBox="0 0 24 24">
              <path d="M12 3v12m0 0 4-4m-4 4-4-4M5 17v3h14v-3" />
            </svg>
            导出 JSON
          </button>
        </div>

        <nav class="result-tabs" aria-label="检测结果视图">
          <button
            v-for="tab in tabs"
            :key="tab.id"
            type="button"
            :class="{ active: activeTab === tab.id }"
            @click="activeTab = tab.id"
          >
            {{ tab.label }}
            <span v-if="tab.count !== null">{{ tab.count }}</span>
          </button>
        </nav>

        <div class="result-content">
          <template v-if="activeTab === 'overview'">
            <McpRepositoryPanel
              v-if="result.report.mcp_repository_report"
              :report="result.report.mcp_repository_report"
            />
            <RiskOverview :result="result" />
            <RiskFunctionPanel
              :functions="result.report.risk_functions || []"
              :unattributed-count="result.report.unattributed_finding_count || 0"
            />
            <div class="overview-grid">
              <section class="panel compact-panel">
                <div class="section-heading">
                  <div>
                    <span class="eyebrow">TOP FINDINGS</span>
                    <h2>关键风险</h2>
                  </div>
                  <button type="button" class="text-button" @click="activeTab = 'findings'">
                    查看全部 →
                  </button>
                </div>
                <div v-if="result.findings.length" class="top-findings">
                  <article
                    v-for="finding in result.findings.slice(0, 4)"
                    :key="finding.finding_id"
                  >
                    <span :class="['severity-mark', finding.severity.toLowerCase()]"></span>
                    <div>
                      <strong>{{ finding.root_cause }}</strong>
                      <small>{{ finding.engine }} · {{ finding.rule_id }}</small>
                    </div>
                    <span>{{ Math.round(finding.calibrated_confidence * 100) }}%</span>
                  </article>
                </div>
                <div v-else class="empty-row">没有活跃 Finding。</div>
              </section>

              <section class="panel compact-panel version-panel">
                <div class="section-heading">
                  <div>
                    <span class="eyebrow">REPRODUCIBILITY</span>
                    <h2>版本证据</h2>
                  </div>
                </div>
                <dl>
                  <div><dt>规则包</dt><dd>{{ result.report.versions.rule_bundle }}</dd></div>
                  <div><dt>评分配置</dt><dd>{{ result.report.versions.scoring_config }}</dd></div>
                  <div><dt>聚类算法</dt><dd>{{ result.report.versions.cluster_algorithm_version || '无聚类' }}</dd></div>
                  <div><dt>LLM 模型</dt><dd>{{ result.report.versions.llm_model || '未参与判定' }}</dd></div>
                  <div><dt>目标摘要</dt><dd><code>{{ result.report.target_hash }}</code></dd></div>
                  <div>
                    <dt>实际组件</dt>
                    <dd>
                      {{
                        (result.report.versions.executed_components ?? [])
                          .map(item => `${String(item.engine)}:${String(item.status)}`)
                          .join('、') || '无运行记录'
                      }}
                    </dd>
                  </div>
                </dl>
              </section>
            </div>
            <UncertaintyPanel :assessments="result.report.uncertainty_assessments" />
            <DynamicCandidatePanel
              :candidates="result.report.dynamic_candidates || []"
              :static-task-id="result.task.task_id"
              :settings="settings"
              @completed="refreshAfterDynamicCompletion"
            />
            <SkillDynamicCandidatePanel
              :candidates="result.report.skill_dynamic_candidates || []"
              :static-task-id="result.task.task_id"
              :settings="settings"
              @completed="refreshAfterDynamicCompletion"
            />
            <LlmReviewStatus
              :review="result.report.llm_detection_review"
              :analysis-summary="result.report.analysis_summary"
            />
            <ResolutionAdvice :advice="result.report.resolution_advice" />
            <DetectionProcess :result="result" />
          </template>

          <template v-else-if="activeTab === 'intent'">
            <InstructionFlowGraph :flows="result.report.instruction_flows" />
            <HybridAttackTrace :paths="result.report.hybrid_attack_paths" />
            <UncertaintyPanel :assessments="result.report.uncertainty_assessments" />
          </template>

          <TaintTrace
            v-else-if="activeTab === 'taint'"
            :paths="result.report.taint_paths"
            :analysis-runs="result.report.analysis_runs || []"
          />
          <FindingList
            v-else-if="activeTab === 'findings'"
            :findings="result.findings"
          />
          <DetectionProcess
            v-else-if="activeTab === 'process'"
            :result="result"
          />
          <section v-else class="panel raw-panel">
            <div class="section-heading">
              <div>
                <span class="eyebrow">CANONICAL SCAN REPORT</span>
                <h2>原始 JSON 报告</h2>
              </div>
              <button type="button" class="text-button" @click="exportReport">下载报告</button>
            </div>
            <pre>{{ JSON.stringify(result.report, null, 2) }}</pre>
          </section>
        </div>
      </template>

      <AssetEvaluationPanel :settings="settings" :tasks="evaluationTaskOptions" />
    </main>

    <footer>
      <span>AgentGuard plans-v2 · Security Test Frontend</span>
      <span>所有结论均来自后端报告，本页面不执行本地风险判定</span>
    </footer>

    <div v-if="settingsOpen" class="modal-backdrop" @click.self="settingsOpen = false">
      <section class="settings-modal" role="dialog" aria-modal="true" aria-labelledby="settings-title">
        <header>
          <div>
            <span class="eyebrow">CONNECTION SETTINGS</span>
            <h2 id="settings-title">后端连接</h2>
          </div>
          <button type="button" aria-label="关闭" @click="settingsOpen = false">×</button>
        </header>
        <div>
          <label class="field">
            <span>API Base URL</span>
            <input
              v-model="settings.apiBase"
              placeholder="留空表示使用 Vite 同源代理"
            />
            <small>
              本地开发建议留空；Vite 会按项目根目录 `.env` 中的
              `AGENTGUARD_API_PORT` 代理 `/api`。
            </small>
          </label>
          <label class="field">
            <span>X-Actor</span>
            <input v-model="settings.actor" />
          </label>
          <label class="field">
            <span>X-Roles</span>
            <input v-model="settings.roles" />
            <small>多个角色使用英文逗号分隔。远程证据需要单独读取权限。</small>
          </label>
        </div>
        <button type="button" class="primary-button" @click="saveSettings">保存并检查连接</button>
      </section>
    </div>
  </div>
</template>
