<script setup lang="ts">
import { computed, ref } from 'vue'

import { sha256 } from '../api'
import type { InputMode, ScanInput, ScanTask, TargetKind } from '../types'

const props = defineProps<{
  modelValue: ScanInput
  busy: boolean
  task: ScanTask | null
  authorizing: boolean
  authorizationNotice: string
}>()

const emit = defineEmits<{
  'update:modelValue': [value: ScanInput]
  submit: []
  cancel: []
  authorize: []
}>()

const dragging = ref(false)
const hashing = ref(false)
const localHash = ref('')
const batchNotice = ref('')

const input = computed({
  get: () => props.modelValue,
  set: (value: ScanInput) => emit('update:modelValue', value),
})

const modes = computed<Array<{ value: InputMode; label: string; hint: string }>>(() => {
  const common: Array<{ value: InputMode; label: string; hint: string }> = [
    { value: 'upload', label: '本地上传', hint: '文件将传入后端隔离扫描' },
    { value: 'source-url', label: '源码链接', hint: 'HTTPS Git / SKILL.md 地址' },
  ]
  if (input.value.targetKind === 'skill') {
    common.splice(1, 0, {
      value: 'batch-upload',
      label: '批量 SKILL.md',
      hint: '一次扫描多个 Skill，逐项输出报告',
    })
  }
  if (input.value.targetKind === 'mcp') {
    common.push({ value: 'remote', label: '远程 Server', hint: '授权后执行动态探测' })
  }
  return common
})

const acceptedFiles = computed(() =>
  input.value.targetKind === 'skill'
    ? '.md,.zip,.tar,.gz,.tgz'
    : '.zip,.tar,.gz,.tgz,.py,.js,.ts,.json',
)

const canSubmit = computed(() => {
  if (props.busy || hashing.value) return false
  if (input.value.inputMode === 'upload') return Boolean(input.value.file)
  if (input.value.inputMode === 'batch-upload') {
    return input.value.batchFiles.length > 0 && input.value.batchFiles.length <= 50
  }
  if (input.value.inputMode === 'remote') {
    return Boolean(
      input.value.remoteUrl &&
        input.value.authorizationId &&
        /^[a-f0-9]{64}$/.test(input.value.targetHash),
    )
  }
  return Boolean(
    input.value.sourceUrl && /^https:\/\//.test(input.value.sourceUrl) &&
      /^[a-f0-9]{64}$/.test(input.value.targetHash),
  )
})

function patch(values: Partial<ScanInput>): void {
  input.value = { ...input.value, ...values }
}

function chooseTarget(targetKind: TargetKind): void {
  patch({
    targetKind,
    inputMode:
      (input.value.inputMode === 'remote' && targetKind === 'skill') ||
      (input.value.inputMode === 'batch-upload' && targetKind === 'mcp')
        ? 'upload'
        : input.value.inputMode,
    file: null,
    batchFiles: [],
    scoringVersion:
      targetKind === 'skill' ? 'skill-scoring-1.1.0' : 'mcp-scoring-1.1.0',
  })
  localHash.value = ''
  batchNotice.value = ''
}

async function useFile(file: File | undefined): Promise<void> {
  if (!file) return
  patch({ file })
  hashing.value = true
  try {
    localHash.value = await sha256(file)
  } finally {
    hashing.value = false
  }
}

async function onFileInput(event: Event): Promise<void> {
  const element = event.target as HTMLInputElement
  await useFile(element.files?.[0])
}

async function onDrop(event: DragEvent): Promise<void> {
  dragging.value = false
  if (input.value.inputMode === 'batch-upload') {
    useBatchFiles(Array.from(event.dataTransfer?.files ?? []))
    return
  }
  await useFile(event.dataTransfer?.files[0])
}

function useBatchFiles(files: File[]): void {
  const selected = files.filter((file) => file.name.toLowerCase() === 'skill.md')
  patch({ batchFiles: selected.slice(0, 50), file: null })
  const ignored = files.length - selected.length
  const limited = selected.length > 50
  batchNotice.value = [
    ignored ? `已忽略 ${ignored} 个非 SKILL.md 文件` : '',
    limited ? '单批最多保留前 50 个 SKILL.md' : '',
  ]
    .filter(Boolean)
    .join('；')
}

function onBatchFileInput(event: Event): void {
  const element = event.target as HTMLInputElement
  useBatchFiles(Array.from(element.files ?? []))
  element.value = ''
}

function batchLabel(file: File): string {
  return file.webkitRelativePath || file.name
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`
}
</script>

<template>
  <section class="scan-panel panel">
    <div class="section-heading">
      <div>
        <span class="eyebrow">NEW INSPECTION</span>
        <h2>创建安全检测</h2>
      </div>
      <span class="live-chip"><i></i> plans-v2 pipeline</span>
    </div>

    <div class="target-switch" role="tablist" aria-label="检测目标">
      <button
        v-for="target in (['skill', 'mcp'] as TargetKind[])"
        :key="target"
        type="button"
        :class="{ active: input.targetKind === target }"
        :disabled="busy"
        @click="chooseTarget(target)"
      >
        <span class="target-icon">{{ target === 'skill' ? 'SK' : 'MC' }}</span>
        <span>
          <strong>{{ target === 'skill' ? 'Skill 检测' : 'MCP Server 检测' }}</strong>
          <small>{{ target === 'skill' ? '安装前供应链审查' : '源码与远程行为审查' }}</small>
        </span>
      </button>
    </div>

    <div class="mode-tabs" role="tablist" aria-label="输入方式">
      <button
        v-for="mode in modes"
        :key="mode.value"
        type="button"
        :class="{ active: input.inputMode === mode.value }"
        :disabled="busy"
        @click="patch({ inputMode: mode.value })"
      >
        {{ mode.label }}
      </button>
    </div>

    <div class="form-body">
      <template v-if="input.inputMode === 'upload'">
        <label
          class="drop-zone"
          :class="{ dragging, populated: input.file }"
          @dragenter.prevent="dragging = true"
          @dragover.prevent="dragging = true"
          @dragleave.prevent="dragging = false"
          @drop.prevent="onDrop"
        >
          <input
            type="file"
            :accept="acceptedFiles"
            :disabled="busy"
            @change="onFileInput"
          />
          <span class="upload-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24">
              <path d="M12 16V4m0 0L7.5 8.5M12 4l4.5 4.5M5 15v3a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-3" />
            </svg>
          </span>
          <template v-if="input.file">
            <strong>{{ input.file.name }}</strong>
            <small>{{ formatBytes(input.file.size) }} · 点击或拖放以替换</small>
          </template>
          <template v-else>
            <strong>拖放{{ input.targetKind === 'skill' ? ' SKILL.md 或技能包' : ' MCP 源码包' }}</strong>
            <small>或点击选择文件 · 后端只读隔离分析</small>
          </template>
        </label>
        <div v-if="input.file" class="hash-preview">
          <span>SHA-256</span>
          <code>{{ hashing ? '正在计算…' : localHash }}</code>
        </div>
      </template>

      <template v-else-if="input.inputMode === 'batch-upload'">
        <label
          class="drop-zone batch-drop-zone"
          :class="{ dragging, populated: input.batchFiles.length }"
          @dragenter.prevent="dragging = true"
          @dragover.prevent="dragging = true"
          @dragleave.prevent="dragging = false"
          @drop.prevent="onDrop"
        >
          <input
            type="file"
            accept=".md,text/markdown"
            multiple
            :disabled="busy"
            @change="onBatchFileInput"
          />
          <span class="upload-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24">
              <path d="M12 16V4m0 0L7.5 8.5M12 4l4.5 4.5M5 15v3a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-3" />
            </svg>
          </span>
          <template v-if="input.batchFiles.length">
            <strong>已选择 {{ input.batchFiles.length }} 个 SKILL.md</strong>
            <small>
              {{ formatBytes(input.batchFiles.reduce((total, file) => total + file.size, 0)) }}
              · 点击或拖放以替换
            </small>
          </template>
          <template v-else>
            <strong>拖放多个 SKILL.md</strong>
            <small>或点击多选文件；也可以在下方选择包含多个 Skill 的目录</small>
          </template>
        </label>
        <div class="batch-picker-actions">
          <label class="secondary-button directory-picker">
            选择目录
            <input
              type="file"
              webkitdirectory
              multiple
              :disabled="busy"
              @change="onBatchFileInput"
            />
          </label>
          <span>仅提取目录中名为 SKILL.md 的文件，最多 50 个。</span>
        </div>
        <p v-if="batchNotice" class="batch-notice">{{ batchNotice }}</p>
        <div v-if="input.batchFiles.length" class="batch-file-list">
          <article v-for="(file, index) in input.batchFiles.slice(0, 8)" :key="`${batchLabel(file)}-${index}`">
            <span>{{ String(index + 1).padStart(2, '0') }}</span>
            <code :title="batchLabel(file)">{{ batchLabel(file) }}</code>
            <small>{{ formatBytes(file.size) }}</small>
          </article>
          <small v-if="input.batchFiles.length > 8">
            另有 {{ input.batchFiles.length - 8 }} 个文件将在同一批次提交
          </small>
        </div>
      </template>

      <template v-else-if="input.inputMode === 'source-url'">
        <label class="field full-field">
          <span>{{ input.targetKind === 'skill' ? 'SKILL.md / Git HTTPS 地址' : 'MCP 源码仓库地址' }}</span>
          <input
            :value="input.sourceUrl"
            type="url"
            placeholder="https://github.com/organization/repository"
            :disabled="busy"
            @input="patch({ sourceUrl: ($event.target as HTMLInputElement).value })"
          />
          <small>后端将通过受控解析器获取源码；链接中不可包含账号或密钥。</small>
        </label>
        <label class="field full-field">
          <span>已验证的源码 SHA-256</span>
          <input
            :value="input.targetHash"
            class="mono-input"
            maxlength="64"
            placeholder="64 位小写十六进制内容摘要"
            :disabled="busy"
            @input="patch({ targetHash: ($event.target as HTMLInputElement).value.trim().toLowerCase() })"
          />
          <small>摘要用于绑定扫描目标、授权、报告与 Gate，不能用 URL 字符串摘要代替。</small>
        </label>
      </template>

      <template v-else>
        <label class="field full-field">
          <span>MCP Server 端点</span>
          <input
            :value="input.remoteUrl"
            type="url"
            placeholder="https://mcp.example.com/mcp"
            :disabled="busy"
            @input="patch({ remoteUrl: ($event.target as HTMLInputElement).value })"
          />
        </label>
        <div class="field-grid">
          <label class="field">
            <span>传输协议</span>
            <select
              :value="input.transport"
              :disabled="busy"
              @change="patch({ transport: ($event.target as HTMLSelectElement).value as ScanInput['transport'] })"
            >
              <option value="streamable-http">Streamable HTTP</option>
            </select>
          </label>
          <label class="field">
            <span>威胁测试配置</span>
            <input
              :value="input.threatProfile"
              :disabled="busy"
              @input="patch({ threatProfile: ($event.target as HTMLInputElement).value })"
            />
          </label>
          <label class="field">
            <span>执行授权 ID</span>
            <input
              :value="input.authorizationId"
              placeholder="已审批的 authorization reference"
              :disabled="busy"
              @input="patch({ authorizationId: ($event.target as HTMLInputElement).value })"
            />
          </label>
          <label class="field">
            <span>目标 SHA-256</span>
            <input
              :value="input.targetHash"
              class="mono-input"
              maxlength="64"
              placeholder="64 位摘要"
              :disabled="busy"
              @input="patch({ targetHash: ($event.target as HTMLInputElement).value.trim().toLowerCase() })"
            />
          </label>
        </div>
        <div class="security-note">
          <span>!</span>
          远程动态检测必须绑定后端预注册授权。页面不会接收或传输明文 Token、Cookie 或 API Key。
        </div>
        <div class="authorization-action">
          <div>
            <strong>动态测试授权</strong>
            <small>
              需要后端 admin 角色；授权严格绑定当前 URL、传输协议和威胁配置，有效期 15 分钟。
            </small>
            <span v-if="authorizationNotice">{{ authorizationNotice }}</span>
          </div>
          <button
            type="button"
            class="secondary-button"
            :disabled="busy || authorizing || !input.remoteUrl"
            @click="emit('authorize')"
          >
            <span v-if="authorizing" class="button-spinner dark"></span>
            {{ authorizing ? '正在创建授权' : '创建测试授权' }}
          </button>
        </div>
      </template>

      <details class="advanced">
        <summary>版本与策略设置</summary>
        <div class="field-grid">
          <label class="field">
            <span>规则版本</span>
            <input
              :value="input.ruleVersion"
              :disabled="busy"
              @input="patch({ ruleVersion: ($event.target as HTMLInputElement).value })"
            />
          </label>
          <label class="field">
            <span>评分版本</span>
            <input
              :value="input.scoringVersion"
              :disabled="busy"
              @input="patch({ scoringVersion: ($event.target as HTMLInputElement).value })"
            />
          </label>
        </div>
      </details>
    </div>

    <div v-if="task" class="task-progress">
      <span class="spinner"></span>
      <div>
        <strong>{{ task.status === 'waiting' ? '任务已入队' : '多引擎检测中' }}</strong>
        <small>{{ task.task_id }} · {{ task.queue }} queue</small>
      </div>
      <span class="task-state">{{ task.status }}</span>
    </div>

    <div class="scan-actions">
      <button v-if="busy" type="button" class="secondary-button" @click="emit('cancel')">
        取消等待
      </button>
      <button
        type="button"
        class="primary-button"
        :disabled="!canSubmit"
        @click="emit('submit')"
      >
        <span v-if="busy" class="button-spinner"></span>
        <svg v-else viewBox="0 0 24 24" aria-hidden="true">
          <path d="m9.5 4-6 3v4c0 4.2 2.5 8.1 6 9 3.5-.9 6-4.8 6-9V7l-6-3Z" />
          <path d="m14 15 2 2 4-5" />
        </svg>
        {{
          busy
            ? input.inputMode === 'batch-upload' ? '正在执行批量检测' : '正在等待检测结果'
            : input.inputMode === 'batch-upload' ? '开始批量安全检测' : '开始安全检测'
        }}
      </button>
    </div>
  </section>
</template>

<style scoped>
.batch-picker-actions{display:flex;align-items:center;gap:12px;margin-top:12px}.batch-picker-actions>span{color:#7c8980;font-size:9px}.directory-picker{position:relative;overflow:hidden;cursor:pointer}.directory-picker input{position:absolute;width:1px;height:1px;opacity:0;pointer-events:none}.batch-notice{margin:10px 0 0;padding:8px 10px;color:#805f14;font-size:9px;background:#fff5d7;border:1px solid #eddda8;border-radius:7px}.batch-file-list{display:flex;flex-direction:column;gap:1px;margin-top:12px;overflow:hidden;background:#dfe6e0;border:1px solid #dfe6e0;border-radius:9px}.batch-file-list article{display:grid;grid-template-columns:34px minmax(0,1fr) 70px;align-items:center;gap:8px;padding:8px 10px;background:#f8faf8}.batch-file-list article>span{color:#3d7156;font-family:monospace;font-size:8px}.batch-file-list code{overflow:hidden;color:#4f5f55;font-size:8px;text-overflow:ellipsis;white-space:nowrap}.batch-file-list article>small{text-align:right}.batch-file-list>small{padding:8px 10px;color:#6f7e74;background:#f1f5f1}
</style>
