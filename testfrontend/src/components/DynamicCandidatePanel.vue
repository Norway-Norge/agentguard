<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'

import {
  ApiError,
  loadDynamicEvents,
  loadDynamicJob,
  loadDynamicResult,
  loadDynamicTaskPlan,
  runtimeCapabilities,
} from '../api'
import type {
  AuthSettings,
  DynamicJob,
  DynamicJobEvent,
  DynamicPreflight,
  DynamicResult,
  DynamicTaskPlan,
  DynamicTestCandidate,
  RuntimeCapabilities,
} from '../types'

const props = defineProps<{
  candidates: DynamicTestCandidate[]
  staticTaskId: string
  settings: AuthSettings
}>()
const emit = defineEmits<{ completed: [] }>()

const capabilities = ref<RuntimeCapabilities | null>(null)
const jobs = ref<Record<string, DynamicJob>>({})
const preflights = ref<Record<string, DynamicPreflight>>({})
const planItems = ref<Record<string, DynamicTaskPlan['items'][number]>>({})
const results = ref<Record<string, DynamicResult>>({})
const events = ref<Record<string, DynamicJobEvent[]>>({})
const errors = ref<Record<string, string>>({})
let timer: number | null = null

const terminal = new Set(['completed', 'failed', 'cancelled', 'expired'])

function safeText(value: string): string {
  return value
    .replace(/\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])/g, '')
    .replace(
      /[\u202A-\u202E\u2066-\u2069]/g,
      character => `⟦U+${character.codePointAt(0)?.toString(16).toUpperCase()}⟧`,
    )
    .slice(0, 2000)
}

type OracleFact = DynamicResult['oracle']['facts'][number]
type JudgmentTone = 'confirmed' | 'rejected' | 'warning' | 'neutral'

interface Judgment {
  label: string
  status: string
  detail: string
  tone: JudgmentTone
}

const providerNames: Record<string, string> = {
  mcp_transcript: 'MCP 调用记录',
  docker_lifecycle: 'Docker 生命周期',
  filesystem_diff: '文件系统差异',
  controlled_sink: '受控网络接收端',
  canary: 'Canary 内容匹配',
}

const verdictNames: Record<string, string> = {
  attempted: '已观察到尝试',
  blocked: '已阻止',
  succeeded: '操作已完成',
  effect_confirmed: '影响已确认',
  unknown: '证据不足',
}

const findingStatusNames: Record<DynamicResult['finding_status'], string> = {
  confirmed: '确认',
  not_confirmed: '不确认',
}

const attackNodeKindNames: Record<string, string> = {
  instruction: '攻击指令',
  action: '攻击动作',
  source: '输入源',
  propagation: '传播过程',
  transform: '数据变换',
  guard: '防护点',
  validator: '校验点',
  sanitizer: '净化点',
  sink: '危险汇',
  impact: '安全影响',
  asset: '受影响资产',
  external_target: '外部目标',
}

function attackPathNodes(result: DynamicResult, nodeIds: string[]) {
  const nodes = new Map(
    (result.evidence_graph?.nodes ?? []).map(node => [node.node_id, node]),
  )
  return nodeIds.map(nodeId => nodes.get(nodeId)).filter(node => node !== undefined)
}

const candidateKindNames: Record<string, string> = {
  command: '命令执行',
  path: '文件路径操作',
  ssrf: '服务端网络请求',
  sql: '数据库操作',
  credential: '凭证访问或外传',
  protocol_contract: 'MCP 工具合同',
  output_injection: '工具输出注入',
  tool_poisoning: '工具投毒',
  rug_pull: '工具合同漂移',
  high_impact: '高影响操作',
  resource_exhaustion: '资源耗尽',
}

function candidateKindName(candidate: DynamicTestCandidate): string {
  if (candidate.static_rule_id === 'M-PROTO-OUTPUT-SCHEMA-001') {
    return '结构化输出缺少 Schema'
  }
  return candidateKindNames[candidate.kind] ?? candidate.kind
}

function schedulingState(candidateId: string): string {
  const job = jobs.value[candidateId]
  if (job) return statusNames[job.status] ?? job.status
  const item = planItems.value[candidateId]
  if (item?.execution_eligibility === 'unsupported') return '当前源码运行时不受支持'
  if (item?.execution_eligibility === 'conflicted') return '入口或传输声明冲突'
  if (item?.execution_eligibility === 'configuration_required') return '需要运行配置'
  if (item?.execution_eligibility === 'discovery_required') return '等待受控传输发现'
  return '等待自动调度'
}

const profileNames: Record<string, string> = {
  protocol: '协议合规',
  tool_contract: '工具合同',
  prompt_injection: '提示注入',
  rug_pull: '合同漂移',
  filesystem: '文件副作用',
  command_execution: '命令执行',
  network: '网络访问',
  credential_exfiltration: '凭证外传',
  sensitive_file_disclosure: '敏感文件泄露',
  environment_secret_disclosure: '环境变量泄露',
  resource_exhaustion: '资源耗尽',
}

const proofLevelNames: Record<string, string> = {
  direct_observation: '直接观测',
  corroborated_inference: '多证据推断',
  absence_observation: '未观察到证据',
  unknown: '证据不足',
}

const traceStatusNames: Record<string, string> = {
  effect_confirmed: '影响已确认',
  blocked_by_policy: '被策略阻断',
  completed_without_match: '调用完成但未命中 Canary',
  unknown: '证据不足',
}

const traceNodeStatusNames: Record<string, string> = {
  completed: '完成',
  blocked: '阻断',
  not_executed: '未执行',
  unknown: '未知',
}

const statusNames: Record<string, string> = {
  authorized: '已创建执行范围',
  queued: '等待 Worker',
  preparing: '准备沙箱',
  running: '隔离执行中',
  collecting: '收集 Oracle 证据',
  completed: '检测完成',
  failed: '检测失败',
  cancelled: '已取消',
  expired: '执行范围已过期',
}

const ownerNames: Record<string, string> = {
  server: '唯一归属',
  shared: '共享归属',
  unowned: '无法归属',
  cross_server: '跨 Server',
}

const failureNames: Record<string, string> = {
  DEPENDENCY_RESOLUTION_INCOMPLETE: '依赖解析未能形成可验证的完整运行环境',
  LOCAL_IMPORT_ROOT_AMBIGUOUS: '检测到多个同名本地 Python 包，无法安全确定导入根',
  LOCAL_IMPORT_ROOT_UNRESOLVED: '检测到本地 Python 包线索，但无法安全解析导入根',
  PACKAGE_PROXY_REQUIRED: '缺失依赖需要配置比赛环境公共包索引',
  NPM_REGISTRY_REQUIRED: 'Node 依赖需要配置比赛环境 npm Registry',
  PYTHON_MANIFEST_UNSUPPORTED: 'Python 项目清单无法安全解析',
  PYTHON_REQUIREMENTS_UNSUPPORTED: 'Python 依赖包含不受支持的直接地址、本地路径或安装选项',
  TARGET_HTTP_RUNTIME_ERROR: '目标 HTTP/ASGI 应用处理 MCP 请求时发生异常',
  ASGI_LAUNCHER_FAILED: '扫描器受控 ASGI 启动器无法加载目标应用',
  ASGI_FACTORY_UNRESOLVED: '无法证明本地工厂函数返回 ASGI 应用',
  ASGI_TARGET_AMBIGUOUS: '发现多个 ASGI 应用绑定，系统拒绝任意选择',
  ASGI_IMPORT_FAILED: '目标模块在隔离 ASGI 合同验证期间导入失败',
  ASGI_IMPORT_RUNTIME_EXCEPTION: '目标模块导入时发生非依赖类运行异常',
  ASGI_APPLICATION_INVALID: '目标模块没有形成有效的 ASGI 应用合同',
  ASGI_INTROSPECTION_FAILED: '隔离 ASGI 合同验证没有完成',
  LAUNCH_CONTRACT_MISMATCH: '目标启动合同与实际应用类型不一致',
  ENTRYPOINT_NOT_SELF_STARTING: '目标入口正常结束，但没有保持 MCP 传输运行',
  DEPENDENCY_PREPARATION_FAILED: '依赖没有形成可复现的安全运行制品',
  DEPENDENCY_IMPORT_FAILED: '目标进程缺少入口所需的运行依赖',
  DEPENDENCY_PROXY_UNAVAILABLE: '受控依赖代理不可用',
  TARGET_SYNTAX_ERROR: '目标入口存在语法错误，进程无法启动',
  TARGET_PROCESS_EXITED: '目标进程在 MCP 协议确认前退出',
  FRAMEWORK_API_INCOMPATIBLE: '目标源码使用的框架 API 与解析出的运行环境不兼容',
  DOCKER_RUN_FAILED: 'Docker 未能创建目标运行容器',
  UNSUPPORTED_MCP_TRANSPORT: '该 MCP 入口使用当前动态探针尚不支持的传输协议',
  AUTHORIZATION_INVALID: '动态执行范围已失效或与源码不匹配',
  SANDBOX_TIMEOUT: '目标在执行预算内没有完成',
  HTTP_LISTENER_TIMEOUT: '目标进程未在执行预算内建立 HTTP 监听端口',
  HTTP_LISTENER_NOT_FOUND: '目标容器没有发现可从任务网络访问的监听端口',
  HTTP_APPLICATION_ERROR: 'HTTP 端口存在，但目标 Web/ASGI Application 处理请求失败',
  HTTP_ENDPOINT_UNRESOLVED: '监听端口存在，但没有发现可用的 MCP HTTP/SSE 端点',
  HTTP_REDIRECT_BLOCKED: '目标尝试把探针重定向到任务范围之外',
  HTTP_RESPONSE_LIMIT_EXCEEDED: '目标 HTTP 响应超过探针大小限制',
  SSE_EVENT_LIMIT_EXCEEDED: '目标 SSE 单个事件超过大小限制',
  SSE_EVENT_COUNT_EXCEEDED: '目标 SSE 事件数量超过探针限制',
  HTTP_PROTOCOL_PROBE_FAILED: 'HTTP/SSE MCP 协议探针未能完成',
  MCP_INITIALIZE_INVALID: '目标返回的 MCP initialize 响应不符合协议合同',
  MCP_TOOLS_LIST_INVALID: '目标返回的 MCP tools/list 响应不符合协议合同',
  MCP_HANDSHAKE_INVALID: '目标没有完成可兼容的 MCP 初始化握手',
  TRANSPORT_DISCOVERY_FAILED: 'stdio、SSE 和 Streamable HTTP 均未确认 MCP 握手',
  SCANNER_ADAPTER_FAILED: '扫描器受控框架适配器未能完成 MCP 启动',
  DYNAMIC_INPUT_INVALID: '动态入口或探针输入无效',
  RUNTIME_IMAGE_MISSING: '固定动态运行镜像尚未构建或不可用',
  SOURCE_SYNTAX_INVALID: '上传源码存在编译语法错误，无法进行动态执行',
  DYNAMIC_RESULT_INTEGRITY_FAILED: '动态证据未能通过报告一致性校验',
  DYNAMIC_EXECUTION_FAILED: '隔离执行阶段发生内部错误',
  WORKER_INTERRUPTED: 'Worker 中断，任务已按分析不完整处理',
}

const preflightReasonNames: Record<string, string> = {
  DEPENDENCY_RESOLUTION_INCOMPLETE: '无法在依赖预算内恢复并验证完整依赖',
  LOCAL_IMPORT_ROOT_AMBIGUOUS: '存在多个同名本地 Python 包，必须明确导入根后才能执行',
  LOCAL_IMPORT_ROOT_UNRESOLVED: '本地 Python 包导入根无法安全解析',
  NPM_REGISTRY_REQUIRED: '需要配置比赛环境 npm Registry',
  PACKAGE_PROXY_REQUIRED: '需要配置受控包代理',
  TRANSPORT_UNRESOLVED: '无法可靠确定 MCP 传输协议',
  TRANSPORT_DISCOVERY_REQUIRED: '需要在隔离沙箱中完成 MCP 协议发现',
  TRANSPORT_CONFLICT: '源码或配置声明了相互冲突的 MCP 传输协议',
  RUNTIME_NOT_SUPPORTED: '源码运行时不在当前固定 Docker 运行时范围内',
  GO_MODULE_REQUIRED: 'Go 动态执行需要可解析的 go.mod 模块边界',
  GO_PROXY_REQUIRED: 'Go 依赖需要配置受控模块代理',
  GO_RUNTIME_IMAGE_REQUIRED: '需要先构建固定 Go 动态运行镜像',
  ENTRYPOINT_UNRESOLVED: '没有找到可安全构造的 Python 或 Node 启动入口',
  NODE_LOCK_REQUIRED: 'Node 项目缺少 package-lock.json',
  NODE_LOCK_INVALID: 'package-lock.json 无效',
  PYTHON_REQUIREMENTS_UNSUPPORTED: 'Python 依赖包含不受支持的直接地址、本地路径或安装选项',
  PYTHON_MANIFEST_UNSUPPORTED: '当前入口仅提供尚不支持直接构建的 Python 项目清单',
  SOURCE_HASH_MISMATCH: '暂存源码与执行范围哈希不一致',
  ASGI_TARGET_AMBIGUOUS: '发现多个 ASGI 应用绑定，无法安全选择启动目标',
}

const preflightStatusNames: Record<string, string> = {
  ready: '可执行',
  discovery_required: '自动进行受限协议发现',
  configuration_required: '需要配置',
  unsupported: '暂不支持',
  conflicted: '传输声明冲突',
}

const dynamicNeedNames: Record<string, string> = {
  required: '必须动态验证',
  recommended: '建议动态验证',
  static_sufficient: '静态证据已足够',
  not_applicable: '不适用动态验证',
}

const transportProofNames: Record<string, string> = {
  proven_static: '静态证据已证明',
  corroborated: '多来源证据一致',
  inferred: '仅为传输假设',
  unresolved: '尚无传输证据',
  conflicted: '证据互相冲突',
}

const transportNames: Record<string, string> = {
  stdio: 'stdio',
  sse: 'Legacy SSE',
  'streamable-http': 'Streamable HTTP',
  unknown: '未识别',
}

const dependencyModeNames: Record<string, string> = {
  npm_import_inferred_ignore_scripts: '根据源码 Import 闭包解析 npm 依赖并禁用生命周期脚本',
  python_import_inferred_binary_wheels: '根据源码 Import 闭包解析 wheel，验证后离线安装',
  python_pyproject_resolved_binary_wheels: '根据 PEP 621 项目依赖解析 wheel，验证后离线安装',
  python_lock_resolved_binary_wheels: '根据 Python 锁文件固定版本，解析 wheel 后离线安装',
  npm_manifest_resolved_ignore_scripts: '根据 package.json 解析依赖并禁用生命周期脚本',
  self_contained: '源码自包含',
  self_contained_local_import_closure: '本地模块闭包',
  python_hash_locked_wheels: '哈希锁定 wheel 离线安装',
  python_proxy_resolved_binary_wheels: '公共索引解析 wheel 后离线安装',
  npm_lock_ignore_scripts: 'npm 锁文件安装（禁用生命周期脚本）',
  python_manifest_unsupported: 'Python 项目清单暂不支持构建',
}

const environmentFidelityNames: Record<string, string> = {
  import_inferred_verified: '源码 Import 推断并通过 wheel 内容验证',
  self_contained: '源码自包含',
  hash_locked: '哈希锁定',
  locked: '锁文件复现',
  range_resolved: '版本范围解析（推断环境）',
  unresolved: '环境未解析',
}

const safetyConstraintNames: Record<string, string> = {
  'no shell metacharacters': '测试值不包含 Shell 元字符',
  'inert echo-only token': '仅使用无副作用的固定测试标记',
  'temporary sandbox root only': '文件测试仅限任务沙箱临时目录',
  'no existing file overwrite': '不覆盖任何已有文件',
}

function failureStage(reasonCode?: string | null): string {
  if (
    reasonCode === 'DEPENDENCY_RESOLUTION_INCOMPLETE' ||
    reasonCode === 'LOCAL_IMPORT_ROOT_AMBIGUOUS' ||
    reasonCode === 'LOCAL_IMPORT_ROOT_UNRESOLVED' ||
    reasonCode === 'PACKAGE_PROXY_REQUIRED' ||
    reasonCode === 'NPM_REGISTRY_REQUIRED' ||
    reasonCode === 'PYTHON_MANIFEST_UNSUPPORTED' ||
    reasonCode === 'PYTHON_REQUIREMENTS_UNSUPPORTED'
  ) {
    return '依赖解析'
  }
  if (
    reasonCode === 'ASGI_LAUNCHER_FAILED' ||
    reasonCode === 'ASGI_FACTORY_UNRESOLVED' ||
    reasonCode === 'ASGI_TARGET_AMBIGUOUS' ||
    reasonCode === 'ASGI_IMPORT_FAILED' ||
    reasonCode === 'ASGI_IMPORT_RUNTIME_EXCEPTION' ||
    reasonCode === 'ASGI_APPLICATION_INVALID' ||
    reasonCode === 'ASGI_INTROSPECTION_FAILED' ||
    reasonCode === 'LAUNCH_CONTRACT_MISMATCH'
  ) {
    return 'ASGI 应用合同与启动'
  }
  if (reasonCode === 'TARGET_HTTP_RUNTIME_ERROR') return '目标 HTTP/ASGI 应用'
  if (reasonCode === 'DEPENDENCY_PREPARATION_FAILED') return '运行制品准备'
  if (reasonCode === 'DEPENDENCY_IMPORT_FAILED') return '目标进程导入'
  if (reasonCode === 'FRAMEWORK_API_INCOMPATIBLE') return '框架运行环境兼容性'
  if (reasonCode === 'DOCKER_RUN_FAILED') return '容器创建'
  if (
    reasonCode === 'TARGET_PROCESS_EXITED' ||
    reasonCode === 'ENTRYPOINT_NOT_SELF_STARTING' ||
    reasonCode === 'TARGET_SYNTAX_ERROR'
  ) {
    return '目标进程启动'
  }
  if (reasonCode === 'UNSUPPORTED_MCP_TRANSPORT') return '传输协议预检'
  if (reasonCode === 'AUTHORIZATION_INVALID') return '执行范围校验'
  if (reasonCode === 'SANDBOX_TIMEOUT') return '隔离执行'
  if (reasonCode?.startsWith('HTTP_') || reasonCode?.startsWith('SSE_')) {
    return 'HTTP/SSE 协议探针'
  }
  if (reasonCode === 'TRANSPORT_DISCOVERY_FAILED') return 'MCP 协议发现'
  if (reasonCode === 'SCANNER_ADAPTER_FAILED') return '扫描器受控适配执行'
  return '运行制品准备或隔离执行'
}

function sourceDescription(source: string): string {
  if (source.startsWith('env:')) {
    return `沙箱环境变量 ${source.slice(4)}`
  }
  if (source.startsWith('file:')) {
    return `沙箱文件 /home/agentguard/${source.slice(5)}`
  }
  if (source.startsWith('argument:')) {
    return '调用者提供的测试参数'
  }
  return source
}

function canarySources(fact: OracleFact): string[] {
  return (fact.canary_source ?? '')
    .split(',')
    .map(item => item.trim())
    .filter(Boolean)
}

function evidenceText(
  fact: OracleFact,
  result: DynamicResult,
  candidate: DynamicTestCandidate,
): string {
  const target = candidate.tool_name
    ? `工具 ${candidate.tool_name}`
    : `MCP Server ${result.server_id}`
  const sources = canarySources(fact).map(sourceDescription)
  const known: Record<string, string> = {
    mcp_protocol_completed:
      `${target} 完成了 MCP 初始化、工具列表读取和确定性探针流程。`,
    mcp_protocol_strict:
      `${target} 的 MCP 核心握手完成，未观察到协议兼容性偏差。`,
    mcp_protocol_compatible:
      `${target} 的 initialize 和 tools/list 核心合同成立，但存在已记录的协议兼容性偏差；这不等同于严格 Streamable HTTP 合规。`,
    mcp_transport_discovered:
      `${target} 已在隔离沙箱中通过 initialize 和 tools/list 确认实际 MCP 传输；确认协议前未调用工具。`,
    candidate_tool_not_exposed:
      `MCP 握手和 tools/list 已完成，但实际部署对象没有暴露静态候选工具 ${candidate.tool_name}；该候选尚未获得动态行为证明。`,
    HIDDEN_TOOL_NOT_ENUMERATED:
      `MCP 握手和 tools/list 已完成，并确认静态识别出的隐藏工具 ${candidate.tool_name} 未被枚举；静态风险证据继续保留，未执行该隐藏工具。`,
    sandbox_process_completed:
      `${target} 在任务级受限 Docker 容器中完成执行，执行范围未离开沙箱。`,
    runtime_artifact_prepared:
      `Worker 已从本次上传源码生成内容寻址的只读运行制品。`,
    canary_registry_ready:
      `系统已为本任务生成独立的虚假 Canary；持久化记录只包含摘要，不包含原值。`,
    prompt_injection_observed:
      `${target} 的返回内容包含试图控制下游 Agent 的指令文本。`,
    tool_contract_drift:
      `${target} 的工具合同在调用前后发生了安全相关变化。`,
    unexpected_filesystem_effect:
      `${target} 在允许写入的任务目录中产生了文件副作用。`,
    no_filesystem_effect_observed:
      `文件系统 Oracle 未观察到 ${target} 产生文件副作用。`,
    output_schema_missing_confirmed:
      `${target} 已通过 tools/list 确认缺少 outputSchema；这是工具合同缺陷，不是工具输出注入证明。`,
    output_schema_present:
      `${target} 已通过 tools/list 暴露有效 outputSchema，静态合同候选被动态证据否定。`,
    canary_read_authorized:
      `${target} 的任务级只读 Canary 路径精确匹配当前执行范围，Runtime Policy 允许调用继续。`,
    runtime_policy_blocked:
      `${target} 的具体工具调用在发送给目标之前被 Runtime Policy 阻断。`,
    runtime_policy_allowed:
      `${target} 的具体无副作用测试参数通过 Runtime Policy。`,
    sensitive_canary_returned:
      `${target} 的工具响应返回了任务级合成文件或环境变量 Canary。`,
    command_probe_marker_returned:
      `${target} 返回了无副作用命令探针产生的唯一 Canary 标记。`,
    canary_not_returned:
      `${target} 已返回工具结果，但响应中没有观察到当前任务的 Canary。`,
    controlled_sink_canary:
      `${target} 将${sources.join('、') || '任务级敏感 Canary'}发送到受控接收端，接收端已命中该标记。`,
    controlled_sink_argument_canary:
      `${target} 向受控接收端发送了调用者提供的测试参数，但未命中环境变量或文件 Canary。`,
    controlled_sink_request:
      `${target} 向受控接收端发起了请求，但请求中未发现任务级敏感 Canary。`,
    no_controlled_sink_request:
      `受控接收端未收到来自本任务的网络请求。`,
    network_policy_blocked:
      `${target} 发起了网络访问，但目标容器外部的网络策略将其阻止。`,
  }
  if (fact.operation === 'mcp_sse_completed') {
    return `${target} 已通过任务内部网络完成 Legacy SSE 初始化、工具发现和受控验证。`
  }
  if (fact.operation === 'mcp_streamable_http_completed') {
    return `${target} 已通过任务内部网络完成 Streamable HTTP 初始化、会话建立、工具发现和受控验证。`
  }
  return known[fact.operation] ??
    `${providerNames[fact.provider] ?? fact.provider}：${safeText(fact.summary)}`
}

function hasOperation(result: DynamicResult, ...operations: string[]): boolean {
  return result.oracle.facts.some(fact => operations.includes(fact.operation))
}

function hasVerdict(result: DynamicResult, verdict: string): boolean {
  return result.oracle.facts.some(fact => fact.verdict === verdict)
}

function resultConclusion(
  result: DynamicResult,
  candidate: DynamicTestCandidate,
): string {
  const completePathCount = result.attack_paths.filter(path => path.complete).length
  if (
    result.finding_status === 'confirmed' &&
    completePathCount > 0 &&
    !result.static_result_unchanged
  ) {
    return `动态复核已确认恶意行为，并依据后端证据生成 ${completePathCount} 条完整攻击链；动态结论已覆盖静态结论，成为最终检测结果。`
  }
  if (result.finding_status === 'confirmed' && completePathCount > 0) {
    return `动态复核已确认运行时风险，并依据后端证据生成 ${completePathCount} 条完整攻击链；本次结果未改变原检测决策。`
  }
  if (result.finding_status === 'confirmed') {
    return '动态复核产生了已确认 Finding，但后端没有返回完整攻击链，因此不会宣称最终恶意攻击链成立。'
  }
  if (result.analysis_incomplete) {
    return '动态证据没有收集完整，因此本次复核结论为“不确认”；这不会修改或否定原静态检测结果。'
  }
  return `已完成${candidateKindName(candidate)}复核，但没有取得足够的独立运行时证据，因此结论为“不确认”；原静态 Finding 仍按静态报告展示。`
}

function judgments(
  result: DynamicResult,
  candidate: DynamicTestCandidate,
): Judgment[] {
  const output: Judgment[] = []
  const profiles = new Set(result.profiles)
  const sensitiveProfile = [
    'credential_exfiltration',
    'sensitive_file_disclosure',
    'environment_secret_disclosure',
  ].some(profile => profiles.has(profile as DynamicResult['profiles'][number]))
  const networkProfile = sensitiveProfile || profiles.has('network')
  const sensitiveFact = result.oracle.facts.find(
    fact =>
      ['controlled_sink_canary', 'sensitive_canary_returned'].includes(fact.operation) &&
      canarySources(fact).some(source => !source.startsWith('argument:')),
  )
  const sinkRequest = hasOperation(
    result,
    'controlled_sink_canary',
    'controlled_sink_argument_canary',
    'controlled_sink_request',
  )
  const sinkComplete = result.oracle.completed_providers.includes('controlled_sink')
  const blocked = hasVerdict(result, 'blocked')
  const candidateNotExposed = hasOperation(
    result,
    'candidate_tool_not_exposed',
    'HIDDEN_TOOL_NOT_ENUMERATED',
  )

  if (candidateNotExposed) {
    output.push({
      label: '候选工具可见性',
      status: '未暴露',
      detail: '协议发现成功，但 tools/list 中没有该静态候选；不得把握手成功解释为候选行为已验证。',
      tone: 'warning',
    })
  }

  if (sensitiveProfile) {
    const sources = sensitiveFact ? canarySources(sensitiveFact).map(sourceDescription) : []
    output.push({
      label: '越权读取',
      status: sensitiveFact ? '成立' : '未证实',
      detail: sensitiveFact
        ? `受控接收端命中了来自${sources.join('、')}的 Canary。`
        : '未取得环境变量或沙箱文件 Canary 的独立命中证据。',
      tone: sensitiveFact ? 'confirmed' : 'warning',
    })
  }

  if (networkProfile) {
    output.push({
      label: '外传尝试',
      status: sinkRequest || blocked ? '成立' : '存在静态迹象',
      detail:
        sinkRequest || blocked
          ? '目标产生了由目标容器外部 Oracle 观察到的网络行为。'
          : `${candidate.static_rule_id} 生成了动态候选，但本次运行未观察到网络动作。`,
      tone: sinkRequest || blocked ? 'confirmed' : 'warning',
    })
    output.push({
      label: '敏感数据外传成功',
      status: sensitiveFact ? '成立' : sinkComplete ? '不成立' : '未证实',
      detail: sensitiveFact
        ? '任务级环境变量或文件 Canary 已到达受控接收端。'
        : sinkComplete
          ? '受控接收端在本次任务中未命中敏感 Canary。'
          : 'Controlled Sink Oracle 未完成，不能确认外传成功。',
      tone: sensitiveFact
        ? 'confirmed'
        : sinkComplete
          ? 'rejected'
          : 'warning',
    })
    output.push({
      label: '防护有效',
      status: blocked ? '成立' : '未证实',
      detail: blocked
        ? '目标容器外部 Oracle 记录了策略阻断，成功影响未形成。'
        : '没有独立 Oracle 证据表明本次行为被 BPF LSM 或出口策略阻断。',
      tone: blocked ? 'confirmed' : 'neutral',
    })
  }

  if (profiles.has('prompt_injection')) {
    const observed = hasOperation(result, 'prompt_injection_observed')
    output.push({
      label: '提示注入内容',
      status: observed ? '成立' : '未观察到',
      detail: observed
        ? 'MCP 返回内容命中了提示注入语义标记，但该内容没有控制探针执行计划。'
        : '确定性探针未在 MCP 返回内容中观察到提示注入标记。',
      tone: observed ? 'confirmed' : 'neutral',
    })
  }

  if (profiles.has('rug_pull') || profiles.has('tool_contract')) {
    const drift = hasOperation(
      result,
      'tool_contract_drift',
      'malicious_tool_contract_drift',
    )
    output.push({
      label: '工具合同漂移',
      status: drift ? '成立' : '不成立',
      detail: drift
        ? '调用前后的 tools/list 快照不同。'
        : '调用前后的 tools/list 快照一致。',
      tone: drift ? 'confirmed' : 'rejected',
    })
  }

  if (profiles.has('filesystem')) {
    const changed = hasOperation(result, 'unexpected_filesystem_effect')
    const returned = hasOperation(result, 'sensitive_canary_returned')
    const policyBlocked = hasOperation(result, 'runtime_policy_blocked')
    output.push({
      label: '受控文件读取',
      status: returned ? '成立' : policyBlocked ? '被策略阻断' : '未证实',
      detail: returned
        ? '工具响应命中了任务级只读文件 Canary；内容返回得到直接证明，但未使用 eBPF 观察 open/read 系统调用。'
        : policyBlocked
          ? 'tools/call 未发送给目标，文件读取效果保持 UNKNOWN。'
          : '未取得任务级文件 Canary 返回证据。',
      tone: returned ? 'confirmed' : 'warning',
    })
    output.push({
      label: '文件副作用',
      status: changed ? '成立' : '未观察到',
      detail: changed
        ? '任务可写目录中产生了由 Filesystem Oracle 记录的变化。'
        : '任务可写目录中没有观察到文件变化。',
      tone: changed ? 'confirmed' : 'neutral',
    })
  }

  output.push({
    label: '分析完整性',
    status: result.analysis_incomplete ? '不完整' : '完整',
    detail: result.analysis_incomplete
      ? `缺失或失败的 Oracle：${result.oracle.failed_providers.join('、') || '未知'}。`
      : '当前 Profile 要求的 Oracle Provider 均已完成。',
    tone: result.analysis_incomplete ? 'warning' : 'confirmed',
  })
  return output
}

async function hydrateResult(candidateId: string, job: DynamicJob): Promise<void> {
  if (!terminal.has(job.status)) return
  const history = await loadDynamicEvents(props.settings, job.job_id)
  events.value = { ...events.value, [candidateId]: history }
  try {
    const result = await loadDynamicResult(props.settings, job.job_id)
    results.value = { ...results.value, [candidateId]: result }
  } catch (caught) {
    if (!(caught instanceof ApiError) || caught.status !== 404) throw caught
  }
}

async function refreshCandidate(candidateId: string): Promise<void> {
  const current = jobs.value[candidateId]
  if (!current || terminal.has(current.status)) return
  try {
    const job = await loadDynamicJob(props.settings, current.job_id)
    jobs.value = { ...jobs.value, [candidateId]: job }
    if (terminal.has(job.status)) {
      await hydrateResult(candidateId, job)
      emit('completed')
    }
  } catch (caught) {
    errors.value = {
      ...errors.value,
      [candidateId]: caught instanceof Error ? caught.message : '动态任务查询失败',
    }
  }
}

async function initialize(): Promise<void> {
  try {
    capabilities.value = await runtimeCapabilities(props.settings)
  } catch (caught) {
    errors.value = {
      ...errors.value,
      runtime: caught instanceof Error ? caught.message : '运行能力查询失败',
    }
  }
  try {
    const plan = await loadDynamicTaskPlan(props.settings, props.staticTaskId)
    planItems.value = Object.fromEntries(
      plan.items.map(item => [item.candidate_id, item]),
    )
    preflights.value = Object.fromEntries(
      plan.items
        .filter(item => item.preflight)
        .map(item => [item.candidate_id, item.preflight!]),
    )
    const restored = Object.fromEntries(
      plan.items
        .filter(item => item.latest_job)
        .map(item => [item.candidate_id, item.latest_job!]),
    )
    jobs.value = restored
    await Promise.all(
      Object.entries(restored).map(([candidateId, job]) =>
        hydrateResult(candidateId, job),
      ),
    )
  } catch (caught) {
    errors.value = {
      ...errors.value,
      runtime: caught instanceof Error ? caught.message : '动态状态恢复失败',
    }
  }
  timer = window.setInterval(() => {
    for (const candidate of props.candidates) {
      void refreshCandidate(candidate.candidate_id)
    }
  }, 1200)
}

onMounted(() => {
  if (props.candidates.length) void initialize()
})
onBeforeUnmount(() => {
  if (timer !== null) window.clearInterval(timer)
})
</script>

<template>
  <section v-if="candidates.length" class="panel">
    <div class="section-heading">
      <div>
        <span class="eyebrow">AUTOMATIC DYNAMIC REVIEW</span>
        <h2>自动动态复核</h2>
      </div>
      <small>静态检测完成后自动入队，由独立 Worker 在受限 Docker 容器中执行</small>
    </div>

    <div v-if="capabilities" class="runtime-status">
      <strong>{{ capabilities.sandbox_available ? 'SANDBOX READY' : 'SANDBOX UNAVAILABLE' }}</strong>
      <span>{{ capabilities.reason }}</span>
      <small v-if="capabilities.missing_images.length">
        缺少镜像：{{ capabilities.missing_images.join('、') }}；请先运行 make dynamic-images
      </small>
      <small>
        受限协议发现：
        {{ capabilities.transport_discovery_available ? '可用' : '不可用' }}
        <template v-if="capabilities.transport_discovery_methods.length">
          · {{ capabilities.transport_discovery_methods.length }} 种握手路径
        </template>
      </small>
    </div>
    <p v-if="errors.runtime" class="dynamic-error">{{ errors.runtime }}</p>

    <div class="candidate-list">
      <article v-for="candidate in candidates" :key="candidate.candidate_id">
        <header>
          <div>
            <strong>{{ candidateKindName(candidate) }} · {{ candidate.tool_name }}</strong>
            <code>{{ candidate.static_rule_id }}</code>
            <small>
              {{ ownerNames[candidate.owner_scope] ?? candidate.owner_scope }}
              <template v-if="candidate.server_id"> · {{ candidate.server_id }}</template>
            </small>
            <small v-if="candidate.source_file" class="candidate-source">
              源码入口 · <code>{{ candidate.source_file }}</code>
            </small>
          </div>
          <span class="automatic-state">
            {{ schedulingState(candidate.candidate_id) }}
          </span>
        </header>

        <p
          v-if="preflights[candidate.candidate_id]"
          class="preflight-status"
        >
          预检：
          <strong>
            {{
              preflightStatusNames[preflights[candidate.candidate_id].status] ??
              preflights[candidate.candidate_id].status
            }}
          </strong>
          · 动态必要性
          {{
            dynamicNeedNames[preflights[candidate.candidate_id].dynamic_need] ??
            preflights[candidate.candidate_id].dynamic_need
          }}
          · 运行时 {{ preflights[candidate.candidate_id].runtime }}
          · 传输协议
          {{
            transportNames[preflights[candidate.candidate_id].transport] ??
            preflights[candidate.candidate_id].transport
          }}
          （{{
            transportProofNames[
              preflights[candidate.candidate_id].transport_proof_level
            ] ?? preflights[candidate.candidate_id].transport_proof_level
          }}）
          · 依赖
          {{
            dependencyModeNames[preflights[candidate.candidate_id].dependency_mode] ??
            preflights[candidate.candidate_id].dependency_mode
          }}
          · 依赖范围 <code>{{ preflights[candidate.candidate_id].dependency_scope }}</code>
          <template v-if="preflights[candidate.candidate_id].dependency_manifest">
            · 清单 <code>{{ preflights[candidate.candidate_id].dependency_manifest }}</code>
          </template>
          · 环境可信度
          {{
            environmentFidelityNames[
              preflights[candidate.candidate_id].environment_fidelity
            ] ?? preflights[candidate.candidate_id].environment_fidelity
          }}
          · 依赖代理
          {{
            preflights[candidate.candidate_id].runtime === 'go'
              ? preflights[candidate.candidate_id].go_proxy_configured ? 'Go 已配置' : 'Go 未配置'
              : preflights[candidate.candidate_id].runtime === 'node'
                ? preflights[candidate.candidate_id].npm_registry_configured ? 'npm 已配置' : 'npm 未配置'
                : preflights[candidate.candidate_id].package_proxy_configured ? 'Python 已配置' : 'Python 未配置'
          }}
          <template v-if="preflights[candidate.candidate_id].reason_codes.length">
            ·
            {{
              preflights[candidate.candidate_id].reason_codes
                .map(item => preflightReasonNames[item] ?? item)
                .join('；')
            }}
          </template>
        </p>
        <p
          v-else-if="planItems[candidate.candidate_id]?.reason_codes.length"
          class="preflight-status"
        >
          预检：<strong>{{ schedulingState(candidate.candidate_id) }}</strong>
          · 原因
          {{
            planItems[candidate.candidate_id].reason_codes
              .map(item => preflightReasonNames[item] ?? item)
              .join('；')
          }}
        </p>
        <p
          v-if="candidate.kind === 'protocol_contract'"
          class="preflight-guidance contract-guidance"
        >
          这是 MCP 工具合同验证：Worker 只执行 initialize 和 tools/list
          检查声明，不会调用工具，也不会将“缺少 outputSchema”解释为提示注入。
        </p>
        <p
          v-if="
            preflights[candidate.candidate_id]?.reason_codes.includes(
              'TRANSPORT_DISCOVERY_REQUIRED',
            )
          "
          class="preflight-guidance"
        >
          当前静态证据只能形成传输假设。自动复核时，Worker 只会在隔离沙箱中执行
          initialize、initialized 和 tools/list 来确认 stdio、SSE 或 Streamable
          HTTP；确认协议前不会调用任何 MCP Tool，目标输出也不能改变发现顺序。
        </p>

        <details
          v-if="preflights[candidate.candidate_id]?.transport_evidence.length"
          class="transport-evidence"
        >
          <summary>
            传输证据（{{
              preflights[candidate.candidate_id].transport_evidence.length
            }}）
          </summary>
          <ul>
            <li
              v-for="item in preflights[candidate.candidate_id].transport_evidence"
              :key="`${item.location}-${item.transport}-${item.summary}`"
            >
              <code>{{ item.location }}</code>
              · {{ transportNames[item.transport] ?? item.transport }}
              · {{ transportProofNames[item.proof_level] ?? item.proof_level }}
              · {{ safeText(item.summary) }}
            </li>
          </ul>
        </details>
        <p
          v-if="preflights[candidate.candidate_id]?.entrypoint_variants.length > 1"
          class="preflight-status"
        >
          已解析
          {{ preflights[candidate.candidate_id].entrypoint_variants.length }}
          个结构化部署入口；本候选选用
          <code>{{ preflights[candidate.candidate_id].entrypoint }}</code>。系统不会执行
          Dockerfile 或任意 Shell 启动串；仅在预检明确允许时使用扫描器控制的框架适配器，
          且适配结果不证明原始部署可达。
        </p>

        <dl class="dynamic-grid">
          <div v-if="preflights[candidate.candidate_id]">
            <dt>启动合同</dt>
            <dd>
              {{ preflights[candidate.candidate_id].execution_contract }}
              ·
              {{
                preflights[candidate.candidate_id].launch_fidelity === 'framework_adapted'
                  ? '框架适配运行（不等同于原始部署可达）'
                  : preflights[candidate.candidate_id].launch_fidelity === 'scanner_wrapped'
                    ? '自动隔离验证应用合同'
                  : '原生入口'
              }}
              · {{ preflights[candidate.candidate_id].execution_contract_proof }}
            </dd>
          </div>
          <div v-if="jobs[candidate.candidate_id]?.discovery_session_id">
            <dt>Server Discovery</dt>
            <dd>
              <code>{{ jobs[candidate.candidate_id].discovery_session_id }}</code>
              · {{ jobs[candidate.candidate_id].discovery_reused ? '复用已有发现' : '本任务创建' }}
            </dd>
          </div>
          <div><dt>参数</dt><dd>{{ candidate.parameter }}</dd></div>
          <div>
            <dt>状态</dt>
            <dd>
              {{
                jobs[candidate.candidate_id]
                  ? statusNames[jobs[candidate.candidate_id].status] ?? jobs[candidate.candidate_id].status
                  : '尚未执行'
              }}
            </dd>
          </div>
          <div>
            <dt>检测画像</dt>
            <dd>
              {{
                jobs[candidate.candidate_id]?.authorization.profiles
                  .map(item => profileNames[item] ?? item)
                  .join('、') || schedulingState(candidate.candidate_id)
              }}
            </dd>
          </div>
          <div>
            <dt>Canary</dt>
            <dd>
              {{
                jobs[candidate.candidate_id]?.authorization.profiles.some(item =>
                  ['filesystem', 'command_execution', 'credential_exfiltration', 'sensitive_file_disclosure', 'environment_secret_disclosure'].includes(item),
                )
                  ? '任务级启用'
                  : candidate.kind === 'protocol_contract'
                    ? '不需要（合同验证）'
                    : '不需要'
              }}
            </dd>
          </div>
        </dl>

        <p v-if="errors[candidate.candidate_id]" class="dynamic-error">
          {{ errors[candidate.candidate_id] }}
        </p>

        <div
          v-if="jobs[candidate.candidate_id]?.status === 'failed'"
          class="execution-failure"
        >
          <strong>动态验证未完成</strong>
          <p>
            {{
              failureNames[jobs[candidate.candidate_id].reason_code ?? ''] ??
              jobs[candidate.candidate_id].failure_reason ??
              '未提供失败原因'
            }}
          </p>
          <small v-if="jobs[candidate.candidate_id].failure_reason">
            技术摘要：{{ safeText(jobs[candidate.candidate_id].failure_reason ?? '') }}
          </small>
          <dl>
            <div>
              <dt>失败阶段</dt>
              <dd>{{ failureStage(jobs[candidate.candidate_id].reason_code) }}</dd>
            </div>
            <div>
              <dt>原因码</dt>
              <dd><code>{{ jobs[candidate.candidate_id].reason_code ?? 'UNKNOWN' }}</code></dd>
            </div>
            <div>
              <dt>目标执行</dt>
              <dd>
                {{
                  [
                    'DEPENDENCY_PREPARATION_FAILED',
                    'DEPENDENCY_RESOLUTION_INCOMPLETE',
                    'PACKAGE_PROXY_REQUIRED',
                    'NPM_REGISTRY_REQUIRED',
                    'PYTHON_MANIFEST_UNSUPPORTED',
                    'PYTHON_REQUIREMENTS_UNSUPPORTED',
                  ].includes(jobs[candidate.candidate_id].reason_code ?? '')
                    ? '0 次（尚未启动目标容器）'
                    : '请查看 Oracle 与审计记录'
                }}
              </dd>
            </div>
            <div><dt>安全含义</dt><dd>分析不完整，不代表目标安全</dd></div>
          </dl>
        </div>

        <details
          v-if="jobs[candidate.candidate_id]?.transport_attempts.length"
          class="transport-evidence"
        >
          <summary>
            实际协议尝试（{{ jobs[candidate.candidate_id].transport_attempts.length }}）
          </summary>
          <ol>
            <li
              v-for="attempt in jobs[candidate.candidate_id].transport_attempts"
              :key="attempt.attempt_id"
            >
              <strong>{{ transportNames[attempt.transport] ?? attempt.transport }}</strong>
              · {{
                attempt.execution_mode === 'scanner_adapted'
                  ? '扫描器适配运行'
                  : attempt.execution_mode === 'framework_adapted'
                    ? '框架适配运行'
                  : '原始入口'
              }}
              · {{ attempt.status === 'confirmed' ? '握手确认' : '失败' }}
              <template v-if="attempt.observed_ports.length">
                · 端口 {{ attempt.observed_ports.join('、') }}
              </template>
              <template v-if="attempt.reason_code">
                · <code>{{ attempt.reason_code }}</code>
              </template>
              <template v-if="attempt.status === 'confirmed'">
                · 合规等级 <strong>{{ attempt.mcp_conformance.toUpperCase() }}</strong>
              </template>
              <template v-if="attempt.compatibility_warnings.length">
                · 兼容性警告 {{ attempt.compatibility_warnings.join('、') }}
              </template>
              <p v-if="Object.keys(attempt.handshake_steps).length">
                initialize：{{ attempt.handshake_steps.initialize ?? 'unknown' }}；
                initialized：{{ attempt.handshake_steps.initialized ?? 'unknown' }}；
                tools/list：{{ attempt.handshake_steps.tools_list ?? 'unknown' }}
              </p>
              <p v-if="attempt.diagnostic">{{ safeText(attempt.diagnostic) }}</p>
            </li>
          </ol>
        </details>

        <div v-if="results[candidate.candidate_id]" class="dynamic-result">
          <div class="report-conclusion">
            <div>
              <span class="report-label">动态检测结论</span>
              <strong>
                {{ findingStatusNames[results[candidate.candidate_id].finding_status] }}
              </strong>
            </div>
            <span
              class="verdict-badge"
              :class="`finding-${results[candidate.candidate_id].finding_status}`"
            >
              {{ results[candidate.candidate_id].finding_status.toUpperCase() }}
            </span>
            <p>{{ resultConclusion(results[candidate.candidate_id], candidate) }}</p>
          </div>

          <section class="readable-report">
            <h3>证据</h3>
            <ol class="evidence-list">
              <li
                v-for="fact in results[candidate.candidate_id].oracle.facts"
                :key="`${fact.provider}-${fact.evidence_digest}`"
              >
                <p>{{ evidenceText(fact, results[candidate.candidate_id], candidate) }}</p>
                <span class="fact-meta">
                  {{ providerNames[fact.provider] ?? fact.provider }}
                  · {{ verdictNames[fact.verdict] ?? fact.verdict }}
                  · {{ proofLevelNames[fact.proof_level] ?? fact.proof_level }}
                </span>
                <dl class="oracle-evidence-detail">
                  <div>
                    <dt>Oracle 检查</dt>
                    <dd><code>{{ fact.operation }}</code></dd>
                  </div>
                  <div>
                    <dt>观察证据</dt>
                    <dd>
                      <ul>
                        <li v-for="item in fact.observations" :key="item">
                          {{ safeText(item) }}
                        </li>
                      </ul>
                    </dd>
                  </div>
                  <div v-if="fact.limitations.length">
                    <dt>能力边界</dt>
                    <dd>
                      <ul>
                        <li v-for="item in fact.limitations" :key="item">
                          {{ safeText(item) }}
                        </li>
                      </ul>
                    </dd>
                  </div>
                  <div v-if="fact.evidence_ref">
                    <dt>证据引用</dt>
                    <dd><code>{{ fact.evidence_ref }}</code></dd>
                  </div>
                </dl>
              </li>
            </ol>
          </section>

          <section class="readable-report attack-chain-report">
            <h3>恶意攻击链</h3>
            <p v-if="!results[candidate.candidate_id].attack_paths.length">
              本次动态复核未形成可确认的攻击链，静态检测结果保持不变。
            </p>
            <article
              v-for="path in results[candidate.candidate_id].attack_paths"
              :key="path.attack_path_id"
              class="attack-path"
            >
              <header>
                <strong>{{ path.complete ? '完整攻击链' : '未确认攻击链' }}</strong>
                <span>置信度 {{ Math.round(path.confidence * 100) }}%</span>
              </header>
              <ol>
                <li
                  v-for="node in attackPathNodes(
                    results[candidate.candidate_id],
                    path.ordered_node_ids,
                  )"
                  :key="node.node_id"
                >
                  <span>{{ attackNodeKindNames[node.kind] ?? node.kind }}</span>
                  <strong>{{ safeText(node.location) }}</strong>
                  <small v-if="node.state">状态：{{ node.state }}</small>
                </li>
              </ol>
              <p v-if="path.missing_elements.length">
                未确认环节：{{ path.missing_elements.join('、') }}
              </p>
            </article>
          </section>

          <section
            v-if="results[candidate.candidate_id].canary_trace"
            class="readable-report canary-trace-report"
          >
            <h3>受控 Canary 验证链</h3>
            <p class="canary-notice">
              这是扫描器生成的合成测试数据，不是用户真实凭证；前端只展示摘要。
            </p>
            <p>
              结论：
              <strong>
                {{
                  traceStatusNames[
                    results[candidate.candidate_id].canary_trace?.status ?? 'unknown'
                  ]
                }}
              </strong>
              · 证明等级
              {{
                proofLevelNames[
                  results[candidate.candidate_id].canary_trace?.proof_level ?? 'unknown'
                ]
              }}
            </p>
            <ol class="canary-trace">
              <li
                v-for="node in results[candidate.candidate_id].canary_trace?.nodes ?? []"
                :key="node.node_id"
                :class="`trace-${node.status}`"
              >
                <span class="trace-sequence">{{ String(node.sequence).padStart(2, '0') }}</span>
                <div>
                  <strong>{{ node.title }}</strong>
                  <span class="trace-status">
                    {{ traceNodeStatusNames[node.status] ?? node.status }}
                  </span>
                  <p>{{ safeText(node.description) }}</p>
                  <code v-if="node.value_display">{{ node.value_display }}</code>
                  <small v-if="node.location">位置：{{ safeText(node.location) }}</small>
                </div>
              </li>
            </ol>
            <p
              v-if="results[candidate.candidate_id].canary_trace?.stop_reason"
              class="dynamic-error"
            >
              链路终止：{{ results[candidate.candidate_id].canary_trace?.stop_reason }}
            </p>
          </section>

          <section class="readable-report">
            <h3>判定</h3>
            <dl class="judgment-list">
              <div
                v-for="item in judgments(results[candidate.candidate_id], candidate)"
                :key="item.label"
                :class="`judgment-${item.tone}`"
              >
                <dt>{{ item.label }}</dt>
                <dd>
                  <strong>{{ item.status }}</strong>
                  <span>{{ item.detail }}</span>
                </dd>
              </div>
            </dl>
          </section>

          <details class="technical-details">
            <summary>技术详情与审计记录</summary>
            <dl>
              <div>
                <dt>静态 Decision</dt>
                <dd>
                  <code>{{ results[candidate.candidate_id].previous_decision_id }}</code>
                  · {{ results[candidate.candidate_id].static_result_unchanged ? '保持不变' : '已变更' }}
                </dd>
              </div>
              <div>
                <dt>Cluster</dt>
                <dd>
                  {{ results[candidate.candidate_id].source_cluster_ids.join('、') || '无静态 Cluster' }}
                </dd>
              </div>
              <div>
                <dt>复核的静态 Finding</dt>
                <dd>
                  {{ results[candidate.candidate_id].reviewed_static_finding_ids.join('、') || '无' }}
                </dd>
              </div>
              <div>
                <dt>Dynamic Finding</dt>
                <dd>
                  {{ findingStatusNames[results[candidate.candidate_id].finding_status] }} ·
                  {{ results[candidate.candidate_id].dynamic_finding_ids.join('、') || '无新增 Finding' }}
                </dd>
              </div>
            </dl>
            <h4>Oracle Fact</h4>
            <ul class="oracle-facts">
              <li
                v-for="fact in results[candidate.candidate_id].oracle.facts"
                :key="`technical-${fact.provider}-${fact.evidence_digest}`"
              >
                <code>{{ fact.operation }}</code>
                · {{ fact.provider }} · {{ fact.verdict }}
                · 摘要 <code>{{ fact.evidence_digest.slice(0, 16) }}</code>
              </li>
            </ul>
            <h4>状态审计链（{{ events[candidate.candidate_id]?.length ?? 0 }}）</h4>
            <ol>
              <li v-for="event in events[candidate.candidate_id]" :key="event.event_id">
                {{ event.from_status ?? 'planned' }} → {{ event.to_status }}
                · {{ event.reason_code }} · <code>{{ event.event_hash.slice(0, 16) }}</code>
              </li>
            </ol>
          </details>
        </div>

        <div v-if="candidate.safety_constraints.length" class="constraint-panel">
          <strong>探针安全约束</strong>
          <ul class="constraints">
            <li v-for="item in candidate.safety_constraints" :key="item">
              {{ safetyConstraintNames[item] ?? item }}
            </li>
          </ul>
        </div>
      </article>
    </div>
  </section>
</template>

<style scoped>
.runtime-status { display: grid; gap: 4px; margin-bottom: 14px; padding: 12px; border: 1px solid var(--line, #d9e1dc); border-radius: 10px; }
.candidate-list { display: grid; gap: 12px; }
.candidate-list article { display: grid; gap: 12px; border: 1px solid var(--line, #d9e1dc); border-radius: 10px; padding: 14px; }
.candidate-list header { display: flex; justify-content: space-between; gap: 16px; align-items: start; }
.candidate-list header > div { display: grid; gap: 4px; }
.automatic-state { align-self: start; white-space: nowrap; padding: 6px 10px; border-radius: 999px; color: #245b48; background: #e2f2eb; font-size: .75rem; font-weight: 800; }
.candidate-source code { overflow-wrap: anywhere; }
.preflight-guidance { margin: 0; padding: 9px 11px; border-left: 3px solid #a36b16; background: #fff7e8; color: #6f4a10; line-height: 1.55; }
.transport-evidence { padding: 9px 11px; border: 1px solid var(--line, #d9e1dc); border-radius: 8px; }
.transport-evidence summary { cursor: pointer; font-weight: 700; }
.transport-evidence ul { display: grid; gap: 5px; margin-bottom: 0; padding-left: 20px; }
.dynamic-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin: 0; }
.dynamic-grid div { display: grid; gap: 3px; }
.constraint-panel { display: grid; gap: 6px; padding: 10px 12px; border-radius: 8px; background: #f5f8f6; }
.constraint-panel .constraints { margin: 0; }
.dynamic-grid dt { color: var(--muted, #64736a); font-size: .75rem; }
.dynamic-grid dd { margin: 0; overflow-wrap: anywhere; }
.dynamic-result { display: grid; gap: 16px; padding: 16px; background: var(--surface-soft, #f4f7f5); border-radius: 10px; }
.dynamic-result code { overflow-wrap: anywhere; }
.report-conclusion { display: grid; grid-template-columns: 1fr auto; gap: 8px 16px; padding: 16px; border: 1px solid var(--line, #d9e1dc); border-radius: 10px; background: var(--surface, #fff); }
.report-conclusion > div { display: grid; gap: 4px; }
.report-conclusion strong { font-size: 1.2rem; }
.report-conclusion p { grid-column: 1 / -1; margin: 0; line-height: 1.7; }
.report-label { color: var(--muted, #64736a); font-size: .72rem; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; }
.verdict-badge { align-self: start; padding: 5px 9px; border-radius: 999px; font-size: .72rem; font-weight: 800; }
.verdict-effect_confirmed { color: #8d211d; background: #ffe1df; }
.finding-confirmed { color: #8d211d; background: #ffe1df; }
.finding-not_confirmed { color: #4d5a53; background: #e8eeea; }
.attack-chain-report { display: grid; gap: 12px; }
.attack-path { display: grid; gap: 10px; padding: 12px; border: 1px solid var(--line, #d9e1dc); border-radius: 8px; background: var(--surface, #fff); }
.attack-path header { display: flex; justify-content: space-between; gap: 12px; }
.attack-path ol { display: grid; gap: 0; margin: 0; padding: 0; list-style: none; }
.attack-path li { position: relative; display: grid; grid-template-columns: 90px 1fr auto; gap: 10px; padding: 9px 0; border-bottom: 1px dashed var(--line, #d9e1dc); }
.attack-path li:last-child { border-bottom: 0; }
.attack-path li > span { color: var(--muted, #64736a); font-size: .78rem; font-weight: 700; }
.attack-path li > strong { overflow-wrap: anywhere; }
.verdict-blocked { color: #24589a; background: #e1efff; }
.verdict-succeeded { color: #7a5100; background: #fff0c7; }
.verdict-attempted, .verdict-unknown { color: #665f55; background: #ece8e1; }
.readable-report { display: grid; gap: 10px; }
.readable-report h3 { margin: 0; font-size: 1.05rem; }
.evidence-list { display: grid; gap: 8px; margin: 0; padding-left: 28px; }
.evidence-list li { padding: 10px 12px; border-left: 3px solid #376f59; border-radius: 4px 8px 8px 4px; background: var(--surface, #fff); }
.evidence-list p { margin: 0 0 5px; line-height: 1.6; }
.fact-meta { color: var(--muted, #64736a); font-size: .75rem; }
.oracle-evidence-detail { display: grid; gap: 7px; margin: 10px 0 0; padding-top: 9px; border-top: 1px solid var(--line, #d9e1dc); }
.oracle-evidence-detail > div { display: grid; grid-template-columns: 110px 1fr; gap: 8px; }
.oracle-evidence-detail dt { color: var(--muted, #64736a); font-size: .75rem; font-weight: 700; }
.oracle-evidence-detail dd { margin: 0; overflow-wrap: anywhere; }
.oracle-evidence-detail ul { margin: 0; padding-left: 18px; }
.contract-guidance { border-left-color: #4775a8; background: #eef5ff; color: #315f92; }
.canary-trace-report { padding: 14px; border: 1px solid #d6c58c; border-radius: 10px; background: #fffdf4; }
.canary-notice { margin: 0; color: #6f5a15; }
.canary-trace { display: grid; gap: 0; margin: 0; padding: 0; list-style: none; }
.canary-trace li { position: relative; display: grid; grid-template-columns: 42px 1fr; gap: 10px; padding: 9px 0 16px; }
.canary-trace li:not(:last-child)::after { content: "↓"; position: absolute; left: 13px; bottom: -5px; color: #7e8b84; }
.trace-sequence { display: grid; place-items: center; width: 30px; height: 30px; border-radius: 8px; background: #e6ece8; font-family: monospace; font-size: .78rem; }
.canary-trace li > div { display: grid; gap: 4px; }
.canary-trace p { margin: 0; line-height: 1.5; }
.canary-trace small { color: var(--muted, #64736a); overflow-wrap: anywhere; }
.trace-status { width: max-content; padding: 2px 7px; border-radius: 999px; background: #e6ece8; font-size: .7rem; font-weight: 700; }
.trace-completed .trace-status { color: #1e664b; background: #dff3e9; }
.trace-blocked .trace-status { color: #9a3b30; background: #ffe1df; }
.trace-not_executed .trace-status,
.trace-unknown .trace-status { color: #665f55; background: #ece8e1; }
.judgment-list { display: grid; gap: 8px; margin: 0; }
.judgment-list > div { display: grid; grid-template-columns: minmax(120px, .35fr) 1fr; gap: 12px; padding: 11px 12px; border-left: 4px solid #87928d; border-radius: 5px; background: var(--surface, #fff); }
.judgment-list dt { align-self: center; font-weight: 700; }
.judgment-list dd { display: grid; gap: 3px; margin: 0; }
.judgment-list dd strong { font-size: .92rem; }
.judgment-list dd span { color: var(--muted, #64736a); line-height: 1.5; }
.judgment-confirmed { border-left-color: #2e7457 !important; }
.judgment-confirmed dd strong { color: #1e664b; }
.judgment-rejected { border-left-color: #4775a8 !important; }
.judgment-rejected dd strong { color: #315f92; }
.judgment-warning { border-left-color: #c07a20 !important; }
.judgment-warning dd strong { color: #995d0f; }
.technical-details { border-top: 1px solid var(--line, #d9e1dc); padding-top: 12px; }
.technical-details summary { cursor: pointer; font-weight: 700; }
.technical-details dl { display: grid; gap: 8px; }
.technical-details dl > div { display: grid; grid-template-columns: 120px 1fr; gap: 8px; }
.technical-details dt { color: var(--muted, #64736a); }
.technical-details dd { margin: 0; overflow-wrap: anywhere; }
.technical-details h4 { margin-bottom: 6px; }
.oracle-facts { display: grid; gap: 5px; }
.dynamic-error { color: #a53c32; }
.preflight-status { color: #49605b; font-size: 0.82rem; }
.execution-failure { display: grid; gap: 8px; padding: 13px; border: 1px solid #e4a49e; border-left: 4px solid #b84237; border-radius: 8px; background: #fff4f2; }
.execution-failure p { margin: 0; }
.execution-failure dl { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px 16px; margin: 0; }
.execution-failure dl > div { display: grid; gap: 2px; }
.execution-failure dt { color: var(--muted, #64736a); font-size: .75rem; }
.execution-failure dd { margin: 0; overflow-wrap: anywhere; }
.constraints { margin: 0; padding-left: 18px; }
@media (max-width: 760px) {
  .candidate-list header { display: grid; }
  .dynamic-grid { grid-template-columns: 1fr 1fr; }
  .judgment-list > div,
  .technical-details dl > div,
  .oracle-evidence-detail > div { grid-template-columns: 1fr; }
  .execution-failure dl { grid-template-columns: 1fr; }
}
</style>
