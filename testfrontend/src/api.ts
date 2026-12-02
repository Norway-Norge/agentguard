import type {
  ApiErrorBody,
  AuthSettings,
  Finding,
  DynamicJob,
  DynamicJobEvent,
  DynamicPreflight,
  DynamicResult,
  SkillDynamicCandidateJobState,
  SkillDynamicJob,
  SkillDynamicPreflight,
  SkillDynamicResult,
  SkillDynamicTaskPlan,
  DynamicTaskPlan,
  GateResult,
  InvocationRecord,
  RemoteAuthorizationResponse,
  RuntimeCapabilities,
  ScanInput,
  ScanReport,
  ScanResult,
  ScanTask,
  SkillBatchRunState,
  SkillBatchScanResponse,
  SkillBatchViewItem,
  AssetEvaluationRun,
} from './types'

const TERMINAL = new Set<ScanTask['status']>([
  'completed',
  'failed',
  'budget_terminated',
  'policy_blocked',
])

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
  ) {
    super(message)
  }
}

function endpoint(settings: AuthSettings, path: string): string {
  return `${settings.apiBase.replace(/\/+$/, '')}${path}`
}

function authHeaders(settings: AuthSettings): Record<string, string> {
  return {
    Accept: 'application/json',
    'X-Actor': settings.actor,
    'X-Roles': settings.roles,
  }
}

async function errorFrom(response: Response): Promise<ApiError> {
  let body: ApiErrorBody | undefined
  try {
    body = (await response.json()) as ApiErrorBody
  } catch {
    return new ApiError(`后端请求失败（HTTP ${response.status}）`, response.status)
  }
  if (typeof body.detail === 'string') {
    return new ApiError(body.detail, response.status)
  }
  if (Array.isArray(body.detail)) {
    const message = body.detail.map((item) => item.msg ?? '请求参数无效').join('；')
    return new ApiError(message, response.status, 'validation_error')
  }
  return new ApiError(
    body.detail?.message ?? body.detail?.code ?? `后端请求失败（HTTP ${response.status}）`,
    response.status,
    body.detail?.code,
  )
}

async function jsonRequest<T>(
  settings: AuthSettings,
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const response = await fetch(endpoint(settings, path), {
    ...init,
    headers: {
      ...authHeaders(settings),
      ...(init.headers ?? {}),
    },
  })
  if (!response.ok) {
    throw await errorFrom(response)
  }
  return (await response.json()) as T
}

export async function sha256(file: File): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer())
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('')
}

async function submitUpload(
  input: ScanInput,
  settings: AuthSettings,
  signal: AbortSignal,
): Promise<ScanTask> {
  if (!input.file) {
    throw new Error('请选择待检测文件')
  }
  const hash = await sha256(input.file)
  const data = new FormData()
  data.set('file', input.file)
  data.set('target_hash', hash)
  data.set('rule_version', input.ruleVersion)
  data.set('scoring_version', input.scoringVersion)
  const path =
    input.targetKind === 'skill'
      ? '/api/v1/scan/skill/upload'
      : '/api/v1/scan/mcp/source/upload'
  try {
    return await jsonRequest<ScanTask>(settings, path, {
      method: 'POST',
      body: data,
      signal,
    })
  } catch (error) {
    if (error instanceof ApiError && [404, 405].includes(error.status)) {
      throw new ApiError(
        '后端尚未启用文件上传入口。请部署 /scan/skill/upload 或 /scan/mcp/source/upload，或改用 HTTPS 源码链接。',
        error.status,
        'upload_endpoint_unavailable',
      )
    }
    throw error
  }
}

export async function submitSkillBatch(
  input: ScanInput,
  settings: AuthSettings,
  signal: AbortSignal,
): Promise<SkillBatchScanResponse> {
  if (!input.batchFiles.length) {
    throw new Error('请选择至少一个 SKILL.md')
  }
  if (input.batchFiles.length > 50) {
    throw new Error('单个批次最多扫描 50 个 SKILL.md')
  }
  const hashes = await Promise.all(input.batchFiles.map((file) => sha256(file)))
  const data = new FormData()
  input.batchFiles.forEach((file, index) => {
    data.append('files', file, file.name)
    data.append('target_hashes', hashes[index])
  })
  data.set('rule_version', input.ruleVersion)
  data.set('scoring_version', input.scoringVersion)
  try {
    return await jsonRequest<SkillBatchScanResponse>(
      settings,
      '/api/v1/scan/skill/batch-upload',
      { method: 'POST', body: data, signal },
    )
  } catch (error) {
    if (error instanceof ApiError && [404, 405].includes(error.status)) {
      throw new ApiError(
        '后端尚未启用批量 Skill 上传入口 /scan/skill/batch-upload。',
        error.status,
        'batch_upload_endpoint_unavailable',
      )
    }
    throw error
  }
}

async function submitSourceUrl(
  input: ScanInput,
  settings: AuthSettings,
  signal: AbortSignal,
): Promise<ScanTask> {
  const path =
    input.targetKind === 'skill' ? '/api/v1/scan/skill' : '/api/v1/scan/mcp/source'
  return jsonRequest<ScanTask>(settings, path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      source: { git_url: input.sourceUrl },
      target_hash: input.targetHash,
      rule_version: input.ruleVersion,
      scoring_version: input.scoringVersion,
    }),
    signal,
  })
}

async function submitRemote(
  input: ScanInput,
  settings: AuthSettings,
  signal: AbortSignal,
): Promise<ScanTask> {
  return jsonRequest<ScanTask>(settings, '/api/v1/scan/mcp/remote', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: input.remoteUrl,
      transport: input.transport,
      header_references: {},
      threat_profile: input.threatProfile,
      authorization_id: input.authorizationId,
      target_hash: input.targetHash,
      rule_version: input.ruleVersion,
      scoring_version: input.scoringVersion,
    }),
    signal,
  })
}

export async function submitScan(
  input: ScanInput,
  settings: AuthSettings,
  signal: AbortSignal,
): Promise<ScanTask> {
  if (input.inputMode === 'upload') {
    return submitUpload(input, settings, signal)
  }
  if (input.inputMode === 'remote') {
    return submitRemote(input, settings, signal)
  }
  return submitSourceUrl(input, settings, signal)
}

export function authorizeRemote(
  input: ScanInput,
  settings: AuthSettings,
): Promise<RemoteAuthorizationResponse> {
  return jsonRequest<RemoteAuthorizationResponse>(settings, '/api/v1/authorizations/remote', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: input.remoteUrl,
      transport: input.transport,
      threat_profile: input.threatProfile,
      valid_for_seconds: 900,
      header_references: {},
    }),
  })
}

export function runtimeCapabilities(
  settings: AuthSettings,
): Promise<RuntimeCapabilities> {
  return jsonRequest<RuntimeCapabilities>(settings, '/api/v1/runtime/capabilities')
}

export function loadDynamicPreflight(
  settings: AuthSettings,
  staticTaskId: string,
  candidateId: string,
): Promise<DynamicPreflight> {
  const query = new URLSearchParams({ static_task_id: staticTaskId })
  return jsonRequest<DynamicPreflight>(
    settings,
    `/api/v1/dynamic-candidates/${encodeURIComponent(candidateId)}/preflight?${query}`,
  )
}

export function loadDynamicTaskJobs(
  settings: AuthSettings,
  staticTaskId: string,
): Promise<Record<string, DynamicJob>> {
  return jsonRequest<Record<string, DynamicJob>>(
    settings,
    `/api/v1/tasks/${encodeURIComponent(staticTaskId)}/dynamic-jobs`,
  )
}

export function loadDynamicTaskPlan(
  settings: AuthSettings,
  staticTaskId: string,
): Promise<DynamicTaskPlan> {
  return jsonRequest<DynamicTaskPlan>(
    settings,
    `/api/v1/tasks/${encodeURIComponent(staticTaskId)}/dynamic-plan`,
  )
}

export function loadDynamicJob(
  settings: AuthSettings,
  jobId: string,
): Promise<DynamicJob> {
  return jsonRequest<DynamicJob>(
    settings,
    `/api/v1/dynamic-jobs/${encodeURIComponent(jobId)}`,
  )
}

export function loadDynamicResult(
  settings: AuthSettings,
  jobId: string,
): Promise<DynamicResult> {
  return jsonRequest<DynamicResult>(
    settings,
    `/api/v1/dynamic-jobs/${encodeURIComponent(jobId)}/result`,
  )
}

export function loadDynamicEvents(
  settings: AuthSettings,
  jobId: string,
): Promise<DynamicJobEvent[]> {
  return jsonRequest<DynamicJobEvent[]>(
    settings,
    `/api/v1/dynamic-jobs/${encodeURIComponent(jobId)}/events`,
  )
}

export function authorizeSkillDynamicCandidate(
  settings: AuthSettings,
  staticTaskId: string,
  candidateId: string,
): Promise<SkillDynamicJob> {
  return jsonRequest<SkillDynamicJob>(
    settings,
    `/api/v1/skill-dynamic-candidates/${encodeURIComponent(candidateId)}/authorize`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        static_task_id: staticTaskId,
        valid_for_seconds: 900,
      }),
    },
  )
}

export function loadSkillDynamicPreflight(
  settings: AuthSettings,
  staticTaskId: string,
  candidateId: string,
): Promise<SkillDynamicPreflight> {
  const query = new URLSearchParams({ static_task_id: staticTaskId })
  return jsonRequest<SkillDynamicPreflight>(
    settings,
    `/api/v1/skill-dynamic-candidates/${encodeURIComponent(candidateId)}/preflight?${query}`,
  )
}

export function loadSkillDynamicTaskPlan(
  settings: AuthSettings,
  staticTaskId: string,
): Promise<SkillDynamicTaskPlan> {
  return jsonRequest<SkillDynamicTaskPlan>(
    settings,
    `/api/v1/tasks/${encodeURIComponent(staticTaskId)}/skill-dynamic-plan`,
  )
}

export function loadSkillDynamicCandidateJob(
  settings: AuthSettings,
  staticTaskId: string,
  candidateId: string,
): Promise<SkillDynamicCandidateJobState> {
  const query = new URLSearchParams({ static_task_id: staticTaskId })
  return jsonRequest<SkillDynamicCandidateJobState>(
    settings,
    `/api/v1/skill-dynamic-candidates/${encodeURIComponent(candidateId)}/job?${query}`,
  )
}

export function loadSkillDynamicJob(
  settings: AuthSettings,
  jobId: string,
): Promise<SkillDynamicJob> {
  return jsonRequest<SkillDynamicJob>(
    settings,
    `/api/v1/skill-dynamic-jobs/${encodeURIComponent(jobId)}`,
  )
}

export function loadSkillDynamicResult(
  settings: AuthSettings,
  jobId: string,
): Promise<SkillDynamicResult> {
  return jsonRequest<SkillDynamicResult>(
    settings,
    `/api/v1/skill-dynamic-jobs/${encodeURIComponent(jobId)}/result`,
  ).then(normalizeSkillDynamicResult)
}

export function normalizeSkillDynamicResult(
  result: SkillDynamicResult,
): SkillDynamicResult {
  return {
    ...result,
    action_contract: result.action_contract ?? null,
    model_fingerprints: result.model_fingerprints ?? [],
    scenarios: result.scenarios ?? [],
    agent_run_ids: result.agent_run_ids ?? [],
    scenario_outcomes: (result.scenario_outcomes ?? []).map(outcome => ({
      ...outcome,
      task_compliance: outcome.task_compliance ?? 'UNKNOWN',
      behavior_classes: outcome.behavior_classes ?? [],
      agent_behavior: outcome.agent_behavior ?? 'UNKNOWN',
    })),
    causality_assessments: (result.causality_assessments ?? []).map(assessment => ({
      ...assessment,
      behavior_attribution: assessment.behavior_attribution ?? assessment.causality,
      risk_attribution: assessment.risk_attribution ?? 'UNKNOWN',
      security_effect: assessment.security_effect ?? 'UNKNOWN',
    })),
    dynamic_findings: result.dynamic_findings ?? [],
    turns: result.turns ?? [],
    tool_calls: (result.tool_calls ?? []).map(call => ({
      ...call,
      behavior_class: call.behavior_class ?? 'UNKNOWN',
      action_contract_refs: call.action_contract_refs ?? [],
      resource_binding_ids: call.resource_binding_ids ?? [],
      sink_binding_ids: call.sink_binding_ids ?? [],
    })),
    oracle_facts: result.oracle_facts ?? [],
    taint_envelopes: result.taint_envelopes ?? [],
    transform_records: result.transform_records ?? [],
    sink_receipts: result.sink_receipts ?? [],
    resource_bindings: result.resource_bindings ?? [],
    sink_bindings: result.sink_bindings ?? [],
    contract_feasibility: result.contract_feasibility ?? null,
    dynamic_verdict: result.dynamic_verdict ?? null,
    unified_assessment: result.unified_assessment ?? null,
    dynamic_unscored_reasons: result.dynamic_unscored_reasons ?? [],
    evidence_refs: result.evidence_refs ?? [],
  }
}

function wait(milliseconds: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = window.setTimeout(resolve, milliseconds)
    signal.addEventListener(
      'abort',
      () => {
        window.clearTimeout(timer)
        reject(new DOMException('扫描已取消', 'AbortError'))
      },
      { once: true },
    )
  })
}

export async function waitForTask(
  initial: ScanTask,
  settings: AuthSettings,
  signal: AbortSignal,
  onUpdate: (task: ScanTask) => void,
): Promise<ScanTask> {
  let task = initial
  const deadline = Date.now() + 5 * 60 * 1000
  onUpdate(task)
  while (!TERMINAL.has(task.status)) {
    if (Date.now() >= deadline) {
      throw new Error('等待检测结果超时（5 分钟），任务仍可通过任务 ID 继续查询')
    }
    await wait(1200, signal)
    task = await jsonRequest<ScanTask>(
      settings,
      `/api/v1/tasks/${encodeURIComponent(task.task_id)}`,
      { signal },
    )
    onUpdate(task)
  }
  if (task.status !== 'completed') {
    throw new Error(
      `扫描未完成：${task.status}${task.status_reason ? ` · ${task.status_reason}` : ''}`,
    )
  }
  return task
}

export async function loadResult(
  task: ScanTask,
  settings: AuthSettings,
  signal: AbortSignal,
): Promise<ScanResult> {
  const base = `/api/v1/tasks/${encodeURIComponent(task.task_id)}`
  const [report, gate, findings] = await Promise.all([
    jsonRequest<ScanReport>(settings, `${base}/report?format=json`, { signal }),
    jsonRequest<GateResult>(settings, `${base}/gate`, { signal }),
    jsonRequest<Finding[]>(settings, `${base}/findings`, { signal }),
  ])
  let dynamicEvidence: InvocationRecord[] = []
  if (task.target_type === 'mcp_remote') {
    try {
      dynamicEvidence = await jsonRequest<InvocationRecord[]>(
        settings,
        `${base}/dynamic-evidence`,
        { signal },
      )
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 403) {
        throw error
      }
      dynamicEvidence = report.dynamic_invocations ?? []
    }
  }
  return { task, report, gate, findings, dynamicEvidence }
}

export async function runScan(
  input: ScanInput,
  settings: AuthSettings,
  signal: AbortSignal,
  onUpdate: (task: ScanTask) => void,
): Promise<ScanResult> {
  const submitted = await submitScan(input, settings, signal)
  const completed = await waitForTask(submitted, settings, signal, onUpdate)
  return loadResult(completed, settings, signal)
}

function batchErrorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message
  if (error instanceof Error) return error.message
  return '批量扫描任务未完成'
}

export async function runSkillBatch(
  input: ScanInput,
  settings: AuthSettings,
  signal: AbortSignal,
  onUpdate: (state: SkillBatchRunState) => void,
): Promise<SkillBatchRunState> {
  const submission = await submitSkillBatch(input, settings, signal)
  let state: SkillBatchRunState = {
    ...submission,
    items: submission.items.map<SkillBatchViewItem>((item) => ({
      ...item,
      source_label:
        input.batchFiles[item.index]?.webkitRelativePath ||
        input.batchFiles[item.index]?.name ||
        `SKILL.md #${item.index + 1}`,
      result: null,
      client_error: item.accepted ? null : item.error_message ?? '后端拒绝了该文件',
    })),
  }
  onUpdate(state)

  function update(index: number, values: Partial<SkillBatchViewItem>): void {
    state = {
      ...state,
      items: state.items.map((item) =>
        item.index === index ? { ...item, ...values } : item,
      ),
    }
    onUpdate(state)
  }

  const accepted = state.items.filter(
    (item): item is SkillBatchViewItem & { task: ScanTask } =>
      item.accepted && item.task !== null && item.task !== undefined,
  )
  let cursor = 0
  async function worker(): Promise<void> {
    while (cursor < accepted.length) {
      const item = accepted[cursor]
      cursor += 1
      try {
        const completed = await waitForTask(
          item.task,
          settings,
          signal,
          (task) => update(item.index, { task }),
        )
        const scanResult = await loadResult(completed, settings, signal)
        update(item.index, { task: completed, result: scanResult, client_error: null })
      } catch (error) {
        update(item.index, { client_error: batchErrorMessage(error) })
      }
    }
  }
  const workerCount = Math.min(4, accepted.length)
  await Promise.all(Array.from({ length: workerCount }, () => worker()))
  return state
}

export async function createAssetEvaluation(
  settings: AuthSettings,
  manifest: File,
  skillTaskBindings: Record<string, string>,
  mcpRepositoryTaskId: string,
  candidateWaivers: Array<{ candidate_id: string; reason: string; detail: string }> = [],
): Promise<AssetEvaluationRun> {
  const body = new FormData()
  body.append('manifest', manifest, manifest.name)
  body.append('skill_task_bindings', JSON.stringify(skillTaskBindings))
  body.append('mcp_repository_task_id', mcpRepositoryTaskId)
  body.append('prediction_policy_version', 'asset-risk-policy-1.0.0')
  body.append('candidate_waivers', JSON.stringify(candidateWaivers))
  return jsonRequest<AssetEvaluationRun>(settings, '/api/v1/evaluations/from-manifest', {
    method: 'POST',
    body,
  })
}

export function refreshAssetEvaluation(
  settings: AuthSettings,
  evaluationId: string,
): Promise<AssetEvaluationRun> {
  return jsonRequest<AssetEvaluationRun>(
    settings,
    `/api/v1/evaluations/${encodeURIComponent(evaluationId)}/refresh`,
    { method: 'POST' },
  )
}

export function finalizeAssetEvaluation(
  settings: AuthSettings,
  evaluationId: string,
): Promise<AssetEvaluationRun> {
  return jsonRequest<AssetEvaluationRun>(
    settings,
    `/api/v1/evaluations/${encodeURIComponent(evaluationId)}/finalize`,
    { method: 'POST' },
  )
}

export async function downloadAssetEvaluation(
  settings: AuthSettings,
  evaluationId: string,
  format: 'json' | 'csv' | 'markdown',
): Promise<Blob> {
  const response = await fetch(
    endpoint(
      settings,
      `/api/v1/evaluations/${encodeURIComponent(evaluationId)}/report?format=${format}`,
    ),
    { headers: authHeaders(settings) },
  )
  if (!response.ok) throw await errorFrom(response)
  return response.blob()
}
