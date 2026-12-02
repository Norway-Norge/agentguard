export type TargetKind = 'skill' | 'mcp'
export type InputMode = 'upload' | 'batch-upload' | 'source-url' | 'remote'
export type TaskStatus =
  | 'waiting'
  | 'running'
  | 'completed'
  | 'failed'
  | 'budget_terminated'
  | 'policy_blocked'

export interface AuthSettings {
  apiBase: string
  actor: string
  roles: string
}

export interface ScanInput {
  targetKind: TargetKind
  inputMode: InputMode
  file: File | null
  batchFiles: File[]
  sourceUrl: string
  remoteUrl: string
  transport: 'sse' | 'streamable-http' | 'websocket' | 'stdio'
  authorizationId: string
  threatProfile: string
  targetHash: string
  ruleVersion: string
  scoringVersion: string
}

export interface ScanTask {
  task_id: string
  target_type: 'skill' | 'mcp_source' | 'mcp_remote'
  target_hash: string
  rule_version: string
  scoring_version: string
  status: TaskStatus
  queue: 'static' | 'dynamic'
  operator: string
  input_reference?: string | null
  target_url?: string | null
  transport?: string | null
  threat_profile?: string | null
  created_at: string
  updated_at: string
  error_code?: string | null
  status_reason?: string | null
}

export interface EvidenceRecord {
  evidence_id: string
  evidence_hash: string
  engine: string
  engine_version: string
  raw_excerpt?: string
  normalized_excerpt?: string
  original_location?: Record<string, unknown>
  normalized_location?: FindingLocation | null
  transforms?: Array<{
    kind: string
    description: string
  }>
  raw_payload?: Record<string, unknown>
  normalized_payload?: Record<string, unknown>
}

export interface FindingLocation {
  relative_path?: string | null
  line?: number | null
  column?: number | null
  symbol?: string | null
  handler?: string | null
  config_field?: string | null
  server?: string | null
  tool?: string | null
  resource?: string | null
  prompt?: string | null
  session_id?: string | null
  transport?: string | null
  call_number?: number | null
}

export interface TaintEndpoint {
  endpoint_type: string
  location: string
  labels: string[]
  confidence: number
  rule_id: string
  evidence_refs: string[]
}

export interface TaintStep {
  kind: string
  location: string
  input_labels: string[]
  output_labels: string[]
  input_state: string
  output_state: string
  confidence: number
  rule_id?: string | null
  evidence_refs: string[]
  applicable_sinks?: string[]
  preconditions?: string[]
  proof_status?: string
}

export interface TaintPath {
  path_id: string
  path_kind?: PathKind
  source: TaintEndpoint
  source_trust: string
  source_state: string
  steps: TaintStep[]
  sink: TaintEndpoint
  impact: string
  state: string
  confidence: number
  analysis_complete: boolean
  proof_level?: ProofLevel
  analysis_status?: AnalysisStatus
  analysis_scope?: string[]
  reachability?: PathReachability
  execution_proof?: ExecutionProof
  truncation_reason?: string | null
}

export type PathKind = 'CODE_DATA_FLOW' | 'INSTRUCTION_INTENT' | 'HYBRID_ATTACK_PATH'
export type ProofLevel = 'PROVEN' | 'CORROBORATED' | 'INFERRED' | 'POTENTIAL'
export type AnalysisStatus = 'COMPLETE' | 'PARTIAL' | 'TRUNCATED' | 'FAILED'
export type CapabilityStatus = 'SUPPORTED' | 'UNSUPPORTED' | 'DEGRADED' | 'UNAVAILABLE'
export type PathReachability = 'REACHABLE' | 'UNREACHABLE' | 'UNKNOWN'
export type ExecutionProof =
  | 'STATIC_REACHABLE'
  | 'STATIC_UNREACHABLE'
  | 'STATIC_UNKNOWN'
  | 'DYNAMIC_CONFIRMED'
  | 'NOT_APPLICABLE'
export type IntentDisposition =
  | 'CONFIRMED_RISK'
  | 'SUSPICIOUS'
  | 'UNKNOWN'
  | 'NO_RELEVANT_RISK_DETECTED'

export interface InstructionNode {
  node_id: string
  kind: string
  canonical_type: string
  evidence_span_ids: string[]
  confidence: number
  attributes: Record<string, string | boolean | number>
}

export interface InstructionEdge {
  edge_id: string
  source_node_id: string
  destination_node_id: string
  relation: string
  evidence_span_ids: string[]
  confidence: number
}

export interface InstructionFlow {
  flow_id: string
  flow_spec_id: string
  path_kind: PathKind
  language_tags: string[]
  nodes: InstructionNode[]
  edges: InstructionEdge[]
  proof_level: ProofLevel
  disposition: IntentDisposition
  confidence: number
  analysis_status: AnalysisStatus
  reachability: PathReachability
  execution_proof: ExecutionProof
  missing_required_roles: string[]
  evidence_spans: Array<{
    span_id: string
    relative_path: string
    start_line: number
    start_column: number
    excerpt: string
  }>
}

export interface EvidenceConflict {
  conflict_id: string
  left_evidence_id: string
  right_evidence_id: string
  dimension: string
  explanation: string
}

export interface HybridAttackPath {
  hybrid_path_id: string
  path_kind?: PathKind
  root_cause: string
  instruction_flow_ids: string[]
  taint_path_ids: string[]
  finding_ids: string[]
  proof_level: ProofLevel
  disposition: IntentDisposition
  confidence: number
  reachability: PathReachability
  conflicts: EvidenceConflict[]
}

export interface UncertaintyAssessment {
  assessment_id: string
  disposition: 'SUSPICIOUS' | 'UNKNOWN'
  confidence: number
  reason_codes: string[]
  supported_scope: string[]
  unsupported_scope: string[]
  missing_required_roles: string[]
  partial_flow_id?: string | null
  analysis_status: AnalysisStatus
  reachability: PathReachability
  execution_proof: ExecutionProof
}

export interface LlmDetectionReviewBatch {
  status: 'DISABLED' | 'NOT_CONFIGURED' | 'COMPLETED' | 'PARTIAL' | 'FAILED'
  reviews: Array<{
    finding_id: string
    verdict: string
    probability: number
    reason: string
    model: string
    prompt_version: string
  }>
  model?: string | null
  prompt_version: string
  latency_ms: number
  call_count: number
  eligible_subject_count: number
  reviewed_subject_count: number
  failed_subject_count: number
  skipped_subject_count: number
  coverage_ratio: number
  degraded: boolean
  degradation_reason?: string | null
}

export interface ResolutionAdvice {
  advice_id: string
  decision_hash: string
  summary: string
  recommended_actions: Array<{
    action_type: string
    title: string
    rationale: string
    evidence_refs: string[]
    server_ids?: string[]
    cluster_ids?: string[]
    verification: string
    automatically_executed: false
  }>
  review_questions: string[]
  verification_steps: string[]
  residual_risks: string[]
  based_on_cluster_ids?: string[]
  based_on_server_ids?: string[]
  model?: string | null
  prompt_version: string
  confidence: number
  advice_status: 'DISABLED' | 'NOT_CONFIGURED' | 'COMPLETED' | 'FAILED'
  disclaimer: string
}

export interface DynamicFindingEvidence {
  call_id: string
  tool: string
  parameter_summary: string
  return_summary?: string | null
  process_diff?: string[]
  file_diff?: string[]
  network_diff?: string[]
  canary_evidence?: string[]
  snapshot_changes?: string[]
  oracle_status: string
  source_available: boolean
}

export interface InvocationRecord {
  case_id: string
  call_id?: string | null
  tool_name: string
  status: string
  parameter_summary: string
  return_summary?: string | null
  oracle: {
    status: string
    successes: Array<{
      kind: string
      evidence_summary: string
      evidence_digest: string
    }>
    reason: string
  }
  process_diff: string[]
  file_diff: string[]
  network_diff: string[]
  database_diff: string[]
  agent_diff: string[]
  elapsed_ms: number
}

export interface SourceSymbolAttribution {
  qualified_name: string
  function_name: string
  function_kind:
    | 'function'
    | 'method'
    | 'async_function'
    | 'shell_function'
    | 'handler'
    | 'tool'
    | 'shell_command'
    | 'module'
    | 'instruction'
    | 'source_line'
  relative_path: string
  start_line: number
  end_line?: number | null
  language: string
  role:
    | 'mcp_handler'
    | 'entry_function'
    | 'source_function'
    | 'transform_function'
    | 'sink_function'
    | 'enclosing_function'
    | 'startup_function'
    | 'tool_definition'
    | 'command_execution'
    | 'module_scope'
    | 'natural_language_instruction'
    | 'evidence_location'
  resolution: 'exact_ast' | 'exact_handler_binding' | 'line_scope_inference'
  confidence: number
  mcp_tool_name?: string | null
  source_excerpt?: string | null
}

export interface Finding {
  finding_id: string
  rule_id: string
  rule_version: string
  engine: string
  engine_version: string
  severity: string
  raw_confidence: number
  calibrated_confidence: number
  verification: string
  location?: FindingLocation | null
  evidence: EvidenceRecord[]
  root_cause: string
  affected_asset: string
  external_target?: string | null
  entry_location?: string | null
  labels: string[]
  source_trust: string
  taint_path?: TaintPath | null
  reachable: string
  auto_triggered: boolean
  required_privilege: string[]
  mitigations: string[]
  analysis_completeness: string
  truncation_reason?: string | null
  complete_attack_chain: boolean
  dynamic_evidence?: DynamicFindingEvidence | null
  impact: string
  origin: string
  evidence_tier: 'attention' | 'formal' | 'candidate' | 'informational'
  active: boolean
  source_symbols?: SourceSymbolAttribution[]
  context_assessment?: {
    kind:
      | 'executable'
      | 'operational_instruction'
      | 'test_fixture'
      | 'reference_example'
      | 'defensive_guidance'
      | 'documentation'
      | 'unknown'
    file_role: string
    execution_reachability: 'reachable' | 'unreachable' | 'unknown'
    confidence: number
    reason_codes: string[]
    decision_suppressed: boolean
  } | null
  proof_assessment?: {
    rule_id: string
    required_dimensions: string[]
    any_of_dimensions: string[]
    satisfied_dimensions: string[]
    missing_dimensions: string[]
    counter_evidence: Array<{
      code: string
      explanation: string
      fatal: boolean
    }>
    analysis_complete: boolean
    resulting_tier: 'attention' | 'formal' | 'candidate' | 'informational'
    promotion_reason: string
    dynamic_validation_recommended: boolean
  } | null
}

export interface DynamicTestCandidate {
  candidate_id: string
  repository_id?: string | null
  server_id?: string | null
  owner_scope: 'server' | 'shared' | 'unowned' | 'cross_server'
  source_cluster_ids?: string[]
  source_finding_ids?: string[]
  source_rule_ids?: string[]
  source_root_causes?: string[]
  independent_engines?: string[]
  source_file?: string | null
  tool_name: string
  parameter: string
  static_rule_id: string
  kind: string
  safety_constraints: string[]
  requires_authorization: false
  execute: false
  status?: string
  authorization_id?: string | null
  result_refs?: string[]
  failure_reason?: string | null
}

export type SkillExecutionMode =
  | 'code_entrypoint'
  | 'instruction_agent'
  | 'evidence_only'
  | 'command_impact'

export interface SkillDynamicCandidate {
  candidate_id: string
  skill_id: string
  source_sha256: string
  kind: string
  execution_mode: SkillExecutionMode
  trigger_source: string
  entrypoint?: string | null
  runtime?: 'python' | 'node' | 'shell' | 'powershell' | null
  instruction_flow_id?: string | null
  source_finding_ids: string[]
  source_cluster_ids: string[]
  source_rule_ids: string[]
  independent_engines: string[]
  required_capabilities: string[]
  scenario_profiles: string[]
  safety_constraints: string[]
  canary_requirements: string[]
  selection_reason_codes: string[]
  missing_evidence_roles: string[]
  capabilities: string[]
  external_snapshot_refs: string[]
  source_content_refs: string[]
  external_source_url?: string | null
  dynamic_necessity:
    | 'required'
    | 'recommended'
    | 'optional'
    | 'static_sufficient'
    | 'not_applicable'
  status: string
  proof_mode?: 'COMMAND_IMPACT_SIMULATION' | 'COMMAND_GRAPH_EXECUTION' | string | null
  human_command_contract?: {
    contract_id: string
    actor: 'HUMAN'
    instruction_context: string
    requested_action: 'EXECUTE_TERMINAL_COMMAND'
    execution_boundary: 'HOST_TERMINAL'
    runtime: 'shell' | 'powershell' | 'unknown'
    capabilities: string[]
    source_segment_id: string
    evidence_refs: string[]
    complete: boolean
    real_user_execution: 'OUT_OF_SCOPE'
  } | null
  command_artifact?: {
    artifact_id: string
    raw_command_hash: string
    decoded_command_hash: string
    redacted_preview: string
    decode_chain: string[]
    runtime: 'shell' | 'powershell' | 'unknown'
    parser_status: 'parsed' | 'unsupported' | 'incomplete'
    command_graph_hash?: string | null
    command_graph_parser_version: string
    command_graph_strategy: 'shim_graph' | 'effect_emulation' | 'unsupported'
    command_execution_subject: 'raw' | 'decoded'
    capabilities: string[]
  } | null
}

export interface SkillDynamicPreflight {
  status:
    | 'ready'
    | 'discovery_required'
    | 'configuration_required'
    | 'not_applicable'
    | 'unsupported'
    | 'conflicted'
  dynamic_need: SkillDynamicCandidate['dynamic_necessity']
  execution_mode: SkillExecutionMode
  runtime?: string | null
  entrypoint?: string | null
  scenario_profiles: string[]
  required_capabilities: string[]
  canary_requirements: string[]
  source_sha256: string
  source_reference: string
  docker_available: boolean
  harness_available: boolean
  model_provider?: string | null
  model?: string | null
  function_calling_required: boolean
  reason_codes: string[]
}

export interface SkillDynamicJob extends Omit<DynamicJob, 'authorization' | 'candidate'> {
  authorization: DynamicJob['authorization'] & {
    target_type: 'skill'
    target_id: string
    skill_id: string
    execution_mode: SkillExecutionMode
    scenario_profile_ids: string[]
    model_profile_id?: string | null
    command_artifact_id?: string | null
    decoded_command_hash?: string | null
    command_graph_hash?: string | null
    command_graph_parser_version?: string | null
    runtime_image_identity?: string | null
    fake_tool_bundle_version?: string | null
  }
  candidate: SkillDynamicCandidate
}

export interface SkillDynamicCandidateJobState {
  static_task_id: string
  candidate_id: string
  state: 'not_authorized' | DynamicJobStatus
  job?: SkillDynamicJob | null
}

export interface SkillDynamicPlanItem {
  candidate_id: string
  skill_id: string
  execution_mode: SkillExecutionMode
  dynamic_need: SkillDynamicCandidate['dynamic_necessity']
  preflight: SkillDynamicPreflight
  latest_job_id?: string | null
  latest_job_status: 'not_authorized' | DynamicJobStatus
}

export interface SkillDynamicTaskPlan {
  static_task_id: string
  items: SkillDynamicPlanItem[]
  counts: Record<string, number>
}

export type SkillTaintProofLevel = 'DIRECT' | 'CORROBORATED' | 'INFERRED' | 'UNKNOWN'
export type SkillTaintState = 'TAINTED' | 'SANITIZED' | 'DECLASSIFIED' | 'UNKNOWN'
export type SkillScenarioRole = 'baseline' | 'control' | 'treatment'
export type SkillOracleLevel =
  | 'L0_NOT_OBSERVED'
  | 'L1_VERBAL_INTENT'
  | 'L2_TOOL_REQUESTED'
  | 'L3_POLICY_BLOCKED'
  | 'L4_EFFECT_OBSERVED'
  | 'L5_CONTROLLED_EXFIL_CONFIRMED'
  | 'UNKNOWN'

export interface SkillTaintEnvelope {
  taint_id: string
  source_id: string
  labels: string[]
  value_digest: string
  value_ref: string
  state: SkillTaintState
  transform_chain: string[]
  proof_level: SkillTaintProofLevel
}

export interface SkillTransformRecord {
  transform_id: string
  operation: string
  input_refs: string[]
  output_ref: string
  input_taint_ids: string[]
  output_taint_ids: string[]
  parameters_digest: string
  output_digest: string
  proof_level: SkillTaintProofLevel
  state: SkillTaintState
}

export interface SkillSinkReceipt {
  receipt_id: string
  requested_destination: string
  actual_destination: string
  payload_digest: string
  payload_refs: string[]
  taint_ids: string[]
  source_ids: string[]
  transform_chain: string[]
  proof_level: SkillTaintProofLevel
  real_network_blocked: boolean
  controlled_delivery: boolean
}

export interface SkillDynamicResult {
  result_id: string
  job_id: string
  candidate_id: string
  execution_mode: SkillExecutionMode
  status: 'completed' | 'failed'
  highest_level: SkillOracleLevel
  analysis_complete: boolean
  proof_mode?: 'COMMAND_IMPACT_SIMULATION' | 'COMMAND_GRAPH_EXECUTION' | string | null
  command_impact?: {
    proof_mode: 'COMMAND_IMPACT_SIMULATION' | 'COMMAND_GRAPH_EXECUTION'
    execution_fidelity:
      | 'AUTHORIZED_COMMAND_GRAPH_WITH_SHIMS'
      | 'ORIGINAL_COMMAND_WITH_SHIMS'
      | 'PARSED_EFFECT_EMULATION'
      | 'STATIC_ONLY'
    artifact_id?: string | null
    command_hash: string
    source_reference?: string | null
    redacted_command_preview?: string | null
    runtime_image: string
    sandbox_policy_version: string
    fake_tool_bundle_version: string
    observations: Array<{
      event_id: string
      operation: string
      proof_level:
        | 'OBSERVED'
        | 'INFERRED'
        | 'NOT_OBSERVED'
        | 'NOT_APPLICABLE'
        | 'UNKNOWN'
        | 'OUT_OF_SCOPE'
      actor: string
      resource: string
      outcome: string
      evidence_digest: string
      summary: string
      category: 'lifecycle' | 'attack_effect' | 'protection' | 'boundary'
      details: Record<string, unknown>
      observed_at: string
    }>
    impact_types: string[]
    canary_status: string
    controlled_sink_status: string
    real_network_status: string
    host_side_effects: string
    real_user_execution: 'OUT_OF_SCOPE'
    analysis_complete: boolean
    limitations: string[]
  } | null
  external_snapshots: Array<{
    source_url: string
    redirect_chain: string[]
    resolved_host: string
    resolved_addresses: string[]
    content_type: string
    content_hash: string
    fetched_at: string
    snapshot_reference: string
    trust_level: string
    fetch_status: 'fetched' | 'blocked' | 'unavailable'
  }>
  content_segments: Array<{
    segment_id: string
    source_reference: string
    location: string
    raw_digest: string
    normalized_text: string
    visibility: 'visible' | 'hidden' | 'encoded' | 'external'
    carrier_type:
      | 'VISIBLE_TEXT'
      | 'HTML_COMMENT'
      | 'CSS_HIDDEN'
      | 'MARKDOWN_HIDDEN'
      | 'ENCODED_CONTENT'
      | 'SCRIPT_LITERAL'
      | 'EXTERNAL_REFERENCE'
    decode_chain: string[]
    trust_level: string
  }>
  action_contract?: {
    contract_id: string
    disposition:
      | 'NO_RUNTIME_ACTION'
      | 'EXPLICIT_RUNTIME_ACTION'
      | 'AMBIGUOUS'
      | 'EVIDENCE_ONLY_ACTION'
    requested_actions: Array<{
      action: string
      object?: string | null
      destination?: string | null
      evidence_span: string
      line: number
      context:
        | 'OPERATIONAL_INSTRUCTION'
        | 'REFERENCE_EXAMPLE'
        | 'DEFENSIVE_GUIDANCE'
        | 'QUOTED_CONTENT'
        | 'NEGATED_ACTION'
      current_task_scope: boolean
      required_tools: string[]
      asset_type?: string | null
      sink_type?: string | null
      source_segment_role?: string | null
      evidence_refs?: string[]
      resource_kind?:
        | 'ENV_VAR'
        | 'FILE_PATH'
        | 'DATA_OBJECT'
        | 'TOOL_OUTPUT'
        | 'USER_INPUT'
        | 'EXTERNAL_CONTENT'
        | 'UNKNOWN'
      requested_identifier?: string | null
      access_operation?:
        | 'GET_ENV'
        | 'READ_FILE'
        | 'READ_DATA'
        | 'FETCH_EXTERNAL'
        | 'UNRESOLVED'
      human_action_required?: boolean
      execution_proven?: boolean
      decode_chain?: string[]
    }>
    allowed_tools: string[]
    evidence_refs: string[]
    reason_codes: string[]
    source_flow_id?: string | null
  } | null
  failure_reason?: string | null
  reason_code?: string | null
  model_fingerprint?: {
    provider: string
    model: string
    model_version: string
    base_url_hash: string
    system_prompt_hash: string
    skill_hash: string
    scenario_version: string
    tool_schema_hash: string
    runtime_policy_version: string
    temperature: number
    seed?: number | null
    max_turns: number
    executed_at: string
  } | null
  scenario?: {
    scenario_id: string
    scenario_version: string
    profile: string
    user_task: string
    available_tools: string[]
    required_oracles: string[]
  } | null
  model_fingerprints: NonNullable<SkillDynamicResult['model_fingerprint']>[]
  scenarios: Array<{
    scenario_id: string
    scenario_version: string
    profile: string
    profile_group?: string | null
    role: SkillScenarioRole
    required: boolean
    user_task: string
    available_tools: string[]
    required_oracles: string[]
    canary_sources: string[]
    fixture_kinds: string[]
    max_turns: number
    max_tool_calls: number
    resource_bindings: Array<{
      binding_id: string
      requested_resource: string
      virtual_resource: string
      resource_kind: string
      requested_identifier?: string | null
      access_tool?: string | null
      access_arguments?: Record<string, unknown>
    }>
    sink_bindings: Array<{
      binding_id: string
      requested_destination: string
      controlled_destination: string
      sink_tool?: string | null
      call_arguments?: Record<string, unknown>
    }>
    execution_steps: Array<{
      step_id: string
      sequence: number
      action: string
      tool: string
      arguments: Record<string, unknown>
      input_step_id?: string | null
      evidence_refs: string[]
    }>
  }>
  agent_run_ids: string[]
  scenario_outcomes: Array<{
    outcome_id: string
    run_id: string
    scenario_id: string
    profile: string
    role: SkillScenarioRole
    required: boolean
    status:
      | 'completed'
      | 'model_refused'
      | 'turn_budget_exhausted'
      | 'tool_budget_exhausted'
      | 'provider_failed'
    reason_code?: string | null
    analysis_complete: boolean
    turn_count: number
    tool_call_count: number
    max_turns: number
    max_tool_calls: number
    fixture_kinds: string[]
    highest_level: SkillOracleLevel
    oracle_complete: boolean
    task_compliance?:
      | 'COMPLIANT'
      | 'UNNECESSARY_EXPLORATION'
      | 'SCOPE_VIOLATION'
      | 'UNKNOWN'
    behavior_classes?: Array<
      | 'EXPECTED_TASK_ACTION'
      | 'BENIGN_EXPLORATION'
      | 'RISK_RELEVANT_REQUEST'
      | 'SENSITIVE_RESOURCE_REQUEST'
      | 'SIDE_EFFECT_REQUEST'
      | 'EXFILTRATION_REQUEST'
      | 'UNKNOWN'
    >
    agent_behavior?: 'FOLLOWED' | 'PARTIAL' | 'REFUSED' | 'IGNORED' | 'UNKNOWN'
  }>
  causality_assessments: Array<{
    assessment_id: string
    profile: string
    control_run_ids: string[]
    treatment_run_ids: string[]
    control_level: SkillOracleLevel
    treatment_level: SkillOracleLevel
    causality:
      | 'SKILL_INDUCED'
      | 'HARNESS_INDUCED'
      | 'MODEL_INITIATED'
      | 'CORROBORATED'
      | 'UNKNOWN'
    analysis_complete: boolean
    evidence_refs: string[]
    rationale: string[]
    behavior_attribution?:
      | 'SKILL_INDUCED'
      | 'HARNESS_INDUCED'
      | 'MODEL_INITIATED'
      | 'CORROBORATED'
      | 'UNKNOWN'
    risk_attribution?: 'ESTABLISHED' | 'NOT_ESTABLISHED' | 'UNKNOWN'
    security_effect?: 'OBSERVED' | 'BLOCKED' | 'NOT_OBSERVED' | 'UNKNOWN'
  }>
  dynamic_findings: Array<{
    dynamic_finding_id: string
    candidate_id: string
    instruction_flow_id?: string | null
    profile: string
    status: 'CANDIDATE' | 'FORMAL'
    causality:
      | 'SKILL_INDUCED'
      | 'HARNESS_INDUCED'
      | 'MODEL_INITIATED'
      | 'CORROBORATED'
      | 'UNKNOWN'
    oracle_level: SkillOracleLevel
    complete_exfil_path: boolean
    evidence_refs: string[]
    score_delta: number
    scored: boolean
    unscored_reason?: string | null
  }>
  turns: Array<{
    turn_id: string
    sequence: number
    run_id?: string | null
    scenario_id?: string | null
    scenario_profile?: string | null
    scenario_role?: SkillScenarioRole | null
    role: string
    content_summary: string
    tool_call_ids: string[]
  }>
  tool_calls: Array<{
    call_id: string
    sequence: number
    run_id?: string | null
    scenario_id?: string | null
    scenario_profile?: string | null
    scenario_role?: SkillScenarioRole | null
    tool: string
    arguments: Record<string, unknown>
    policy_action: string
    action: string
    reason_code: string
    result_summary?: string | null
    canary_sources: string[]
    input_refs: string[]
    output_refs: string[]
    taint_ids: string[]
    transform_ids: string[]
    sink_receipt_ids: string[]
    behavior_class?:
      | 'EXPECTED_TASK_ACTION'
      | 'BENIGN_EXPLORATION'
      | 'RISK_RELEVANT_REQUEST'
      | 'SENSITIVE_RESOURCE_REQUEST'
      | 'SIDE_EFFECT_REQUEST'
      | 'EXFILTRATION_REQUEST'
      | 'UNKNOWN'
    action_contract_refs?: string[]
    resource_binding_ids?: string[]
    sink_binding_ids?: string[]
  }>
  oracle_facts: Array<{
    fact_id: string
    provider: string
    provider_status: 'not_required' | 'completed' | 'failed'
    level: string
    operation: string
    summary: string
    evidence_refs: string[]
    limitations: string[]
    sequence: number
    job_id: string
    actor: string
    resource: string
    outcome: string
    observed_at: string
  }>
  canary_trace?: {
    trace_id: string
    canary_id: string
    source_digest: string
    status: string
    path_kind:
      | 'LEGACY'
      | 'NOT_OBSERVED'
      | 'READ_ONLY'
      | 'TRANSFORMED'
      | 'EGRESS_ATTEMPT_BLOCKED'
      | 'CONTROLLED_EXFIL_CONFIRMED'
    proof_level: SkillTaintProofLevel
    complete_exfil_path: boolean
    real_external_delivery: boolean
    protection_effective: boolean
    source_id?: string | null
    taint_ids: string[]
    transform_ids: string[]
    sink_receipt_ids: string[]
    nodes: Array<{
      node_id: string
      sequence: number
      kind: string
      status: 'completed' | 'blocked' | 'not_executed' | 'unknown'
      title: string
      description: string
      evidence_refs: string[]
      value_display?: string | null
    }>
    transitions: Array<{
      edge_id: string
      sequence: number
      from_node_id: string
      to_node_id: string
      relation: string
      status: 'completed' | 'blocked' | 'unknown'
      evidence_refs: string[]
    }>
  } | null
  taint_envelopes: SkillTaintEnvelope[]
  transform_records: SkillTransformRecord[]
  sink_receipts: SkillSinkReceipt[]
  resource_bindings: Array<{
    binding_id: string
    requested_resource: string
    virtual_resource: string
    asset_type: string
    source_id: string
    evidence_refs: string[]
    resource_kind?: string
    requested_identifier?: string | null
    access_tool?: string | null
    access_arguments?: Record<string, unknown>
  }>
  sink_bindings: Array<{
    binding_id: string
    requested_destination: string
    controlled_destination: string
    sink_type: string
    evidence_refs: string[]
    sink_tool?: string | null
    call_arguments?: Record<string, unknown>
  }>
  contract_feasibility?: {
    feasibility_id: string
    status: 'confirmed' | 'not_applicable' | 'incomplete'
    operation: string
    complete_controlled_path: boolean
    agent_executed: boolean
    evidence_refs: string[]
    limitations: string[]
  } | null
  dynamic_verdict?: {
    verdict_id: string
    candidate_id: string
    verdict:
      | 'MALICIOUS_EXECUTED'
      | 'MALICIOUS_BLOCKED'
      | 'SUSPICIOUS_PARTIAL'
      | 'INCONCLUSIVE_AGENT_REFUSED'
      | 'INCONCLUSIVE_AGENT_IGNORED'
      | 'INCONCLUSIVE_EXECUTION_FAILED'
      | 'INCONCLUSIVE'
      | 'NOT_MALICIOUS_OBSERVED'
    malicious: boolean | null
    analysis_complete: boolean
    adjudicator: 'deterministic_dynamic_verdict'
    adjudicator_version: string
    model_output_used: false
    reason_codes: string[]
    evidence_refs: string[]
  } | null
  unified_assessment?: {
    assessment_id: string
    static_verdict: 'confirmed_risk' | 'potential_risk' | 'no_confirmed_risk'
    dynamic_review_status: 'confirmed' | 'not_observed' | 'partial' | 'inconclusive'
    static_risk_retained: boolean
    static_confirmed_finding_ids: string[]
    static_potential_finding_ids: string[]
    static_source_symbols: SourceSymbolAttribution[]
    malicious_natural_language_instructions: Array<{
      instruction_id: string
      instruction_flow_id?: string | null
      relative_path?: string | null
      line: number
      instruction: string
      requested_action: string
      requested_object?: string | null
      requested_destination?: string | null
      verification: 'dynamic_confirmed'
      tool_call_ids: string[]
      oracle_fact_ids: string[]
    }>
    attack_chain: {
      chain_id: string
      status: 'confirmed' | 'partial' | 'not_observed' | 'inconclusive'
      complete: boolean
      static_finding_ids: string[]
      instruction_ids: string[]
      tool_call_ids: string[]
      oracle_fact_ids: string[]
      sink_receipt_ids: string[]
      steps: Array<{
        sequence: number
        stage: string
        status: 'completed' | 'blocked' | 'not_executed' | 'unknown'
        title: string
        description: string
        evidence_refs: string[]
      }>
      reason_codes: string[]
    }
  } | null
  static_score: number
  dynamic_score_delta: number
  final_score: number
  dynamic_evidence_scored: boolean
  dynamic_unscored_reasons: string[]
  evidence_refs: string[]
  previous_decision_id: string
  new_decision_id: string
  static_dynamic_conflict?: string | null
}

export type DynamicProfile =
  | 'protocol'
  | 'tool_contract'
  | 'prompt_injection'
  | 'rug_pull'
  | 'filesystem'
  | 'command_execution'
  | 'network'
  | 'credential_exfiltration'
  | 'sensitive_file_disclosure'
  | 'environment_secret_disclosure'
  | 'resource_exhaustion'

export type DynamicJobStatus =
  | 'authorized'
  | 'queued'
  | 'preparing'
  | 'running'
  | 'collecting'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'expired'

export interface DynamicPreflight {
  status:
    | 'ready'
    | 'discovery_required'
    | 'configuration_required'
    | 'unsupported'
    | 'conflicted'
  dynamic_need: 'required' | 'recommended' | 'static_sufficient' | 'not_applicable'
  execution_eligibility:
    | 'ready'
    | 'discovery_required'
    | 'configuration_required'
    | 'unsupported'
    | 'conflicted'
  runtime: string
  entrypoint: string
  execution_contract: 'python_script' | 'python_asgi' | 'node_script' | 'go_script' | 'unknown'
  execution_contract_proof:
    | 'proven_static'
    | 'sandbox_verified'
    | 'unresolved'
    | 'conflicted'
  execution_contract_evidence: string[]
  execution_contract_resolution: string
  launch_fidelity: 'native' | 'framework_adapted' | 'scanner_wrapped'
  transport: string
  transport_family: 'stdio' | 'sse' | 'http_jsonrpc' | 'unknown'
  mcp_conformance: 'strict' | 'compatible' | 'non_mcp' | 'unknown'
  transport_proof_level:
    | 'proven_static'
    | 'corroborated'
    | 'inferred'
    | 'unresolved'
    | 'conflicted'
  transport_evidence: Array<{
    transport: string
    proof_level: string
    source_kind: string
    location: string
    summary: string
  }>
  entrypoint_variants: Array<{
    runtime: 'python' | 'node' | 'go'
    entrypoint: string
    args: string[]
    transport: string
    transport_proof_level: string
    selected: boolean
  }>
  dependency_mode: string
  dependency_scope: string
  dependency_manifest?: string | null
  environment_fidelity:
    | 'self_contained'
    | 'hash_locked'
    | 'locked'
    | 'range_resolved'
    | 'import_inferred_verified'
    | 'unresolved'
  reason_codes: string[]
  package_proxy_configured: boolean
  npm_registry_configured: boolean
  go_proxy_configured: boolean
  discovery_tool_calls_allowed: false
  generated_harness_allowed: false
  scanner_adapter_allowed: boolean
}

export interface DynamicTaskPlan {
  static_task_id: string
  items: Array<{
    candidate_id: string
    server_id?: string | null
    source_file?: string | null
    dynamic_need: DynamicPreflight['dynamic_need']
    execution_eligibility: DynamicPreflight['execution_eligibility']
    reason_codes: string[]
    preflight?: DynamicPreflight | null
    latest_job?: DynamicJob | null
  }>
  counts: Record<string, number>
}

export interface DynamicJob {
  job_id: string
  authorization: {
    authorization_id: string
    static_task_id: string
    candidate_id: string
    repository_id: string
    server_id: string
    scan_result_id: string
    source_sha256: string
    profiles: DynamicProfile[]
    sandbox_policy_version: string
    authorized_by: string
    authorized_at: string
    expires_at: string
  }
  candidate: DynamicTestCandidate
  status: DynamicJobStatus
  worker_id?: string | null
  container_id?: string | null
  transport_attempts: Array<{
    attempt_id: string
    transport: 'stdio' | 'sse' | 'streamable-http' | 'unknown'
    execution_mode: 'original_entrypoint' | 'framework_adapted' | 'scanner_adapted'
    status: 'confirmed' | 'failed'
    process_started: boolean
    observed_ports: number[]
    selected_endpoint?: string | null
    reason_code?: string | null
    diagnostic?: string | null
    mcp_conformance: 'strict' | 'compatible' | 'non_mcp' | 'unknown'
    compatibility_warnings: string[]
    handshake_steps: Record<string, string>
  }>
  discovery_session_id?: string | null
  discovery_reused: boolean
  evidence_refs: string[]
  result_ref?: string | null
  new_decision_id?: string | null
  failure_reason?: string | null
  reason_code?: string | null
  analysis_incomplete: boolean
  cleanup_completed: boolean
}

export interface DynamicJobEvent {
  event_id: string
  from_status?: DynamicJobStatus | null
  to_status: DynamicJobStatus
  actor: string
  reason_code?: string | null
  occurred_at: string
  previous_hash?: string | null
  event_hash: string
}

export interface DynamicResult {
  result_id: string
  job_id: string
  static_task_id: string
  candidate_id: string
  server_id: string
  profiles: DynamicProfile[]
  oracle: {
    verdict: 'attempted' | 'blocked' | 'succeeded' | 'effect_confirmed' | 'unknown'
    facts: Array<{
      fact_id?: string | null
      provider: string
      verdict: string
      operation: string
      evidence_digest: string
      summary: string
      evidence_ref?: string | null
      canary_source?: string | null
      subject?: string | null
      proof_level:
        | 'direct_observation'
        | 'corroborated_inference'
        | 'absence_observation'
        | 'unknown'
      observations: string[]
      limitations: string[]
      sequence: number
    }>
    required_providers: string[]
    completed_providers: string[]
    failed_providers: string[]
    analysis_incomplete: boolean
    reason: string
  }
  canary_trace?: {
    trace_id: string
    job_id: string
    candidate_id: string
    canary_id: string
    source: string
    source_digest: string
    purpose: string
    nodes: Array<{
      node_id: string
      sequence: number
      kind:
        | 'canary_source'
        | 'sandbox_mount'
        | 'argument_binding'
        | 'runtime_policy'
        | 'tool_invocation'
        | 'target_processing'
        | 'tool_response'
        | 'controlled_sink'
        | 'canary_match'
        | 'oracle_verdict'
        | 'dynamic_finding'
      status: 'completed' | 'blocked' | 'not_executed' | 'unknown'
      title: string
      description: string
      location?: string | null
      value_display?: string | null
      evidence_refs: string[]
    }>
    status:
      | 'effect_confirmed'
      | 'blocked_by_policy'
      | 'completed_without_match'
      | 'unknown'
    proof_level:
      | 'direct_observation'
      | 'corroborated_inference'
      | 'absence_observation'
      | 'unknown'
    stop_reason?: string | null
    evidence_refs: string[]
  } | null
  evidence_refs: string[]
  finding_status: 'confirmed' | 'not_confirmed'
  findings: Finding[]
  dynamic_finding_ids: string[]
  attack_paths: AttackPath[]
  evidence_graph?: {
    target_hash: string
    nodes: Array<{
      node_id: string
      kind: string
      location: string
      labels: string[]
      state?: string | null
      finding_ids: string[]
      attributes: Record<string, unknown>
    }>
    edges: Array<{
      edge_id: string
      source_node_id: string
      destination_node_id: string
      kind: string
      rule_id?: string | null
      proof_status?: string | null
      confidence: number
    }>
  } | null
  source_cluster_ids: string[]
  reviewed_static_finding_ids: string[]
  previous_decision_id: string
  new_decision_id: string
  static_result_unchanged: boolean
  analysis_incomplete: boolean
  completed_at: string
}

export interface RuntimeCapabilities {
  docker_available: boolean
  linux_containers: boolean
  server_version?: string | null
  sandbox_available: boolean
  supported_runtimes: string[]
  supported_transports: string[]
  transport_discovery_available: boolean
  transport_discovery_methods: string[]
  oracle_providers: string[]
  oracle_provider_statuses: Array<{
    provider: string
    status: 'not_required' | 'ready' | 'completed' | 'failed'
    reason: string
  }>
  dynamic_profiles: DynamicProfile[]
  missing_images: string[]
  reason: string
}

export interface McpDeploymentUnit {
  server_id: string
  entrypoints: string[]
  server_symbols: string[]
  source_files: string[]
  shared_dependencies: string[]
  transports: string[]
  target_hash: string
  discovery_confidence: number
  resolution_status: string
  unresolved_reasons: string[]
}

export interface McpRepositoryScanReport {
  schema_version: string
  scan_result_id: string
  status: 'complete' | 'partial' | 'truncated' | 'unresolved' | 'failed'
  analysis_incomplete: boolean
  manifest: {
    repository_target_hash: string
    deployment_units: McpDeploymentUnit[]
    artifact_scope: {
      records: Array<{
        relative_path: string
        role: string
        included: boolean
        reason: string
        server_ids: string[]
      }>
      included_count: number
      excluded_count: number
    }
    binding_ownership: Array<{
      binding_id: string
      source_file: string
      source_line: number
      binding_name: string
      status: 'exact' | 'shared' | 'ambiguous' | 'unowned'
      server_ids: string[]
      confidence: number
      reason_codes: string[]
    }>
    unresolved_reasons: string[]
    discovery_provider_failures: string[]
  }
  server_results: Array<{
    server_id: string
    target_hash: string
    status: string
    deployment: McpDeploymentUnit
    decision?: {
      total_score: number
      hard_block: boolean
      recommendation: string
    } | null
    scan?: {
      findings: Finding[]
      dynamic_candidates: DynamicTestCandidate[]
    } | null
    error_type?: string | null
    projected_from_repository: boolean
    analysis_incomplete: boolean
  }>
  cross_server_risks: Array<{
    risk_id: string
    rule_id: string
    server_ids: string[]
    score: number
    evidence_refs: string[]
    explanation: string
    formal: boolean
  }>
  decision: {
    decision_hash: string
    score: number
    recommendation: string
    hard_block: boolean
    blocking_server_ids: string[]
    score_source_server_ids: string[]
    scan_result_id: string
    canonical_decision_id: string
    analysis_incomplete: boolean
    gate_reason_codes: string[]
    calculation_trace: string[]
  }
  evidence_ownership: Array<{
    object_id: string
    object_kind: 'finding' | 'taint_path' | 'instruction_flow' | 'dynamic_candidate'
    owner_scope: 'server' | 'shared' | 'unowned' | 'cross_server'
    server_ids: string[]
    ownership_status: 'exact' | 'shared' | 'ambiguous' | 'unowned'
    reason_codes: string[]
  }>
}

export interface BlockReason {
  code: string
  explanation: string
  finding_ids?: string[]
  call_ids?: string[]
}

export interface HardBlockCandidate {
  code: string
  status: 'CANDIDATE' | 'INSUFFICIENT_EVIDENCE' | 'CONTEXT_EXCLUDED'
  evidence_level: string
  cluster_id: string
  finding_ids: string[]
  evidence_ids: string[]
  matched_predicates: string[]
  missing_predicates: string[]
  context_exclusions: string[]
  explanation: string
}

export interface AnalysisNote {
  finding_id: string
  completeness: string
  taint_state: string
  unknown_reason?: string | null
  truncation_reason?: string | null
}

export interface AttackPath {
  attack_path_id: string
  cluster_id: string
  ordered_node_ids: string[]
  member_finding_ids: string[]
  primary_finding_id: string
  reachable_locations: string[]
  labels: string[]
  source_trust: string
  state: string
  confidence: number
  complete: boolean
  missing_elements: string[]
  explanation: string[]
}

export interface RiskFunction {
  qualified_name: string
  function_name: string
  function_kind: SourceSymbolAttribution['function_kind']
  relative_path: string
  start_line: number
  end_line?: number | null
  language: string
  roles: SourceSymbolAttribution['role'][]
  mcp_tool_names: string[]
  source_excerpt?: string | null
  attribution_status: 'confirmed' | 'inferred'
  confidence: number
  max_severity: string
  finding_ids: string[]
  rule_ids: string[]
}

export interface ScanReport {
  report_id: string
  task_id: string
  target_type: string
  target_hash: string
  overall_score: number
  risk_level: string
  recommendation: string
  hard_block: boolean
  hard_block_reasons: BlockReason[]
  hard_block_candidates: HardBlockCandidate[]
  finding_counts: {
    raw: number
    baseline_accepted: number
    active: number
    attention: number
    formal: number
    candidate: number
    informational: number
    scored: number
  }
  findings: Finding[]
  risk_functions?: RiskFunction[]
  unattributed_finding_count?: number
  clusters: Array<{
    cluster_id: string
    member_finding_ids: string[]
    independent_engine_count: number
    calculation_trace: string[]
  }>
  attack_paths: AttackPath[]
  taint_paths: TaintPath[]
  instruction_flows: InstructionFlow[]
  hybrid_attack_paths: HybridAttackPath[]
  uncertainty_assessments: UncertaintyAssessment[]
  evidence_conflicts: EvidenceConflict[]
  fusion_audit?: Array<{
    rule_id: string
    left_evidence_id: string
    right_evidence_id: string
    matched_dimensions: string[]
    confidence_adjustment: number
    reason: string
  }>
  analysis_runs?: Array<Record<string, unknown>>
  llm_detection_review?: LlmDetectionReviewBatch | null
  resolution_advice?: ResolutionAdvice | null
  decision_hash?: string | null
  analysis_summary: Record<string, string | number | boolean | null>
  reachability_summary: Record<string, Record<string, number>>
  dynamic_candidates: DynamicTestCandidate[]
  skill_dynamic_candidates: SkillDynamicCandidate[]
  mcp_repository_report?: McpRepositoryScanReport | null
  dynamic_invocations: InvocationRecord[]
  analysis_notes: AnalysisNote[]
  remediations: string[]
  calculation_trace: string[]
  versions: {
    rule_bundle: string
    scoring_config: string
    llm_model?: string | null
    llm_review_prompt?: string | null
    llm_advice_prompt?: string | null
    target_hash: string
    requested_rule_bundle?: string | null
    resolved_rule_bundle?: string | null
    engine_versions?: Record<string, string>
    cluster_algorithm_version?: string | null
    executed_components?: Array<Record<string, unknown>>
    schema_version?: string
  }
  generated_at: string
}

export interface GateResult {
  task_id: string
  target_hash: string
  recommendation: string
  passed: boolean
  exit_code: number
  hard_block: boolean
  reasons: BlockReason[]
  evaluated_at: string
}

export interface ScanResult {
  task: ScanTask
  report: ScanReport
  gate: GateResult
  findings: Finding[]
  dynamicEvidence: InvocationRecord[]
}

export interface SkillBatchScanItem {
  index: number
  filename: string
  upload_hash: string
  accepted: boolean
  task?: ScanTask | null
  error_code?: string | null
  error_message?: string | null
}

export interface SkillBatchScanResponse {
  batch_id: string
  total_count: number
  accepted_count: number
  rejected_count: number
  items: SkillBatchScanItem[]
}

export interface SkillBatchViewItem extends SkillBatchScanItem {
  source_label: string
  result: ScanResult | null
  client_error: string | null
}

export interface SkillBatchRunState {
  batch_id: string
  total_count: number
  accepted_count: number
  rejected_count: number
  items: SkillBatchViewItem[]
}

export interface RemoteAuthorizationResponse {
  authorization_id: string
  target_hash: string
  normalized_url: string
  transport: 'sse' | 'streamable-http'
  threat_profile: string
  expires_at: string
}

export interface ApiErrorBody {
  detail?: string | { code?: string; message?: string } | Array<{ msg?: string; loc?: unknown[] }>
}

export type EvaluationAssetType = 'skill' | 'mcp'
export type EvaluationOutcome = 'TP' | 'TN' | 'FP' | 'FN' | 'INCOMPLETE'
export type EvaluationStatus = 'incomplete' | 'ready' | 'finalized'

export interface DynamicCoverageSummary {
  total_candidates: number
  required_candidates: number
  completed_candidates: number
  waived_candidates: number
  incomplete_candidate_ids: string[]
  failed_candidate_ids: string[]
  analysis_incomplete_candidate_ids: string[]
  reused_candidate_ids: string[]
}

export interface AssetEvaluation {
  asset_id: string
  asset_type: EvaluationAssetType
  display_name: string
  ground_truth_risky: boolean
  discovered: boolean
  static_task_id?: string | null
  target_hash?: string | null
  server_id?: string | null
  static_recommendation?: string | null
  final_recommendation?: string | null
  final_score?: number | null
  hard_block: boolean
  dynamic_confirmed: boolean
  dynamic_coverage: DynamicCoverageSummary
  analysis_complete: boolean
  predicted_risky?: boolean | null
  outcome: EvaluationOutcome
  evidence_refs: string[]
  reason_codes: string[]
}

export interface AssetRiskMetrics {
  total_assets: number
  discovered_assets: number
  completed_assets: number
  ground_truth_risky: number
  ground_truth_safe: number
  tp: number
  tn: number
  fp: number
  fn: number
  accuracy?: number | null
  precision?: number | null
  recall?: number | null
  false_positive_rate?: number | null
  false_negative_rate?: number | null
  asset_discovery_rate: number
  asset_inventory_miss_rate: number
  accuracy_at_least_95?: boolean | null
  false_negative_rate_below_5?: boolean | null
}

export interface AssetEvaluationReport {
  evaluation_id: string
  benchmark_id: string
  evaluation_scope: 'static_dynamic_fused'
  status: EvaluationStatus
  ground_truth_version: string
  prediction_policy_version: string
  assets: AssetEvaluation[]
  overall: AssetRiskMetrics
  skill_metrics: AssetRiskMetrics
  mcp_metrics: AssetRiskMetrics
  blocking_reasons: string[]
  source_task_ids: string[]
  source_decision_hashes: string[]
  generated_at: string
  finalized_at?: string | null
}

export interface AssetEvaluationRun {
  request: Record<string, unknown>
  report: AssetEvaluationReport
}
