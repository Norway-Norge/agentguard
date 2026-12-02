<script setup lang="ts">
import { computed, ref } from 'vue'

import type { Finding } from '../types'

const props = defineProps<{ findings: Finding[] }>()
const severityFilter = ref('all')
const engineFilter = ref('all')
const tierFilter = ref('all')
const expanded = ref<string | null>(props.findings[0]?.finding_id ?? null)

const severities = computed(() =>
  [...new Set(props.findings.map((finding) => finding.severity))].sort(),
)
const engines = computed(() => [...new Set(props.findings.map((finding) => finding.engine))].sort())
const filtered = computed(() =>
  props.findings.filter(
    (finding) =>
      (severityFilter.value === 'all' || finding.severity === severityFilter.value) &&
      (engineFilter.value === 'all' || finding.engine === engineFilter.value) &&
      (tierFilter.value === 'all' || finding.evidence_tier === tierFilter.value),
  ),
)

function location(finding: Finding): string {
  const value = finding.location
  if (!value) return '无精确坐标'
  const primary =
    value.relative_path ??
    value.handler ??
    value.symbol ??
    value.tool ??
    value.resource ??
    value.server ??
    value.config_field ??
    'MCP coordinate'
  return value.line ? `${primary}:${value.line}${value.column ? `:${value.column}` : ''}` : primary
}

function toggle(id: string): void {
  expanded.value = expanded.value === id ? null : id
}

function metadata(finding: Finding): Record<string, unknown> {
  for (const evidence of finding.evidence) {
    if (evidence.normalized_payload) return evidence.normalized_payload
    if (evidence.raw_payload) return evidence.raw_payload
  }
  return {}
}

function candidateOnly(finding: Finding): boolean {
  return finding.evidence_tier === 'candidate'
}

function unscored(finding: Finding): boolean {
  return finding.evidence_tier !== 'formal'
}

function metadataValue(finding: Finding, key: string): string | null {
  const value = metadata(finding)[key]
  if (value === undefined || value === null || value === '') return null
  return Array.isArray(value) ? value.join(', ') : String(value)
}

function symbolKey(findingId: string, qualifiedName: string, role: string): string {
  return `${findingId}:${qualifiedName}:${role}`
}
</script>

<template>
  <section class="panel findings-panel">
    <div class="section-heading">
      <div>
        <span class="eyebrow">NORMALIZED FINDINGS</span>
        <h2>风险发现与证据</h2>
      </div>
      <div class="finding-filters">
        <select v-model="severityFilter" aria-label="按严重等级筛选">
          <option value="all">全部等级</option>
          <option v-for="severity in severities" :key="severity" :value="severity">
            {{ severity.toUpperCase() }}
          </option>
        </select>
        <select v-model="engineFilter" aria-label="按检测引擎筛选">
          <option value="all">全部引擎</option>
          <option v-for="engine in engines" :key="engine" :value="engine">{{ engine }}</option>
        </select>
        <select v-model="tierFilter" aria-label="按证据层级筛选">
          <option value="all">全部证据层级</option>
          <option value="attention">ATTENTION</option>
          <option value="formal">FORMAL</option>
          <option value="candidate">CANDIDATE</option>
          <option value="informational">INFORMATIONAL</option>
        </select>
      </div>
    </div>

    <div v-if="filtered.length" class="finding-list">
      <article
        v-for="finding in filtered"
        :key="finding.finding_id"
        class="finding-card"
        :class="{ expanded: expanded === finding.finding_id, inactive: !finding.active }"
      >
        <button type="button" class="finding-head" @click="toggle(finding.finding_id)">
          <span :class="['severity-mark', finding.severity.toLowerCase()]"></span>
          <span class="finding-main">
            <span>
              <strong>{{ finding.root_cause }}</strong>
              <small>{{ finding.rule_id }}</small>
            </span>
            <code>{{ location(finding) }}</code>
          </span>
          <span class="finding-engine">{{ finding.engine }}</span>
          <span v-if="finding.evidence_tier === 'attention'" class="candidate-badge">
            ATTENTION
          </span>
          <span v-else-if="candidateOnly(finding)" class="candidate-badge">CANDIDATE</span>
          <span v-else-if="finding.evidence_tier === 'informational'" class="candidate-badge">
            INFORMATIONAL
          </span>
          <span :class="['severity-badge', finding.severity.toLowerCase()]">
            {{ finding.severity }}
          </span>
          <span class="expand-mark">{{ expanded === finding.finding_id ? '−' : '+' }}</span>
        </button>

        <div v-if="expanded === finding.finding_id" class="finding-detail">
          <div v-if="finding.source_symbols?.length" class="mitigation-list">
            <strong>风险源码函数</strong>
            <span
              v-for="symbol in finding.source_symbols"
              :key="symbolKey(finding.finding_id, symbol.qualified_name, symbol.role)"
            >
              <code>{{ symbol.relative_path }}:{{ symbol.start_line }}</code>
              · <code>{{ symbol.qualified_name }}</code>
              · {{ symbol.role }}
              <template v-if="symbol.mcp_tool_name"> · MCP tool={{ symbol.mcp_tool_name }}</template>
            </span>
          </div>

          <div class="finding-stats">
            <div>
              <span>校准可信度</span>
              <strong>{{ Math.round(finding.calibrated_confidence * 100) }}%</strong>
            </div>
            <div>
              <span>可达性</span>
              <strong>{{ finding.reachable }}</strong>
            </div>
            <div>
              <span>验证状态</span>
              <strong>{{ finding.verification }}</strong>
            </div>
            <div>
              <span>评分状态</span>
              <strong>{{ unscored(finding) ? '未参与评分' : '正式证据' }}</strong>
            </div>
            <div>
              <span>攻击链</span>
              <strong>{{ finding.complete_attack_chain ? '完整' : '未完全证明' }}</strong>
            </div>
          </div>

          <div class="finding-columns">
            <div>
              <h4>判定依据</h4>
              <dl class="evidence-definition">
                <div>
                  <dt>影响</dt>
                  <dd>{{ finding.impact }}</dd>
                </div>
                <div>
                  <dt>受影响资产</dt>
                  <dd>{{ finding.affected_asset }}</dd>
                </div>
                <div>
                  <dt>触发上下文</dt>
                  <dd>{{ finding.auto_triggered ? '自动触发' : '非自动触发' }}</dd>
                </div>
                <div>
                  <dt>证据来源</dt>
                  <dd>{{ finding.origin }} · {{ finding.analysis_completeness }}</dd>
                </div>
                <div v-if="metadataValue(finding, 'transport_kind')">
                  <dt>传输事实</dt>
                  <dd>
                    {{ metadataValue(finding, 'transport_kind') }} · network_exposed={{ metadataValue(finding, 'network_exposed') }}
                  </dd>
                </div>
                <div v-if="metadataValue(finding, 'pin_status')">
                  <dt>依赖固定</dt>
                  <dd>
                    {{ metadataValue(finding, 'package_manager') }} · {{ metadataValue(finding, 'artifact') }} · {{ metadataValue(finding, 'pin_status') }}
                  </dd>
                </div>
              </dl>
            </div>
            <div>
              <h4>引擎证据</h4>
              <div class="evidence-list">
                <article v-for="evidence in finding.evidence" :key="evidence.evidence_id">
                  <div>
                    <span>{{ evidence.engine }} {{ evidence.engine_version }}</span>
                    <code>{{ evidence.evidence_id }}</code>
                  </div>
                  <pre v-if="evidence.normalized_excerpt || evidence.raw_excerpt">{{ evidence.normalized_excerpt || evidence.raw_excerpt }}</pre>
                  <small v-else>证据摘要已脱敏；哈希 {{ evidence.evidence_hash.slice(0, 16) }}…</small>
                </article>
              </div>
            </div>
          </div>

          <div v-if="finding.proof_assessment" class="mitigation-list">
            <strong>Proof Contract</strong>
            <span>{{ finding.proof_assessment.promotion_reason }}</span>
            <span>
              已满足：{{ finding.proof_assessment.satisfied_dimensions.join('、') || '无' }}
            </span>
            <span>
              缺失：{{ finding.proof_assessment.missing_dimensions.join('、') || '无' }}
            </span>
            <span v-if="finding.proof_assessment.dynamic_validation_recommended">
              建议进入授权动态验证补充证据
            </span>
          </div>

          <div v-if="finding.labels.length || finding.required_privilege.length" class="token-groups">
            <div v-if="finding.labels.length">
              <span>污点标签</span>
              <div>
                <code v-for="label in finding.labels" :key="label">{{ label }}</code>
              </div>
            </div>
            <div v-if="finding.required_privilege.length">
              <span>所需权限</span>
              <div>
                <code v-for="privilege in finding.required_privilege" :key="privilege">
                  {{ privilege }}
                </code>
              </div>
            </div>
          </div>

          <div v-if="finding.mitigations.length" class="mitigation-list">
            <strong>已识别缓解措施</strong>
            <span v-for="mitigation in finding.mitigations" :key="mitigation">
              {{ mitigation }}
            </span>
          </div>
        </div>
      </article>
    </div>
    <div v-else class="empty-row">当前筛选条件下没有 Finding。</div>
  </section>
</template>
