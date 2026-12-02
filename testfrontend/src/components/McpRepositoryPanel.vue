<script setup lang="ts">
import { ref } from 'vue'

import type { McpRepositoryScanReport } from '../types'

defineProps<{ report: McpRepositoryScanReport }>()
const expanded = ref<string | null>(null)
</script>

<template>
  <section class="panel repository-panel">
    <header>
      <div>
        <span class="eyebrow">MCP REPOSITORY TOPOLOGY</span>
        <h2>仓库与 Server 独立结论</h2>
      </div>
      <div class="repository-decision">
        <strong>{{ report.decision.score.toFixed(1) }}</strong>
        <span>{{ report.decision.recommendation }}</span>
        <small>{{ report.status.toUpperCase() }} · {{ report.scan_result_id }}</small>
      </div>
    </header>

    <p
      v-if="report.decision.gate_reason_codes.includes('DYNAMIC_ORACLE_OVERRIDE')"
      class="dynamic-override"
    >
      仓库最终结论已由确认的动态 Oracle 证据覆盖；下方 Server 明细保留动态执行前的静态扫描结果，
      用于审计对照。
    </p>

    <div class="repository-stats">
      <span>Server {{ report.server_results.length }}</span>
      <span>跨 Server 候选 {{ report.cross_server_risks.length }}</span>
      <span>包含文件 {{ report.manifest.artifact_scope.included_count }}</span>
      <span>排除文件 {{ report.manifest.artifact_scope.excluded_count }}</span>
      <span :class="{ incomplete: report.analysis_incomplete }">
        {{ report.analysis_incomplete ? '分析不完整' : '分析完整' }}
      </span>
      <span>未归属证据 {{ report.evidence_ownership.filter(item => item.owner_scope === 'unowned').length }}</span>
      <span>Gate：{{ report.decision.gate_reason_codes.join(' / ') }}</span>
    </div>

    <div class="server-list">
      <article v-for="server in report.server_results" :key="server.server_id">
        <button type="button" @click="expanded = expanded === server.server_id ? null : server.server_id">
          <span>
            <strong>{{ server.deployment.server_symbols.join(', ') || server.server_id }}</strong>
            <small>{{ server.server_id }}</small>
          </span>
          <code>{{ server.status.toUpperCase() }}</code>
          <b>{{ server.decision?.total_score.toFixed(1) ?? '—' }}</b>
          <em>{{ server.decision?.recommendation ?? 'MANUAL_REVIEW' }}</em>
        </button>
        <div v-if="expanded === server.server_id" class="server-detail">
          <dl>
            <div><dt>Target Hash</dt><dd><code>{{ server.target_hash }}</code></dd></div>
            <div><dt>入口</dt><dd>{{ server.deployment.entrypoints.join(', ') || '未解析' }}</dd></div>
            <div><dt>传输</dt><dd>{{ server.deployment.transports.join(', ') || '未知' }}</dd></div>
            <div><dt>源码闭包</dt><dd>{{ server.deployment.source_files.length }} 个文件</dd></div>
            <div><dt>共享依赖</dt><dd>{{ server.deployment.shared_dependencies.length }} 个文件</dd></div>
            <div><dt>Attention</dt><dd>{{ server.scan?.findings.filter(item => item.evidence_tier === 'attention').length ?? 0 }}</dd></div>
            <div><dt>Formal Finding</dt><dd>{{ server.scan?.findings.filter(item => item.evidence_tier === 'formal').length ?? 0 }}</dd></div>
            <div><dt>Candidate</dt><dd>{{ server.scan?.findings.filter(item => item.evidence_tier === 'candidate').length ?? 0 }}</dd></div>
            <div><dt>动态候选</dt><dd>{{ server.scan?.dynamic_candidates.length ?? 0 }}</dd></div>
            <div><dt>结果来源</dt><dd>{{ server.projected_from_repository ? 'Repository 投影' : '独立扫描' }}</dd></div>
            <div><dt>完整性</dt><dd>{{ server.analysis_incomplete ? 'PARTIAL' : 'COMPLETE' }}</dd></div>
          </dl>
          <p v-if="server.deployment.unresolved_reasons.length">
            {{ server.deployment.unresolved_reasons.join('；') }}
          </p>
          <p v-if="server.error_type">扫描失败：{{ server.error_type }}</p>
        </div>
      </article>
    </div>

    <div v-if="report.manifest.binding_ownership.some(item => item.status !== 'exact')" class="ownership-gaps">
      <h3>Binding 归属缺口</h3>
      <article
        v-for="binding in report.manifest.binding_ownership.filter(item => item.status !== 'exact')"
        :key="binding.binding_id"
      >
        <strong>{{ binding.status.toUpperCase() }} · {{ binding.binding_name }}</strong>
        <span>{{ binding.source_file }}:{{ binding.source_line }}</span>
        <small>{{ binding.reason_codes.join('、') }}</small>
      </article>
    </div>

    <div v-if="report.cross_server_risks.length" class="cross-risks">
      <h3>跨 Server 关系候选</h3>
      <article v-for="risk in report.cross_server_risks" :key="risk.risk_id">
        <strong>{{ risk.rule_id }} · {{ risk.formal ? 'FORMAL' : 'CANDIDATE' }}</strong>
        <span>{{ risk.explanation }}</span>
        <small>{{ risk.server_ids.join(' ↔ ') }}</small>
      </article>
    </div>
  </section>
</template>

<style scoped>
.repository-panel { display: grid; gap: 18px; }
header, .repository-stats, .server-list button, .cross-risks article { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
.repository-decision { display: grid; justify-items: end; }
.repository-decision strong { font-size: 2rem; }
.repository-stats { justify-content: flex-start; flex-wrap: wrap; }
.repository-stats span, .server-list code, .server-list em { padding: 7px 10px; border: 1px solid var(--line, #d9e1dc); border-radius: 8px; font-style: normal; }
.repository-stats .incomplete { color: #a33; border-color: #dca9a9; background: #fff4f4; }
.dynamic-override { margin: 0; padding: 10px 12px; border-left: 3px solid #b34f19; background: #fff6ec; color: #7c3512; font-weight: 700; }
.server-list { display: grid; gap: 10px; }
.server-list article { border: 1px solid var(--line, #d9e1dc); border-radius: 12px; overflow: hidden; }
.server-list button { width: 100%; padding: 14px; border: 0; background: transparent; text-align: left; }
.server-list button > span { display: grid; flex: 1; }
.server-list small { overflow-wrap: anywhere; }
.server-detail { padding: 0 14px 14px; }
.server-detail dl { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 8px 18px; }
.server-detail dl div { display: grid; gap: 4px; }
.server-detail dd { margin: 0; overflow-wrap: anywhere; }
.cross-risks { display: grid; gap: 8px; }
.cross-risks article { align-items: flex-start; border-left: 3px solid #c8872d; padding: 10px 12px; background: #fff9ef; }
.ownership-gaps { display: grid; gap: 8px; }
.ownership-gaps article { display: grid; gap: 4px; padding: 10px 12px; border-left: 3px solid #b85a5a; background: #fff6f6; }
@media (max-width: 760px) {
  .server-list button { align-items: flex-start; flex-wrap: wrap; }
  header { align-items: flex-start; }
}
</style>
