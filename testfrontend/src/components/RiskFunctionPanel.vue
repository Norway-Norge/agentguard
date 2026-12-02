<script setup lang="ts">
import type { RiskFunction } from '../types'

defineProps<{
  functions: RiskFunction[]
  unattributedCount: number
}>()
</script>

<template>
  <section class="panel risk-functions">
    <div class="section-heading">
      <div>
        <span class="eyebrow">SOURCE ATTRIBUTION</span>
        <h2>风险源码定位</h2>
      </div>
      <span>{{ functions.length }} 个函数/工具/命令</span>
    </div>

    <div v-if="functions.length" class="function-list">
      <article v-for="item in functions" :key="`${item.relative_path}:${item.start_line}:${item.qualified_name}`">
        <span :class="['severity-mark', item.max_severity.toLowerCase()]" />
        <div>
          <strong><code>{{ item.qualified_name }}</code></strong>
          <small>
            {{ item.relative_path }}:{{ item.start_line }}
            · {{ item.function_kind }} · {{ item.roles.join(', ') }}
            <template v-if="item.mcp_tool_names.length">
              · MCP tool={{ item.mcp_tool_names.join(', ') }}
            </template>
          </small>
          <code v-if="item.source_excerpt" class="source-command">{{ item.source_excerpt }}</code>
        </div>
        <span>{{ item.attribution_status }}</span>
      </article>
    </div>
    <div v-else class="empty-row">没有归因到具体源码函数、工具或 Shell 命令。</div>
    <small v-if="unattributedCount" class="unattributed">
      仍有 {{ unattributedCount }} 个活跃 Finding 未能归因到源码对象。
    </small>
  </section>
</template>

<style scoped>
.risk-functions {
  display: grid;
  gap: 16px;
}

.function-list {
  display: grid;
  gap: 8px;
}

.function-list article {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  align-items: center;
  gap: 12px;
  padding: 12px 14px;
  border: 1px solid var(--line);
  border-radius: 12px;
}

.function-list div {
  display: grid;
  gap: 4px;
}

.function-list small,
.unattributed {
  color: var(--muted);
}

.source-command {
  display: block;
  overflow-wrap: anywhere;
  white-space: pre-wrap;
}
</style>
