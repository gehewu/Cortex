<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useWebSocketStore } from '../stores/websocket'

const wsStore = useWebSocketStore()
const showPanel = ref(true)
let pollTimer: ReturnType<typeof setInterval> | null = null

onMounted(() => {
  // 每 5 秒拉取一次 runtime 状态，确保 WS 没推送时也能看到最新数据
  wsStore.fetchRuntime()
  pollTimer = setInterval(() => {
    if (wsStore.sessionId) wsStore.fetchRuntime()
  }, 5000)
})

onUnmounted(() => {
  if (pollTimer) clearInterval(pollTimer)
})

const llmBreakerPct = computed(() => {
  const b = wsStore.runtime?.llm_breaker
  if (!b || b.max <= 0) return 0
  return Math.min(100, (b.count / b.max) * 100)
})

const costPct = computed(() => {
  const c = wsStore.runtime?.cost_breaker
  if (!c || c.budget <= 0) return 0
  return Math.min(100, c.ratio * 100)
})

const hasAny = computed(() => {
  const r = wsStore.runtime
  if (!r) return false
  return (
    r.llm_breaker.count > 0 ||
    r.cost_breaker.current > 0 ||
    r.verification !== null ||
    r.credentials.length > 0 ||
    r.stuck.counter > 0 ||
    r.multi_agent.enabled
  )
})

function fmtCost(v: number): string {
  return v < 0.01 ? `$${v.toFixed(4)}` : `$${v.toFixed(2)}`
}
</script>

<template>
  <div v-if="wsStore.runtime && hasAny" class="runtime-panel">
    <div class="panel-header" @click="showPanel = !showPanel">
      <span class="panel-title">运行时状态</span>
      <span class="panel-toggle">{{ showPanel ? '▼' : '▶' }}</span>
    </div>

    <div v-if="showPanel" class="panel-body">
      <!-- LLM 熔断 -->
      <div class="status-row" :class="{ alert: wsStore.runtime.llm_breaker.triggered }">
        <span class="status-label">LLM 熔断</span>
        <div class="status-bar">
          <div
            class="status-bar-fill"
            :class="{ warning: llmBreakerPct >= 60 && llmBreakerPct < 100, danger: llmBreakerPct >= 100 }"
            :style="{ width: llmBreakerPct + '%' }"
          />
        </div>
        <span class="status-value">
          {{ wsStore.runtime.llm_breaker.count }}/{{ wsStore.runtime.llm_breaker.max }}
          <span v-if="wsStore.runtime.llm_breaker.triggered" class="badge">已触发</span>
        </span>
      </div>

      <!-- 成本熔断 -->
      <div class="status-row" :class="{ alert: wsStore.runtime.cost_breaker.triggered }">
        <span class="status-label">成本</span>
        <div class="status-bar">
          <div
            class="status-bar-fill cost"
            :class="{ warning: costPct >= 60 && costPct < 100, danger: costPct >= 100 }"
            :style="{ width: costPct + '%' }"
          />
        </div>
        <span class="status-value">
          {{ fmtCost(wsStore.runtime.cost_breaker.current) }} / {{ fmtCost(wsStore.runtime.cost_breaker.budget) }}
          <span v-if="wsStore.runtime.cost_breaker.triggered" class="badge">已触发</span>
        </span>
      </div>

      <!-- 漏洞验证 -->
      <div v-if="wsStore.runtime.verification" class="status-row alert-info">
        <span class="status-label">漏洞验证</span>
        <span class="status-value">
          {{ wsStore.runtime.verification.vuln_type }} @ {{ wsStore.runtime.verification.target }}
          (第 {{ wsStore.runtime.verification.attempts }} 次)
        </span>
      </div>

      <!-- 凭据清单 -->
      <div v-if="wsStore.runtime.credentials.length > 0" class="status-row credentials">
        <span class="status-label">凭据 ({{ wsStore.runtime.credentials.length }})</span>
        <div class="credentials-list">
          <div v-for="(c, i) in wsStore.runtime.credentials" :key="i" class="credential-item">
            <span class="cred-type">{{ c.type }}</span>
            <code class="cred-value">{{ c.value }}</code>
            <span class="cred-source">{{ c.source }}</span>
          </div>
        </div>
      </div>

      <!-- 僵局 -->
      <div v-if="wsStore.runtime.stuck.counter > 0" class="status-row" :class="{ alert: wsStore.runtime.stuck.triggered }">
        <span class="status-label">僵局</span>
        <span class="status-value">
          D{{ wsStore.runtime.stuck.dimension }} 触发
          ({{ wsStore.runtime.stuck.counter }}/{{ wsStore.runtime.stuck.max }})
        </span>
      </div>

      <!-- 多 Agent -->
      <div v-if="wsStore.runtime.multi_agent.enabled" class="status-row">
        <span class="status-label">多 Agent</span>
        <span class="status-value">
          第 {{ wsStore.runtime.multi_agent.rounds_completed }} 轮
          <span v-if="wsStore.runtime.multi_agent.active.length > 0">
            · {{ wsStore.runtime.multi_agent.active.join(', ') }}
          </span>
        </span>
      </div>
    </div>
  </div>
</template>

<style scoped>
.runtime-panel {
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg-surface);
  margin: 8px 12px;
  font-size: 12px;
}
.panel-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 8px 12px;
  cursor: pointer;
  user-select: none;
  background: var(--bg-secondary);
  border-radius: var(--radius) var(--radius) 0 0;
}
.panel-title {
  font-weight: 600;
  color: var(--text-primary);
}
.panel-toggle {
  color: var(--text-muted);
}
.panel-body {
  padding: 8px 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.status-row {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 6px;
  border-radius: 4px;
  background: var(--bg-primary);
}
.status-row.alert {
  background: color-mix(in srgb, var(--danger) 15%, var(--bg-primary));
  border: 1px solid var(--danger);
}
.status-row.alert-info {
  background: color-mix(in srgb, var(--accent-blue) 10%, var(--bg-primary));
  border: 1px solid var(--accent-blue);
}
.status-label {
  font-weight: 500;
  color: var(--text-secondary);
  white-space: nowrap;
  min-width: 80px;
}
.status-bar {
  flex: 1;
  height: 4px;
  background: var(--bg-hover);
  border-radius: 2px;
  overflow: hidden;
}
.status-bar-fill {
  height: 100%;
  background: var(--accent-yellow);
  transition: width 0.3s, background 0.3s;
}
.status-bar-fill.warning {
  background: var(--accent-orange);
}
.status-bar-fill.danger {
  background: var(--danger);
}
.status-bar-fill.cost {
  background: var(--accent-blue);
}
.status-bar-fill.cost.warning {
  background: var(--accent-orange);
}
.status-bar-fill.cost.danger {
  background: var(--danger);
}
.status-value {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  white-space: nowrap;
}
.badge {
  display: inline-block;
  background: var(--danger);
  color: #fff;
  font-size: 10px;
  padding: 1px 6px;
  border-radius: 3px;
  margin-left: 4px;
}
.credentials-list {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 2px;
  max-height: 100px;
  overflow-y: auto;
}
.credential-item {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  padding: 2px 4px;
  background: var(--bg-secondary);
  border-radius: 3px;
}
.cred-type {
  background: var(--accent-blue);
  color: #fff;
  font-size: 10px;
  padding: 1px 4px;
  border-radius: 2px;
}
.cred-value {
  font-family: var(--font-mono);
  color: var(--text-primary);
  flex: 1;
  overflow: hidden;
  text-overflow: ellipsis;
}
.cred-source {
  color: var(--text-muted);
  font-size: 10px;
}
</style>
