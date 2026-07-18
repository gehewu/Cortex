<script setup lang="ts">
import { ref, onMounted, computed } from 'vue'

type Status = 'pass' | 'fail' | 'skip' | 'unconfigured'

interface LlmResult {
  name: string
  type: 'completion' | 'embedding' | 'config'
  model: string
  status: Status
  detail: string
  elapsed_s: number
}

interface McpResult {
  name: string
  type: string
  url: string
  status: Status
  detail: string
  tool_count: number
  elapsed_s: number
}

interface AllResult {
  llm: LlmResult[]
  mcp: McpResult[]
  summary: {
    total: number
    passed: number
    failed: number
    skipped: number
    all_ok: boolean
  }
  tested_at: number
}

const loading = ref(false)
const result = ref<AllResult | null>(null)
const timeout = ref(15)
const skipMcp = ref(false)
const errorMsg = ref('')

async function runAll() {
  loading.value = true
  errorMsg.value = ''
  try {
    const params = new URLSearchParams({
      timeout: String(timeout.value),
      skip_mcp: String(skipMcp.value),
    })
    const res = await fetch(`/api/diagnostics/all?${params}`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    result.value = await res.json()
  } catch (e: any) {
    errorMsg.value = e?.message || String(e)
  } finally {
    loading.value = false
  }
}

async function testLlmOnly() {
  loading.value = true
  errorMsg.value = ''
  try {
    const res = await fetch(`/api/diagnostics/llm?timeout=${timeout.value}`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    if (!result.value) result.value = { llm: [], mcp: [], summary: { total: 0, passed: 0, failed: 0, skipped: 0, all_ok: false }, tested_at: Date.now() / 1000 }
    result.value.llm = data.results
  } catch (e: any) {
    errorMsg.value = e?.message || String(e)
  } finally {
    loading.value = false
  }
}

async function testMcpOnly() {
  loading.value = true
  errorMsg.value = ''
  try {
    const res = await fetch(`/api/diagnostics/mcp?timeout=${timeout.value}`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    if (!result.value) result.value = { llm: [], mcp: [], summary: { total: 0, passed: 0, failed: 0, skipped: 0, all_ok: false }, tested_at: Date.now() / 1000 }
    result.value.mcp = data.results
  } catch (e: any) {
    errorMsg.value = e?.message || String(e)
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  runAll()
})

function statusClass(s: Status | string) {
  if (s === 'pass') return 'ok'
  if (s === 'fail') return 'err'
  if (s === 'skip' || s === 'unconfigured') return 'warn'
  return ''
}

function statusLabel(s: Status | string) {
  if (s === 'pass') return '通过'
  if (s === 'fail') return '失败'
  if (s === 'skip') return '跳过'
  if (s === 'unconfigured') return '未配置'
  return s
}

function formatTime(ts: number) {
  if (!ts) return ''
  return new Date(ts * 1000).toLocaleString('zh-CN')
}

const totalCount = computed(() => result.value?.summary?.total ?? 0)
</script>

<template>
  <div class="diag-view">
    <h2>连接诊断</h2>
    <p class="diag-sub">检查 LLM 端点、MCP 服务是否可用</p>

    <div class="diag-toolbar">
      <label class="diag-field">
        <span>超时 (秒)</span>
        <input v-model.number="timeout" type="number" min="1" max="60" />
      </label>
      <label class="diag-field diag-check">
        <input v-model="skipMcp" type="checkbox" />
        <span>跳过 MCP</span>
      </label>
      <button class="diag-btn primary" @click="runAll" :disabled="loading">
        {{ loading ? '检测中…' : '一键检测' }}
      </button>
    </div>

    <p v-if="errorMsg" class="diag-error">错误: {{ errorMsg }}</p>

    <!-- 汇总卡 -->
    <div v-if="result" class="diag-summary" :class="result.summary.all_ok ? 'ok' : (result.summary.failed > 0 ? 'err' : 'warn')">
      <div class="diag-sum-item">
        <span class="diag-sum-num">{{ result.summary.passed }}</span>
        <span class="diag-sum-lbl">通过</span>
      </div>
      <div class="diag-sum-item">
        <span class="diag-sum-num">{{ result.summary.failed }}</span>
        <span class="diag-sum-lbl">失败</span>
      </div>
      <div class="diag-sum-item">
        <span class="diag-sum-num">{{ result.summary.skipped }}</span>
        <span class="diag-sum-lbl">跳过</span>
      </div>
      <div class="diag-sum-item">
        <span class="diag-sum-num">{{ totalCount }}</span>
        <span class="diag-sum-lbl">总项</span>
      </div>
      <div class="diag-sum-time">
        上次检测: {{ formatTime(result.tested_at) }}
      </div>
    </div>

    <!-- LLM 面板 -->
    <div class="diag-section">
      <div class="diag-section-head">
        <h3>LLM 端点</h3>
        <button class="diag-btn" @click="testLlmOnly" :disabled="loading">重新检测</button>
      </div>
      <div v-if="!result || result.llm.length === 0" class="diag-empty">
        暂无 LLM 配置 / 未执行检测
      </div>
      <div v-else class="diag-list">
        <div
          v-for="(r, i) in result.llm"
          :key="i"
          class="diag-card"
          :class="statusClass(r.status)"
        >
          <div class="diag-card-head">
            <span class="diag-status" :class="statusClass(r.status)">{{ statusLabel(r.status) }}</span>
            <span class="diag-name">{{ r.name }}</span>
            <span v-if="r.type" class="diag-type">[{{ r.type }}]</span>
          </div>
          <div v-if="r.model" class="diag-model">{{ r.model }}</div>
          <div class="diag-detail">{{ r.detail }}</div>
          <div v-if="r.elapsed_s > 0" class="diag-elapsed">{{ r.elapsed_s.toFixed(2) }}s</div>
        </div>
      </div>
    </div>

    <!-- MCP 面板 -->
    <div v-if="!skipMcp" class="diag-section">
      <div class="diag-section-head">
        <h3>MCP 服务</h3>
        <button class="diag-btn" @click="testMcpOnly" :disabled="loading">重新检测</button>
      </div>
      <div v-if="!result || result.mcp.length === 0" class="diag-empty">
        未配置 MCP 服务 (mcp_server)
      </div>
      <div v-else class="diag-list">
        <div
          v-for="(r, i) in result.mcp"
          :key="i"
          class="diag-card"
          :class="statusClass(r.status)"
        >
          <div class="diag-card-head">
            <span class="diag-status" :class="statusClass(r.status)">{{ statusLabel(r.status) }}</span>
            <span class="diag-name">{{ r.name }}</span>
            <span v-if="r.type" class="diag-type">[{{ r.type }}]</span>
            <span v-if="r.tool_count > 0" class="diag-tools">{{ r.tool_count }} 工具</span>
          </div>
          <div class="diag-model">{{ r.url }}</div>
          <div class="diag-detail">{{ r.detail }}</div>
          <div v-if="r.elapsed_s > 0" class="diag-elapsed">{{ r.elapsed_s.toFixed(2) }}s</div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.diag-view {
  padding: 24px;
  max-width: 900px;
  overflow-y: auto;
  height: 100%;
}
.diag-view h2 {
  margin-bottom: 4px;
}
.diag-sub {
  color: var(--text-muted);
  font-size: 13px;
  margin-bottom: 20px;
}
.diag-toolbar {
  display: flex;
  align-items: center;
  gap: 16px;
  margin-bottom: 16px;
  padding: 12px 16px;
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  flex-wrap: wrap;
}
.diag-field {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--text-muted);
}
.diag-field input[type="number"] {
  width: 60px;
  padding: 4px 8px;
  font-size: 13px;
  border: 1px solid var(--border);
  border-radius: 3px;
  background: var(--bg-primary);
  color: var(--text-primary);
  outline: none;
}
.diag-check {
  cursor: pointer;
}
.diag-check input {
  cursor: pointer;
}
.diag-btn {
  padding: 6px 14px;
  font-size: 12px;
  background: var(--bg-primary);
  color: var(--text-primary);
  border: 1px solid var(--border);
  border-radius: 3px;
  cursor: pointer;
}
.diag-btn:hover:not(:disabled) {
  border-color: var(--accent-blue);
}
.diag-btn.primary {
  background: var(--accent-blue);
  color: #fff;
  border-color: var(--accent-blue);
  font-weight: 600;
  margin-left: auto;
}
.diag-btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.diag-error {
  color: var(--danger);
  font-size: 13px;
  margin-bottom: 12px;
  padding: 8px 12px;
  background: color-mix(in srgb, var(--danger) 10%, var(--bg-primary));
  border-radius: 3px;
}
.diag-summary {
  display: flex;
  align-items: center;
  gap: 24px;
  padding: 12px 16px;
  margin-bottom: 16px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg-surface);
}
.diag-summary.ok {
  border-color: var(--accent-green);
}
.diag-summary.err {
  border-color: var(--danger);
}
.diag-summary.warn {
  border-color: var(--accent-yellow);
}
.diag-sum-item {
  display: flex;
  flex-direction: column;
  align-items: center;
  min-width: 50px;
}
.diag-sum-num {
  font-size: 20px;
  font-weight: 700;
  color: var(--text-primary);
}
.diag-sum-item:nth-child(1) .diag-sum-num {
  color: var(--accent-green);
}
.diag-sum-item:nth-child(2) .diag-sum-num {
  color: var(--danger);
}
.diag-sum-item:nth-child(3) .diag-sum-num {
  color: var(--accent-yellow);
}
.diag-sum-item:nth-child(4) .diag-sum-num {
  color: var(--text-muted);
}
.diag-sum-lbl {
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 2px;
}
.diag-sum-time {
  margin-left: auto;
  font-size: 11px;
  color: var(--text-muted);
  font-family: var(--font-mono);
}
.diag-section {
  margin-bottom: 24px;
  padding: 16px;
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
}
.diag-section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}
.diag-section h3 {
  font-size: 14px;
  margin: 0;
}
.diag-empty {
  text-align: center;
  color: var(--text-muted);
  font-size: 13px;
  padding: 16px;
}
.diag-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.diag-card {
  padding: 10px 12px;
  background: var(--bg-primary);
  border: 1px solid var(--border);
  border-left-width: 3px;
  border-radius: 3px;
  position: relative;
}
.diag-card.ok {
  border-left-color: var(--accent-green);
}
.diag-card.err {
  border-left-color: var(--danger);
}
.diag-card.warn {
  border-left-color: var(--accent-yellow);
}
.diag-card-head {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  font-weight: 500;
  margin-bottom: 4px;
}
.diag-status {
  padding: 1px 6px;
  font-size: 10px;
  font-weight: 700;
  border-radius: 3px;
  color: #fff;
}
.diag-status.ok {
  background: var(--accent-green);
}
.diag-status.err {
  background: var(--danger);
}
.diag-status.warn {
  background: var(--accent-yellow);
  color: var(--warn-fg);
}
.diag-name {
  font-weight: 600;
}
.diag-type {
  font-size: 11px;
  color: var(--text-muted);
}
.diag-tools {
  margin-left: auto;
  font-size: 10px;
  padding: 1px 6px;
  background: var(--bg-hover);
  border-radius: 3px;
  color: var(--text-muted);
}
.diag-model {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  margin-bottom: 4px;
  word-break: break-all;
}
.diag-detail {
  font-size: 12px;
  color: var(--text-secondary);
  line-height: 1.4;
  word-break: break-word;
}
.diag-elapsed {
  position: absolute;
  bottom: 6px;
  right: 12px;
  font-family: var(--font-mono);
  font-size: 10px;
  color: var(--text-muted);
}
</style>
