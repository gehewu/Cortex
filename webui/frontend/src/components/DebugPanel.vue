<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue'
import { useRoute } from 'vue-router'
import { useWebSocketStore } from '../stores/websocket'
import type { DebugBreakMessage } from '../types/messages'

const route = useRoute()
const wsStore = useWebSocketStore()

// 调试模式开关
const debugEnabled = ref(false)
const loading = ref(false)

// 断点管理
const breakpoints = ref<Array<{ break_id: string; pattern: string }>>([])
const newBreakpointPattern = ref('')

// 状态探查
const inspectData = ref<Record<string, any> | null>(null)

// 表达式求值
const evalExpression = ref('')
const evalResult = ref<{ success: boolean; result: string; error: string } | null>(null)

// 调用历史
const toolHistory = ref<Array<Record<string, any>>>([])

// 断点命中
const pendingBreak = ref<DebugBreakMessage | null>(null)
const skipResult = ref('')

// 轮询断点命中状态（1s 间隔）
let pollTimer: ReturnType<typeof setInterval> | null = null

const sessionId = () => route.params.id as string

onMounted(() => {
  fetchDebugStatus()
  pollTimer = setInterval(() => {
    if (debugEnabled.value) {
      fetchDebugStatus()
    }
  }, 2000)
})

onUnmounted(() => {
  if (pollTimer) clearInterval(pollTimer)
})

// 监听 WS 推送的断点命中
watch(() => wsStore.debugBreak, (hit) => {
  if (hit) {
    pendingBreak.value = hit
  }
})

import { watch } from 'vue'

async function fetchDebugStatus() {
  try {
    const resp = await fetch(`/api/sessions/${sessionId()}/debug/status`)
    if (resp.ok) {
      const data = await resp.json()
      debugEnabled.value = data.enabled
      breakpoints.value = data.breakpoints || []
      if (data.pending_hit) {
        pendingBreak.value = {
          type: 'debug_break',
          break_id: data.pending_hit.break_id,
          tool_name: data.pending_hit.tool_name,
          arguments: data.pending_hit.arguments,
          agent: data.pending_hit.agent,
          step: data.pending_hit.step,
          timestamp: data.pending_hit.timestamp,
        }
      } else {
        pendingBreak.value = null
      }
    }
  } catch { /* ignore */ }
}

async function toggleDebug() {
  loading.value = true
  try {
    const resp = await fetch(`/api/sessions/${sessionId()}/debug/enabled`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: !debugEnabled.value }),
    })
    if (resp.ok) {
      debugEnabled.value = !debugEnabled.value
    }
  } catch { /* ignore */ }
  loading.value = false
}

async function addBreakpoint() {
  if (!newBreakpointPattern.value.trim()) return
  loading.value = true
  try {
    const resp = await fetch(`/api/sessions/${sessionId()}/debug/breakpoints`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pattern: newBreakpointPattern.value.trim() }),
    })
    if (resp.ok) {
      newBreakpointPattern.value = ''
      await fetchDebugStatus()
    }
  } catch { /* ignore */ }
  loading.value = false
}

async function removeBreakpoint(breakId: string) {
  try {
    await fetch(`/api/sessions/${sessionId()}/debug/breakpoints/${breakId}`, { method: 'DELETE' })
    await fetchDebugStatus()
  } catch { /* ignore */ }
}

async function doInspect() {
  try {
    const resp = await fetch(`/api/sessions/${sessionId()}/debug/inspect`)
    if (resp.ok) {
      inspectData.value = await resp.json()
    }
  } catch { /* ignore */ }
}

async function doEval() {
  if (!evalExpression.value.trim()) return
  try {
    const resp = await fetch(`/api/sessions/${sessionId()}/debug/eval`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ expression: evalExpression.value.trim() }),
    })
    if (resp.ok) {
      evalResult.value = await resp.json()
    }
  } catch { /* ignore */ }
}

async function fetchHistory() {
  try {
    const resp = await fetch(`/api/sessions/${sessionId()}/debug/history?limit=30`)
    if (resp.ok) {
      const data = await resp.json()
      toolHistory.value = data.history || []
    }
  } catch { /* ignore */ }
}

function resumeContinue() {
  wsStore.sendDebugContinue('continue')
  pendingBreak.value = null
}

function resumeSkip() {
  wsStore.sendDebugContinue('skip', undefined, skipResult.value || '[debug skip]')
  pendingBreak.value = null
  skipResult.value = ''
}
</script>

<template>
  <div class="debug-panel">
    <!-- 调试开关 -->
    <div class="debug-section">
      <div class="section-header">
        <span class="section-title">调试模式</span>
        <button
          class="toggle-btn"
          :class="{ active: debugEnabled }"
          :disabled="loading"
          @click="toggleDebug"
        >
          {{ debugEnabled ? '已开启' : '已关闭' }}
        </button>
      </div>
      <p class="section-hint" v-if="!debugEnabled">开启后可设断点拦截工具调用，探查 Agent 状态</p>
    </div>

    <!-- 断点命中面板 -->
    <div v-if="pendingBreak" class="debug-section break-hit">
      <div class="section-header">
        <span class="section-title break-title">断点命中</span>
        <span class="break-badge">PAUSED</span>
      </div>
      <div class="break-info">
        <div class="break-field">
          <span class="field-label">工具:</span>
          <code>{{ pendingBreak.tool_name }}</code>
        </div>
        <div class="break-field">
          <span class="field-label">Agent:</span>
          <span>{{ pendingBreak.agent }}</span>
        </div>
        <div class="break-field">
          <span class="field-label">Step:</span>
          <span>{{ pendingBreak.step }}</span>
        </div>
        <div class="break-args">
          <span class="field-label">参数:</span>
          <pre>{{ JSON.stringify(pendingBreak.arguments, null, 2) }}</pre>
        </div>
      </div>
      <div class="break-actions">
        <button class="action-btn continue-btn" @click="resumeContinue">继续执行</button>
        <div class="skip-group">
          <input
            v-model="skipResult"
            placeholder="跳过时注入的返回值 (可选)"
            class="skip-input"
          />
          <button class="action-btn skip-btn" @click="resumeSkip">跳过</button>
        </div>
      </div>
    </div>

    <!-- 断点管理 -->
    <div v-if="debugEnabled" class="debug-section">
      <div class="section-header">
        <span class="section-title">断点</span>
      </div>
      <div class="bp-add">
        <input
          v-model="newBreakpointPattern"
          placeholder="工具名 (如 execute_python_code) 或正则"
          class="bp-input"
          @keyup.enter="addBreakpoint"
        />
        <button class="add-btn" @click="addBreakpoint" :disabled="!newBreakpointPattern.trim()">+</button>
      </div>
      <div v-if="breakpoints.length === 0" class="empty-hint">暂无断点，添加后工具调用前将暂停</div>
      <div v-for="bp in breakpoints" :key="bp.break_id" class="bp-item">
        <code class="bp-pattern">{{ bp.pattern }}</code>
        <button class="remove-btn" @click="removeBreakpoint(bp.break_id)" title="删除断点">x</button>
      </div>
    </div>

    <!-- 状态探查 -->
    <div v-if="debugEnabled" class="debug-section">
      <div class="section-header">
        <span class="section-title">Agent 状态</span>
        <button class="small-btn" @click="doInspect">探查</button>
      </div>
      <pre v-if="inspectData" class="inspect-output">{{ JSON.stringify(inspectData, null, 2) }}</pre>
      <div v-else class="empty-hint">点击"探查"查看 Blackboard / Agent 内部状态</div>
    </div>

    <!-- 表达式求值 -->
    <div v-if="debugEnabled" class="debug-section">
      <div class="section-header">
        <span class="section-title">表达式求值</span>
        <button class="small-btn" @click="doEval" :disabled="!evalExpression.trim()">执行</button>
      </div>
      <input
        v-model="evalExpression"
        placeholder="如: blackboard.findings, agent._step_count"
        class="eval-input"
        @keyup.enter="doEval"
      />
      <div v-if="evalResult" class="eval-result" :class="{ error: !evalResult.success }">
        <pre v-if="evalResult.success">{{ evalResult.result }}</pre>
        <span v-else class="eval-error">{{ evalResult.error }}</span>
      </div>
    </div>

    <!-- 调用历史 -->
    <div v-if="debugEnabled" class="debug-section">
      <div class="section-header">
        <span class="section-title">工具调用历史</span>
        <button class="small-btn" @click="fetchHistory">刷新</button>
      </div>
      <div v-if="toolHistory.length === 0" class="empty-hint">点击"刷新"加载最近工具调用</div>
      <div v-for="(rec, i) in toolHistory" :key="i" class="history-item" :class="rec.status">
        <div class="history-header">
          <code class="history-tool">{{ rec.tool_name }}</code>
          <span class="history-status" :class="rec.status">{{ rec.status }}</span>
          <span class="history-time" v-if="rec.elapsed_s">{{ rec.elapsed_s.toFixed(1) }}s</span>
        </div>
        <div class="history-summary" v-if="rec.result_summary">{{ rec.result_summary }}</div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.debug-panel {
  padding: 12px 16px;
  display: flex;
  flex-direction: column;
  gap: 16px;
  overflow-y: auto;
  height: 100%;
}
.debug-section {
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 10px 12px;
  background: var(--bg-surface);
}
.section-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 8px;
}
.section-title {
  font-weight: 600;
  font-size: 13px;
  color: var(--text-primary);
}
.section-hint {
  font-size: 11px;
  color: var(--text-muted);
  margin: 0;
}
.toggle-btn {
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 600;
  padding: 3px 12px;
  border-radius: 4px;
  border: 1px solid var(--border);
  background: var(--bg-secondary);
  color: var(--text-secondary);
  cursor: pointer;
  transition: all 0.2s;
}
.toggle-btn.active {
  background: var(--accent-blue);
  color: #fff;
  border-color: var(--accent-blue);
}
.toggle-btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

/* 断点命中 */
.break-hit {
  border-color: var(--accent-yellow);
  background: color-mix(in srgb, var(--accent-yellow) 8%, var(--bg-surface));
}
.break-title {
  color: var(--accent-yellow);
}
.break-badge {
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 700;
  padding: 2px 8px;
  border-radius: 3px;
  background: var(--accent-yellow);
  color: #000;
  letter-spacing: 0.5px;
}
.break-info {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin-bottom: 10px;
}
.break-field {
  display: flex;
  align-items: baseline;
  gap: 6px;
  font-size: 12px;
}
.field-label {
  font-weight: 500;
  color: var(--text-muted);
  min-width: 40px;
}
.break-field code {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--accent-blue);
}
.break-args pre {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-primary);
  background: var(--bg-primary);
  padding: 6px 8px;
  border-radius: 4px;
  margin: 4px 0 0;
  max-height: 150px;
  overflow: auto;
}
.break-actions {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.action-btn {
  font-size: 12px;
  font-weight: 600;
  padding: 6px 14px;
  border-radius: 4px;
  border: none;
  cursor: pointer;
  transition: all 0.2s;
}
.continue-btn {
  background: var(--accent-green);
  color: #fff;
}
.continue-btn:hover {
  opacity: 0.85;
}
.skip-group {
  display: flex;
  gap: 6px;
}
.skip-input {
  flex: 1;
  font-size: 11px;
  padding: 4px 8px;
  border: 1px solid var(--border);
  border-radius: 4px;
  background: var(--bg-primary);
  color: var(--text-primary);
}
.skip-btn {
  background: var(--danger);
  color: #fff;
  white-space: nowrap;
}
.skip-btn:hover {
  opacity: 0.85;
}

/* 断点管理 */
.bp-add {
  display: flex;
  gap: 6px;
  margin-bottom: 8px;
}
.bp-input {
  flex: 1;
  font-size: 12px;
  padding: 4px 8px;
  border: 1px solid var(--border);
  border-radius: 4px;
  background: var(--bg-primary);
  color: var(--text-primary);
  font-family: var(--font-mono);
}
.add-btn {
  font-size: 14px;
  font-weight: 700;
  width: 28px;
  border: 1px solid var(--accent-blue);
  background: var(--accent-blue);
  color: #fff;
  border-radius: 4px;
  cursor: pointer;
}
.add-btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.bp-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 4px 8px;
  background: var(--bg-primary);
  border-radius: 3px;
  margin-bottom: 4px;
}
.bp-pattern {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-primary);
}
.remove-btn {
  font-size: 11px;
  font-weight: 600;
  padding: 1px 6px;
  border: 1px solid var(--border);
  background: transparent;
  color: var(--danger);
  border-radius: 3px;
  cursor: pointer;
}
.remove-btn:hover {
  background: color-mix(in srgb, var(--danger) 15%, transparent);
}
.empty-hint {
  font-size: 11px;
  color: var(--text-muted);
}

/* 探查 / 求值 */
.small-btn {
  font-size: 11px;
  font-weight: 500;
  padding: 2px 10px;
  border: 1px solid var(--border);
  background: var(--bg-secondary);
  color: var(--text-secondary);
  border-radius: 3px;
  cursor: pointer;
}
.small-btn:hover:not(:disabled) {
  border-color: var(--accent-blue);
  color: var(--text-primary);
}
.small-btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.inspect-output, .eval-result pre {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-primary);
  background: var(--bg-primary);
  padding: 8px;
  border-radius: 4px;
  max-height: 250px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
.eval-input {
  width: 100%;
  font-size: 12px;
  padding: 4px 8px;
  border: 1px solid var(--border);
  border-radius: 4px;
  background: var(--bg-primary);
  color: var(--text-primary);
  font-family: var(--font-mono);
  margin-bottom: 6px;
  box-sizing: border-box;
}
.eval-result.error {
  color: var(--danger);
}
.eval-error {
  font-size: 12px;
  color: var(--danger);
}

/* 调用历史 */
.history-item {
  padding: 6px 8px;
  background: var(--bg-primary);
  border-radius: 3px;
  margin-bottom: 4px;
  border-left: 3px solid var(--accent-blue);
}
.history-item.error {
  border-left-color: var(--danger);
}
.history-item.skipped {
  border-left-color: var(--accent-yellow);
}
.history-header {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
}
.history-tool {
  font-family: var(--font-mono);
  color: var(--accent-blue);
}
.history-status {
  font-size: 10px;
  font-weight: 600;
  padding: 1px 5px;
  border-radius: 2px;
  text-transform: uppercase;
}
.history-status.ok {
  background: color-mix(in srgb, var(--accent-green) 20%, transparent);
  color: var(--accent-green);
}
.history-status.error {
  background: color-mix(in srgb, var(--danger) 20%, transparent);
  color: var(--danger);
}
.history-status.skipped {
  background: color-mix(in srgb, var(--accent-yellow) 20%, transparent);
  color: var(--accent-yellow);
}
.history-time {
  color: var(--text-muted);
  font-size: 10px;
  margin-left: auto;
}
.history-summary {
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 2px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
