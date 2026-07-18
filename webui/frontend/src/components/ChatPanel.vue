<script setup lang="ts">
import { ref, computed, watch, nextTick } from 'vue'
import type { ChatEntry } from '../types/messages'

const props = defineProps<{
  entries: ChatEntry[]
}>()

const scroller = ref<HTMLElement | null>(null)
const expandedSteps = ref<Set<number>>(new Set())
// 控制 tool_call 的参数面板是否展开
const expandedToolCalls = ref<Set<string>>(new Set())
// 控制 tool_result 的 raw 预览是否展开
const expandedRawPreviews = ref<Set<string>>(new Set())

// 按 step 分组（step 0 表示系统消息，归到 step 0 组）
const stepGroups = computed(() => {
  const groups: { step: number; entries: ChatEntry[] }[] = []
  for (const entry of props.entries) {
    const step = entry.step ?? 0
    let group = groups[groups.length - 1]
    if (!group || group.step !== step) {
      group = { step, entries: [] }
      groups.push(group)
    }
    group.entries.push(entry)
  }
  return groups
})

// Agent 颜色映射（保证每个 Agent 视觉上可区分）
const AGENT_COLORS: Record<string, string> = {
  commander: '#7c3aed',  // 紫色
  recon: '#0ea5e9',      // 蓝色
  exploit: '#ef4444',    // 红色
  analysis: '#10b981',   // 绿色
  tool: '#f59e0b',       // 橙色
  system: '#6b7280',     // 灰色
}

function agentColor(agent?: string): string {
  if (!agent) return AGENT_COLORS.system
  return AGENT_COLORS[agent] || '#3b82f6'
}

function agentLabel(agent?: string): string {
  if (!agent || agent === 'system') return 'System'
  const map: Record<string, string> = {
    commander: 'Commander',
    recon: 'ReconAgent',
    exploit: 'ExploitAgent',
    analysis: 'AnalysisAgent',
  }
  return map[agent] || agent
}

function agentInitial(agent?: string): string {
  if (!agent || agent === 'system') return 'S'
  return agent.charAt(0).toUpperCase()
}

function toolArgsPreview(args?: Record<string, unknown>): string {
  if (!args) return ''
  try {
    return JSON.stringify(args, null, 2)
  } catch {
    return String(args)
  }
}

// Auto-expand newest step
watch(() => props.entries.length, () => {
  if (stepGroups.value.length > 0) {
    const lastStep = stepGroups.value[stepGroups.value.length - 1].step
    expandedSteps.value.add(lastStep)
  }
  scrollToBottom()
})

// Expand all steps on first load
watch(stepGroups, (groups) => {
  for (const g of groups) {
    expandedSteps.value.add(g.step)
  }
}, { once: true })

function scrollToBottom() {
  nextTick(() => {
    if (scroller.value) {
      scroller.value.scrollTop = scroller.value.scrollHeight
    }
  })
}

function toggleStep(step: number) {
  if (expandedSteps.value.has(step)) {
    expandedSteps.value.delete(step)
  } else {
    expandedSteps.value.add(step)
  }
}

function toggleToolArgs(entryId: string) {
  if (expandedToolCalls.value.has(entryId)) {
    expandedToolCalls.value.delete(entryId)
  } else {
    expandedToolCalls.value.add(entryId)
  }
}

function toggleRawPreview(entryId: string) {
  if (expandedRawPreviews.value.has(entryId)) {
    expandedRawPreviews.value.delete(entryId)
  } else {
    expandedRawPreviews.value.add(entryId)
  }
}

function statusIcon(status?: string): string {
  if (status === 'ok') return '✓'
  if (status === 'error') return '✗'
  if (status === 'timeout') return '⏱'
  return '·'
}
</script>

<template>
  <div ref="scroller" class="chat-panel">
    <template v-for="group in stepGroups" :key="group.step">
      <!-- Step header (collapsible) -->
      <div
        v-if="group.step > 0"
        class="step-header"
        :class="{ collapsed: !expandedSteps.has(group.step) }"
        @click="toggleStep(group.step)"
      >
        <span class="step-arrow">{{ expandedSteps.has(group.step) ? '▼' : '▶' }}</span>
        Round {{ group.step }}
        <span class="step-count">{{ group.entries.length }} 条消息</span>
      </div>

      <!-- Step entries -->
      <template v-if="expandedSteps.has(group.step) || group.step === 0">
        <!-- 阶段标记条带 (start/end/info) -->
        <div
          v-if="entry.kind === 'phase_start' || entry.kind === 'phase_end' || entry.kind === 'phase_info'"
          v-for="entry in group.entries"
          :key="entry.id"
          class="chat-entry"
          :class="entry.kind"
          :style="{ borderLeftColor: agentColor(entry.agent) }"
        >
          <div class="phase-line">
            <span class="phase-marker" :style="{ background: agentColor(entry.agent) }">
              {{ entry.kind === 'phase_start' ? '▶' : entry.kind === 'phase_end' ? '■' : '·' }}
            </span>
            <span class="phase-agent" :style="{ color: agentColor(entry.agent) }">
              {{ agentLabel(entry.agent) }}
            </span>
            <span class="phase-title">{{ entry.content }}</span>
          </div>
        </div>

        <!-- LLM 思考 -->
        <div
          v-if="entry.kind === 'think'"
          v-for="entry in group.entries"
          :key="entry.id"
          class="chat-entry think"
          :style="{ borderLeftColor: agentColor(entry.agent) }"
        >
          <div v-if="entry.agent" class="entry-agent">
            <span class="agent-avatar" :style="{ background: agentColor(entry.agent) }">
              {{ agentInitial(entry.agent) }}
            </span>
            <span class="agent-name" :style="{ color: agentColor(entry.agent) }">
              {{ agentLabel(entry.agent) }}
            </span>
            <span v-if="entry.step" class="entry-step">step {{ entry.step }}</span>
          </div>
          <div class="entry-content">{{ entry.content }}</div>
        </div>

        <!-- 工具调用 -->
        <div
          v-if="entry.kind === 'tool_call'"
          v-for="entry in group.entries"
          :key="entry.id"
          class="chat-entry tool_call"
          :style="{ borderLeftColor: agentColor(entry.agent) }"
        >
          <div class="tool-line">
            <span class="tool-icon" :style="{ background: agentColor(entry.agent) }">🔧</span>
            <span class="tool-agent" :style="{ color: agentColor(entry.agent) }">
              {{ agentLabel(entry.agent) }}
            </span>
            <span class="tool-name">{{ entry.toolName || entry.content }}</span>
            <span v-if="entry.step" class="entry-step">step {{ entry.step }}</span>
            <button
              v-if="entry.toolArgs && Object.keys(entry.toolArgs).length > 0"
              class="tool-toggle"
              @click="toggleToolArgs(entry.id)"
            >
              {{ expandedToolCalls.has(entry.id) ? '▾ 收起参数' : '▸ 展开参数' }}
            </button>
          </div>
          <pre v-if="expandedToolCalls.has(entry.id) && entry.toolArgs" class="tool-args">{{ toolArgsPreview(entry.toolArgs) }}</pre>
        </div>

        <!-- 工具结果 -->
        <div
          v-if="entry.kind === 'tool_result'"
          v-for="entry in group.entries"
          :key="entry.id"
          class="chat-entry tool_result"
          :class="{ 'tool_result_error': entry.toolStatus === 'error', 'tool_result_timeout': entry.toolStatus === 'timeout' }"
        >
          <div class="tool-line">
            <span class="tool-marker">{{ statusIcon(entry.toolStatus) }}</span>
            <span class="tool-name">↳ {{ entry.toolName }}</span>
            <span class="tool-summary">{{ entry.content }}</span>
            <button
              v-if="entry.rawPreview"
              class="tool-toggle"
              @click="toggleRawPreview(entry.id)"
            >
              {{ expandedRawPreviews.has(entry.id) ? '▾ 收起输出' : '▸ 展开输出' }}
            </button>
          </div>
          <pre v-if="expandedRawPreviews.has(entry.id) && entry.rawPreview" class="tool-args">{{ entry.rawPreview }}</pre>
        </div>

        <!-- 日志 / 其他 -->
        <div
          v-if="entry.kind === 'log' || entry.kind === 'breaker' || entry.kind === 'verification' || entry.kind === 'credential' || entry.kind === 'cost' || entry.kind === 'stuck' || entry.kind === 'flag' || entry.kind === 'done' || entry.kind === 'error' || entry.kind === 'system'"
          v-for="entry in group.entries"
          :key="entry.id"
          class="chat-entry"
          :class="entry.kind"
        >
          <div v-if="entry.kind === 'log' && (entry.raw as any)?.logger" class="entry-logger">
            {{ (entry.raw as any).logger }}
          </div>
          <div class="entry-content">{{ entry.content }}</div>
        </div>
      </template>
    </template>

    <div v-if="stepGroups.length === 0" class="empty-state">
      等待 Agent 输出…
    </div>
  </div>
</template>

<style scoped>
.step-header {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 6px 12px;
  margin: 8px 0 4px;
  font-size: 12px;
  font-weight: 600;
  color: var(--text-secondary);
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  cursor: pointer;
  user-select: none;
  transition: background 0.15s;
}
.step-header:hover {
  background: var(--bg-hover);
}
.step-header.collapsed {
  opacity: 0.6;
}
.step-arrow {
  font-size: 10px;
  width: 12px;
}
.step-count {
  margin-left: auto;
  font-weight: 400;
  font-size: 11px;
  color: var(--text-muted);
}

.entry-logger {
  font-size: 10px;
  font-weight: 500;
  color: var(--text-muted);
  margin-bottom: 2px;
}

.entry-step {
  margin-left: 6px;
  font-size: 10px;
  color: var(--text-muted);
  font-weight: 400;
}

/* ── Agent 标识 ── */
.entry-agent {
  font-size: 11px;
  font-weight: 600;
  margin-bottom: 4px;
  letter-spacing: 0.02em;
  display: flex;
  align-items: center;
  gap: 6px;
}
.agent-avatar {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 18px;
  height: 18px;
  border-radius: 50%;
  color: #fff;
  font-size: 10px;
  font-weight: 700;
  flex-shrink: 0;
  text-transform: uppercase;
}
.agent-name {
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.02em;
}

/* ── 阶段条带 ── */
.chat-entry.phase_start,
.chat-entry.phase_end,
.chat-entry.phase_info {
  padding: 6px 12px;
  margin: 4px 0;
  background: var(--bg-surface);
  border-left: 3px solid var(--accent-blue);
  border-radius: 0 var(--radius) var(--radius) 0;
}
.chat-entry.phase_end {
  background: color-mix(in srgb, var(--accent-green) 6%, var(--bg-surface));
}
.chat-entry.phase_info {
  opacity: 0.85;
  font-size: 12px;
}
.phase-line {
  display: flex;
  align-items: center;
  gap: 8px;
}
.phase-marker {
  display: inline-flex;
  width: 18px;
  height: 18px;
  align-items: center;
  justify-content: center;
  border-radius: 50%;
  color: #fff;
  font-size: 10px;
  font-weight: 700;
  flex-shrink: 0;
}
.phase-agent {
  font-size: 11px;
  font-weight: 700;
  flex-shrink: 0;
}
.phase-title {
  font-size: 12px;
  color: var(--text-secondary);
}

/* ── LLM 思考 ── */
.chat-entry.think {
  border-left: 3px solid var(--accent-blue);
}
.chat-entry .entry-content {
  white-space: pre-wrap;
  word-break: break-word;
  font-family: var(--font-mono, monospace);
  font-size: 12px;
  line-height: 1.5;
}

/* ── 工具调用 ── */
.chat-entry.tool_call {
  background: color-mix(in srgb, #f59e0b 5%, var(--bg-primary));
  border-left: 3px solid #f59e0b;
}
.tool-line {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.tool-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 18px;
  height: 18px;
  border-radius: 4px;
  color: #fff;
  font-size: 10px;
  flex-shrink: 0;
}
.tool-marker {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 18px;
  height: 18px;
  font-size: 13px;
  font-weight: 700;
  flex-shrink: 0;
}
.tool-agent {
  font-size: 11px;
  font-weight: 700;
}
.tool-name {
  font-size: 12px;
  font-weight: 600;
  font-family: var(--font-mono, monospace);
  color: var(--text-primary);
}
.tool-summary {
  font-size: 12px;
  color: var(--text-secondary);
  flex: 1;
  min-width: 0;
}
.tool-toggle {
  margin-left: auto;
  padding: 2px 6px;
  font-size: 10px;
  background: transparent;
  border: 1px solid var(--border);
  border-radius: 3px;
  cursor: pointer;
  color: var(--text-muted);
  transition: all 0.15s;
}
.tool-toggle:hover {
  background: var(--bg-hover);
  color: var(--text-primary);
}
.tool-args {
  margin: 6px 0 0 24px;
  padding: 8px 10px;
  font-size: 11px;
  font-family: var(--font-mono, monospace);
  background: var(--bg-primary);
  border: 1px solid var(--border);
  border-radius: 3px;
  max-height: 200px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
  color: var(--text-secondary);
}

/* ── 工具结果 ── */
.chat-entry.tool_result {
  background: var(--bg-surface);
  border-left: 3px solid var(--accent-green);
  padding: 6px 12px;
  margin: 2px 0 2px 24px;
}
.chat-entry.tool_result .tool-marker {
  color: var(--accent-green);
}
.chat-entry.tool_result.tool_result_error {
  border-left-color: var(--danger);
  background: color-mix(in srgb, var(--danger) 5%, var(--bg-surface));
}
.chat-entry.tool_result.tool_result_error .tool-marker {
  color: var(--danger);
}
.chat-entry.tool_result.tool_result_timeout {
  border-left-color: var(--accent-yellow);
  background: color-mix(in srgb, var(--accent-yellow) 5%, var(--bg-surface));
}
.chat-entry.tool_result.tool_result_timeout .tool-marker {
  color: var(--accent-yellow);
}

/* ── 升级功能事件样式 (P0-P2) ── */
.chat-entry.breaker {
  background: color-mix(in srgb, var(--danger) 8%, var(--bg-primary));
  border-left: 3px solid var(--danger);
}
.chat-entry.verification {
  background: color-mix(in srgb, var(--accent-blue) 6%, var(--bg-primary));
  border-left: 3px solid var(--accent-blue);
}
.chat-entry.credential {
  background: color-mix(in srgb, var(--accent-yellow) 8%, var(--bg-primary));
  border-left: 3px solid var(--accent-yellow);
}
.chat-entry.cost {
  background: color-mix(in srgb, var(--accent-orange, #ff9800) 8%, var(--bg-primary));
  border-left: 3px solid var(--accent-orange, #ff9800);
}
.chat-entry.stuck {
  background: color-mix(in srgb, #9c27b0 8%, var(--bg-primary));
  border-left: 3px solid #9c27b0;
}
</style>
