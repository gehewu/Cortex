<script setup lang="ts">
import { ref, onMounted } from 'vue'

const activeTab = ref<'memory' | 'fewshot' | 'toolfeedback' | 'promptweak' | 'tokens'>('memory')

// ── 经验记忆 ──────────────────────────────────────────────────────
const memoryOverview = ref<any>({})
const solutions = ref<any[]>([])
const loadingMemory = ref(false)

async function loadMemoryOverview() {
  loadingMemory.value = true
  try {
    const res = await fetch('/api/memory/overview')
    if (res.ok) memoryOverview.value = await res.json()
  } catch { /* ignore */ }
  loadingMemory.value = false
}

async function loadSolutions() {
  loadingMemory.value = true
  try {
    const res = await fetch('/api/memory/solutions?limit=20')
    if (res.ok) {
      const data = await res.json()
      solutions.value = data.solutions || []
    }
  } catch { /* ignore */ }
  loadingMemory.value = false
}

// ── Few-Shot ──────────────────────────────────────────────────────
const fewShotExamples = ref<any[]>([])
const fewShotType = ref('')
const loadingFewShot = ref(false)

async function loadFewShot() {
  loadingFewShot.value = true
  try {
    const params = new URLSearchParams({ limit: '30' })
    if (fewShotType.value) params.set('problem_type', fewShotType.value)
    const res = await fetch(`/api/memory/few-shot?${params}`)
    if (res.ok) {
      const data = await res.json()
      fewShotExamples.value = data.examples || []
    }
  } catch { /* ignore */ }
  loadingFewShot.value = false
}

// ── 工具反馈 ──────────────────────────────────────────────────────
const toolFeedbackStats = ref<any>({})
const loadingToolFeedback = ref(false)

async function loadToolFeedback() {
  loadingToolFeedback.value = true
  try {
    const res = await fetch('/api/memory/tool-feedback')
    if (res.ok) {
      const data = await res.json()
      toolFeedbackStats.value = data.stats || {}
    }
  } catch { /* ignore */ }
  loadingToolFeedback.value = false
}

function successRate(tool: any): string {
  if (!tool || tool.total === 0) return '-'
  return ((tool.success / tool.total) * 100).toFixed(1) + '%'
}

function usefulRate(tool: any): string {
  if (!tool || tool.total === 0) return '-'
  return ((tool.useful / tool.total) * 100).toFixed(1) + '%'
}

// ── Prompt 弱点 ───────────────────────────────────────────────────
const promptWeaknesses = ref<any[]>([])
const loadingPromptWeak = ref(false)

async function loadPromptWeaknesses() {
  loadingPromptWeak.value = true
  try {
    const res = await fetch('/api/memory/prompt-weaknesses?limit=30')
    if (res.ok) {
      const data = await res.json()
      promptWeaknesses.value = data.weaknesses || []
    }
  } catch { /* ignore */ }
  loadingPromptWeak.value = false
}

// ── Token 统计 ────────────────────────────────────────────────────
const tokenStats = ref<any>({})
const tokenHistory = ref<any[]>([])
const loadingTokens = ref(false)

async function loadTokenStats() {
  loadingTokens.value = true
  try {
    const [statsRes, historyRes] = await Promise.all([
      fetch('/api/stats/tokens'),
      fetch('/api/stats/tokens/history?limit=50'),
    ])
    if (statsRes.ok) tokenStats.value = await statsRes.json()
    if (historyRes.ok) {
      const data = await historyRes.json()
      tokenHistory.value = data.records || []
    }
  } catch { /* ignore */ }
  loadingTokens.value = false
}

function fmtCost(v: number): string {
  return v < 0.01 ? `$${v.toFixed(4)}` : `$${v.toFixed(2)}`
}

// ── Tab 切换加载 ──────────────────────────────────────────────────
onMounted(async () => {
  await loadMemoryOverview()
})

async function onTabChange(tab: string) {
  activeTab.value = tab as any
  if (tab === 'memory') { await loadMemoryOverview(); await loadSolutions() }
  else if (tab === 'fewshot') await loadFewShot()
  else if (tab === 'toolfeedback') await loadToolFeedback()
  else if (tab === 'promptweak') await loadPromptWeaknesses()
  else if (tab === 'tokens') await loadTokenStats()
}
</script>

<template>
  <div class="insights-view">
    <h2>系统洞察</h2>

    <!-- Tab bar -->
    <div class="tab-bar">
      <button :class="{ active: activeTab === 'memory' }" @click="onTabChange('memory')">经验记忆</button>
      <button :class="{ active: activeTab === 'fewshot' }" @click="onTabChange('fewshot')">Few-Shot</button>
      <button :class="{ active: activeTab === 'toolfeedback' }" @click="onTabChange('toolfeedback')">工具反馈</button>
      <button :class="{ active: activeTab === 'promptweak' }" @click="onTabChange('promptweak')">Prompt 弱点</button>
      <button :class="{ active: activeTab === 'tokens' }" @click="onTabChange('tokens')">Token 统计</button>
    </div>

    <!-- ── 经验记忆 ──────────────────────────────────────────────── -->
    <div v-if="activeTab === 'memory'" class="tab-content">
      <div v-if="loadingMemory" class="empty">加载中…</div>
      <template v-else>
        <div class="stats-grid">
          <div class="stat-card">
            <div class="stat-value">{{ memoryOverview.total || 0 }}</div>
            <div class="stat-label">总条目</div>
          </div>
          <div v-for="(count, type) in memoryOverview.by_type || {}" :key="type" class="stat-card">
            <div class="stat-value">{{ count }}</div>
            <div class="stat-label">{{ type }}</div>
          </div>
        </div>

        <h3>解题记忆 <button class="sm-btn" @click="loadSolutions">加载</button></h3>
        <div v-if="solutions.length === 0" class="empty">暂无解题记忆</div>
        <div v-for="(s, i) in solutions" :key="i" class="insight-item">
          <div class="item-header">
            <span class="item-type">{{ s.metadata?.problem_type || 'unknown' }}</span>
            <span class="item-content">{{ (s.content || '').slice(0, 120) }}…</span>
          </div>
          <div v-if="s.metadata" class="item-meta">
            <span>难度: {{ s.metadata.difficulty || '-' }}</span>
            <span>轮次: {{ s.metadata.rounds || '-' }}</span>
          </div>
        </div>
      </template>
    </div>

    <!-- ── Few-Shot ──────────────────────────────────────────────── -->
    <div v-if="activeTab === 'fewshot'" class="tab-content">
      <div class="filter-row">
        <select v-model="fewShotType" @change="loadFewShot">
          <option value="">全部类型</option>
          <option value="web">Web</option>
          <option value="pwn">Pwn</option>
          <option value="crypto">Crypto</option>
          <option value="reverse">Reverse</option>
          <option value="forensics">Forensics</option>
          <option value="misc">Misc</option>
        </select>
        <button class="sm-btn" @click="loadFewShot">刷新</button>
      </div>
      <div v-if="loadingFewShot" class="empty">加载中…</div>
      <div v-else-if="fewShotExamples.length === 0" class="empty">暂无 Few-Shot 示例</div>
      <div v-for="(ex, i) in fewShotExamples" :key="i" class="insight-item">
        <div class="item-header">
          <span class="item-type">{{ ex.metadata?.problem_type || 'unknown' }}</span>
          <span class="item-content">{{ (ex.content || '').slice(0, 150) }}…</span>
        </div>
        <div v-if="ex.metadata" class="item-meta">
          <span v-if="ex.metadata.flag">Flag: {{ ex.metadata.flag }}</span>
          <span>来源: {{ ex.metadata.source || 'seed' }}</span>
        </div>
      </div>
    </div>

    <!-- ── 工具反馈 ──────────────────────────────────────────────── -->
    <div v-if="activeTab === 'toolfeedback'" class="tab-content">
      <div v-if="loadingToolFeedback" class="empty">加载中…</div>
      <template v-else>
        <div v-if="Object.keys(toolFeedbackStats).length === 0" class="empty">暂无工具反馈数据</div>
        <table v-else class="feedback-table">
          <thead>
            <tr>
              <th>工具</th>
              <th>调用次数</th>
              <th>成功</th>
              <th>成功率</th>
              <th>有用</th>
              <th>有用率</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(stats, name) in toolFeedbackStats" :key="name">
              <td class="tool-name">{{ name }}</td>
              <td>{{ stats.total }}</td>
              <td>{{ stats.success }}</td>
              <td :class="{ 'rate-good': parseFloat(successRate(stats)) >= 70, 'rate-bad': parseFloat(successRate(stats)) < 40 }">
                {{ successRate(stats) }}
              </td>
              <td>{{ stats.useful }}</td>
              <td>{{ usefulRate(stats) }}</td>
            </tr>
          </tbody>
        </table>
      </template>
    </div>

    <!-- ── Prompt 弱点 ───────────────────────────────────────────── -->
    <div v-if="activeTab === 'promptweak'" class="tab-content">
      <div v-if="loadingPromptWeak" class="empty">加载中…</div>
      <div v-else-if="promptWeaknesses.length === 0" class="empty">暂无 Prompt 弱点记录</div>
      <div v-for="(w, i) in promptWeaknesses" :key="i" class="insight-item weakness">
        <div class="item-header">
          <span class="item-type warn">{{ w.metadata?.weakness_type || 'unknown' }}</span>
          <span class="item-key">{{ w.metadata?.template_key || '' }}</span>
        </div>
        <div class="item-content">{{ (w.content || '').slice(0, 200) }}</div>
        <div v-if="w.metadata?.suggested_fix" class="item-fix">
          <strong>建议修复:</strong> {{ w.metadata.suggested_fix }}
        </div>
        <div v-if="w.metadata?.root_cause" class="item-meta">
          <span>根因: {{ w.metadata.root_cause }}</span>
        </div>
      </div>
    </div>

    <!-- ── Token 统计 ────────────────────────────────────────────── -->
    <div v-if="activeTab === 'tokens'" class="tab-content">
      <div v-if="loadingTokens" class="empty">加载中…</div>
      <template v-else>
        <div class="stats-grid">
          <div class="stat-card">
            <div class="stat-value">{{ (tokenStats.total_tokens || 0).toLocaleString() }}</div>
            <div class="stat-label">总 Token</div>
          </div>
          <div class="stat-card">
            <div class="stat-value">{{ (tokenStats.prompt_tokens || 0).toLocaleString() }}</div>
            <div class="stat-label">Prompt Token</div>
          </div>
          <div class="stat-card">
            <div class="stat-value">{{ (tokenStats.completion_tokens || 0).toLocaleString() }}</div>
            <div class="stat-label">Completion Token</div>
          </div>
          <div class="stat-card">
            <div class="stat-value">{{ fmtCost(tokenStats.cost || 0) }}</div>
            <div class="stat-label">总成本</div>
          </div>
          <div class="stat-card">
            <div class="stat-value">{{ tokenStats.call_count || 0 }}</div>
            <div class="stat-label">LLM 调用次数</div>
          </div>
          <div class="stat-card">
            <div class="stat-value">{{ tokenStats.elapsed_s ? tokenStats.elapsed_s.toFixed(1) + 's' : '-' }}</div>
            <div class="stat-label">运行时长</div>
          </div>
        </div>

        <h3>最近调用记录</h3>
        <div v-if="tokenHistory.length === 0" class="empty">暂无调用记录</div>
        <div v-for="(r, i) in tokenHistory" :key="i" class="insight-item">
          <div class="item-header">
            <span class="item-type">{{ r.model || r.llm_name || '-' }}</span>
            <span class="item-meta-inline">{{ r.prompt_tokens || 0 }}+{{ r.completion_tokens || 0 }} tokens · {{ fmtCost(r.cost || 0) }}</span>
          </div>
          <div class="item-meta">
            <span>{{ r.timestamp || '-' }}</span>
            <span v-if="r.session_id">Session: {{ r.session_id.slice(0, 8) }}</span>
          </div>
        </div>
      </template>
    </div>
  </div>
</template>

<style scoped>
.insights-view {
  padding: 24px;
  max-width: 1000px;
  overflow-y: auto;
  height: 100%;
}
.insights-view h2 {
  margin-bottom: 16px;
}
.insights-view h3 {
  font-size: 14px;
  margin: 16px 0 10px;
  display: flex;
  align-items: center;
  gap: 8px;
}

/* Tab bar */
.tab-bar {
  display: flex;
  gap: 4px;
  margin-bottom: 20px;
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 3px;
}
.tab-bar button {
  flex: 1;
  padding: 7px 12px;
  font-size: 12px;
  font-weight: 500;
  background: none;
  color: var(--text-secondary);
  border: none;
  border-radius: calc(var(--radius) - 2px);
  cursor: pointer;
  transition: all 0.15s;
  white-space: nowrap;
}
.tab-bar button:hover {
  color: var(--text-primary);
  background: var(--bg-hover);
}
.tab-bar button.active {
  color: var(--text-primary);
  background: var(--bg-primary);
  font-weight: 600;
}

.tab-content {
  min-height: 200px;
}

/* Stats grid */
.stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(130px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}
.stat-card {
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 14px;
  text-align: center;
}
.stat-value {
  font-family: var(--font-mono);
  font-size: 20px;
  font-weight: 700;
  color: var(--accent-blue);
}
.stat-label {
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 4px;
}

/* Insight items */
.insight-item {
  padding: 12px;
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  margin-bottom: 8px;
}
.insight-item.weakness {
  border-left: 3px solid var(--accent-orange);
}
.item-header {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 6px;
}
.item-type {
  background: var(--accent-blue);
  color: #fff;
  font-size: 10px;
  padding: 2px 8px;
  border-radius: 3px;
  font-weight: 600;
  text-transform: uppercase;
  white-space: nowrap;
}
.item-type.warn {
  background: var(--accent-orange);
}
.item-key {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-secondary);
  font-weight: 600;
}
.item-content {
  font-size: 13px;
  color: var(--text-primary);
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
}
.item-meta {
  display: flex;
  gap: 12px;
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 6px;
}
.item-meta-inline {
  font-size: 11px;
  color: var(--text-muted);
  font-family: var(--font-mono);
}
.item-fix {
  margin-top: 8px;
  padding: 8px;
  background: color-mix(in srgb, var(--accent-blue) 8%, var(--bg-primary));
  border-radius: 4px;
  font-size: 12px;
  line-height: 1.5;
}
.item-fix strong {
  color: var(--accent-blue);
}

/* Filter row */
.filter-row {
  display: flex;
  gap: 8px;
  margin-bottom: 12px;
  align-items: center;
}
.filter-row select {
  padding: 6px 10px;
  font-size: 12px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg-primary);
  color: var(--text-primary);
}

/* Feedback table */
.feedback-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
.feedback-table th {
  text-align: left;
  padding: 8px 12px;
  border-bottom: 2px solid var(--border);
  color: var(--text-muted);
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
}
.feedback-table td {
  padding: 8px 12px;
  border-bottom: 1px solid var(--border);
}
.feedback-table .tool-name {
  font-family: var(--font-mono);
  font-weight: 600;
  color: var(--text-primary);
}
.rate-good {
  color: #4caf50;
  font-weight: 600;
}
.rate-bad {
  color: var(--danger);
  font-weight: 600;
}

/* Small button */
.sm-btn {
  padding: 3px 10px;
  font-size: 11px;
  font-weight: 600;
  background: var(--accent-blue);
  color: #fff;
  border: none;
  border-radius: 3px;
  cursor: pointer;
}
.sm-btn:hover {
  opacity: 0.85;
}

.empty {
  text-align: center;
  color: var(--text-muted);
  font-size: 13px;
  padding: 40px;
}
</style>
