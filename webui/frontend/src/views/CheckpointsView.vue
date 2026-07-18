<script setup lang="ts">
import { ref, onMounted, computed } from 'vue'
import { useRouter } from 'vue-router'

interface Checkpoint {
  file: string
  path: string
  mode: string
  step_count: number
  phase: string
  summary: string
  created_at: number
}

interface CheckpointDetail {
  filename: string
  size: number
  meta: {
    mode: string
    step_count: number
    phase: string
    summary: string
    created_at: number
    problem_preview?: string
    [k: string]: any
  }
  agent_state: {
    step_count: number
    current_phase: string
    findings_count: number
    targets_count: number
    credentials_count: number
  }
  memory: {
    history_count: number
    journal_count: number
  }
}

const router = useRouter()

const checkpoints = ref<Checkpoint[]>([])
const loading = ref(false)
const errorMsg = ref('')
const modeFilter = ref('')

const selected = ref<CheckpointDetail | null>(null)
const detailLoading = ref(false)
const detailError = ref('')
const restoreMessage = ref('')
const restoring = ref(false)

const filteredCheckpoints = computed(() => {
  if (!modeFilter.value) return checkpoints.value
  return checkpoints.value.filter(c => c.mode === modeFilter.value)
})

onMounted(() => {
  loadList()
})

async function loadList() {
  loading.value = true
  errorMsg.value = ''
  try {
    const res = await fetch('/api/checkpoints')
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    checkpoints.value = data.checkpoints || []
  } catch (e: any) {
    errorMsg.value = e?.message || String(e)
    checkpoints.value = []
  } finally {
    loading.value = false
  }
}

async function viewDetail(cp: Checkpoint) {
  detailLoading.value = true
  detailError.value = ''
  restoreMessage.value = ''
  selected.value = null
  try {
    const res = await fetch(`/api/checkpoints/${encodeURIComponent(cp.file)}`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    selected.value = await res.json()
  } catch (e: any) {
    detailError.value = e?.message || String(e)
  } finally {
    detailLoading.value = false
  }
}

function closeDetail() {
  selected.value = null
  detailError.value = ''
  restoreMessage.value = ''
}

async function deleteCheckpoint(cp: Checkpoint) {
  if (!confirm(`确定要删除此 checkpoint 吗？\n\n${cp.file}\n步数: ${cp.step_count} | 阶段: ${cp.phase || '-'}\n摘要: ${(cp.summary || '').slice(0, 60)}`)) return
  try {
    const res = await fetch(`/api/checkpoints/${encodeURIComponent(cp.file)}`, {
      method: 'DELETE',
    })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    if (selected.value?.filename === cp.file) {
      closeDetail()
    }
    await loadList()
  } catch (e: any) {
    alert(`删除失败: ${e?.message || e}`)
  }
}

async function restoreCheckpoint(cp: Checkpoint) {
  if (!confirm(`将基于此 checkpoint 创建新会话并恢复。\n\n${cp.file}\n\n继续？`)) return
  restoring.value = true
  restoreMessage.value = ''
  try {
    const res = await fetch(`/api/checkpoints/${encodeURIComponent(cp.file)}/restore`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    restoreMessage.value = `已标记 session ${data.session_id}，正在跳转...`
    // 等待后端写入完成，跳转到会话页
    setTimeout(() => {
      router.push(`/session/${data.session_id}`)
    }, 800)
  } catch (e: any) {
    restoreMessage.value = `失败: ${e?.message || e}`
  } finally {
    restoring.value = false
  }
}

function formatTime(ts: number) {
  if (!ts) return '-'
  return new Date(ts * 1000).toLocaleString('zh-CN')
}

function formatSize(bytes: number) {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`
}
</script>

<template>
  <div class="cp-view">
    <h2>Checkpoint 管理</h2>
    <p class="cp-sub">查看 / 删除 / 恢复 SolveAgent 断点存档</p>

    <div class="cp-toolbar">
      <label class="cp-field">
        <span>模式:</span>
        <select v-model="modeFilter">
          <option value="">全部</option>
          <option value="ctf">ctf</option>
          <option value="pentest">pentest</option>
        </select>
      </label>
      <span class="cp-count">共 {{ filteredCheckpoints.length }} 个</span>
      <button class="cp-btn" @click="loadList" :disabled="loading">刷新</button>
    </div>

    <p v-if="errorMsg" class="cp-error">加载失败: {{ errorMsg }}</p>

    <div v-if="loading" class="cp-empty">加载中…</div>
    <div v-else-if="filteredCheckpoints.length === 0" class="cp-empty">
      暂无 checkpoint
    </div>
    <div v-else class="cp-list">
      <div
        v-for="cp in filteredCheckpoints"
        :key="cp.file"
        class="cp-item"
        :class="{ active: selected?.filename === cp.file }"
        @click="viewDetail(cp)"
      >
        <div class="cp-item-head">
          <span class="cp-mode" :class="cp.mode">{{ cp.mode }}</span>
          <span class="cp-step">步 {{ cp.step_count }}</span>
          <span v-if="cp.phase" class="cp-phase">{{ cp.phase }}</span>
          <button
            class="cp-del"
            title="删除"
            @click.stop="deleteCheckpoint(cp)"
          >×</button>
        </div>
        <div class="cp-file">{{ cp.file }}</div>
        <div v-if="cp.summary" class="cp-summary">{{ cp.summary }}</div>
        <div class="cp-time">{{ formatTime(cp.created_at) }}</div>
      </div>
    </div>

    <!-- 详情面板 -->
    <div v-if="selected || detailLoading" class="cp-detail-mask" @click="closeDetail">
      <div class="cp-detail" @click.stop>
        <div class="cp-detail-header">
          <h3>Checkpoint 详情</h3>
          <button class="cp-close" @click="closeDetail">×</button>
        </div>
        <div v-if="detailLoading" class="cp-detail-loading">加载中…</div>
        <div v-else-if="detailError" class="cp-detail-error">{{ detailError }}</div>
        <div v-else-if="selected" class="cp-detail-body">
          <div class="cp-row">
            <label>文件</label>
            <code>{{ selected.filename }}</code>
          </div>
          <div class="cp-row">
            <label>大小</label>
            <span>{{ formatSize(selected.size) }}</span>
          </div>
          <div class="cp-row">
            <label>模式</label>
            <span class="cp-mode" :class="selected.meta.mode">{{ selected.meta.mode }}</span>
          </div>
          <div class="cp-row">
            <label>步数</label>
            <span>{{ selected.meta.step_count }} 步</span>
          </div>
          <div class="cp-row">
            <label>阶段</label>
            <span>{{ selected.meta.phase || '-' }}</span>
          </div>
          <div class="cp-row">
            <label>创建时间</label>
            <span>{{ formatTime(selected.meta.created_at) }}</span>
          </div>
          <div v-if="selected.meta.summary" class="cp-row">
            <label>摘要</label>
            <span>{{ selected.meta.summary }}</span>
          </div>
          <div v-if="selected.meta.problem_preview" class="cp-row">
            <label>题目预览</label>
            <pre>{{ selected.meta.problem_preview }}</pre>
          </div>

          <h4>Agent 状态</h4>
          <div class="cp-stats">
            <div class="cp-stat">
              <div class="cp-stat-num">{{ selected.agent_state.findings_count }}</div>
              <div class="cp-stat-lbl">漏洞发现</div>
            </div>
            <div class="cp-stat">
              <div class="cp-stat-num">{{ selected.agent_state.targets_count }}</div>
              <div class="cp-stat-lbl">目标</div>
            </div>
            <div class="cp-stat">
              <div class="cp-stat-num">{{ selected.agent_state.credentials_count }}</div>
              <div class="cp-stat-lbl">凭据</div>
            </div>
            <div class="cp-stat">
              <div class="cp-stat-num">{{ selected.memory.history_count }}</div>
              <div class="cp-stat-lbl">历史步</div>
            </div>
            <div class="cp-stat">
              <div class="cp-stat-num">{{ selected.memory.journal_count }}</div>
              <div class="cp-stat-lbl">日志</div>
            </div>
          </div>

          <p v-if="restoreMessage" class="cp-restore-msg">{{ restoreMessage }}</p>
        </div>
        <div v-if="selected" class="cp-detail-footer">
          <button
            class="cp-btn primary"
            @click="restoreCheckpoint({ file: selected.filename } as Checkpoint)"
            :disabled="restoring"
          >{{ restoring ? '恢复中…' : '恢复此 Checkpoint' }}</button>
          <button
            class="cp-btn danger"
            @click="deleteCheckpoint({ file: selected.filename } as Checkpoint)"
          >删除</button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.cp-view {
  padding: 24px;
  max-width: 900px;
  overflow-y: auto;
  height: 100%;
}
.cp-view h2 {
  margin-bottom: 4px;
}
.cp-sub {
  color: var(--text-muted);
  font-size: 13px;
  margin-bottom: 20px;
}
.cp-toolbar {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 16px;
  padding: 12px 16px;
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
}
.cp-field {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--text-muted);
}
.cp-field select {
  padding: 4px 8px;
  font-size: 12px;
  border: 1px solid var(--border);
  border-radius: 3px;
  background: var(--bg-primary);
  color: var(--text-primary);
  outline: none;
}
.cp-count {
  font-size: 12px;
  color: var(--text-muted);
}
.cp-btn {
  margin-left: auto;
  padding: 6px 14px;
  font-size: 12px;
  background: var(--bg-primary);
  color: var(--text-primary);
  border: 1px solid var(--border);
  border-radius: 3px;
  cursor: pointer;
}
.cp-btn:hover:not(:disabled) {
  border-color: var(--accent-blue);
}
.cp-btn.primary {
  background: var(--accent-blue);
  color: #fff;
  border-color: var(--accent-blue);
  font-weight: 600;
}
.cp-btn.danger {
  background: var(--danger);
  color: #fff;
  border-color: var(--danger);
}
.cp-btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.cp-error {
  color: var(--danger);
  font-size: 13px;
  margin-bottom: 12px;
  padding: 8px 12px;
  background: color-mix(in srgb, var(--danger) 10%, var(--bg-primary));
  border-radius: 3px;
}
.cp-empty {
  text-align: center;
  color: var(--text-muted);
  font-size: 13px;
  padding: 32px;
}
.cp-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.cp-item {
  padding: 12px 16px;
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-left-width: 3px;
  border-left-color: var(--accent-blue);
  border-radius: var(--radius);
  cursor: pointer;
  transition: background 0.1s;
}
.cp-item:hover {
  background: var(--bg-hover);
}
.cp-item.active {
  background: color-mix(in srgb, var(--accent-blue) 12%, var(--bg-surface));
  border-color: var(--accent-blue);
  border-left-color: var(--accent-blue);
}
.cp-item-head {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 6px;
}
.cp-mode {
  padding: 1px 8px;
  font-size: 10px;
  font-weight: 700;
  border-radius: 3px;
  color: #fff;
  text-transform: uppercase;
}
.cp-mode.ctf {
  background: var(--accent-blue);
}
.cp-mode.pentest {
  background: var(--accent-orange, #f59e0b);
}
.cp-step {
  font-size: 11px;
  color: var(--text-muted);
  font-family: var(--font-mono);
}
.cp-phase {
  font-size: 11px;
  padding: 1px 6px;
  background: var(--bg-hover);
  color: var(--text-secondary);
  border-radius: 3px;
}
.cp-del {
  margin-left: auto;
  width: 24px;
  height: 24px;
  padding: 0;
  font-size: 16px;
  background: transparent;
  color: var(--text-muted);
  border: 1px solid var(--border);
  border-radius: 3px;
  cursor: pointer;
  line-height: 1;
}
.cp-del:hover {
  background: var(--danger);
  color: #fff;
  border-color: var(--danger);
}
.cp-file {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-secondary);
  margin-bottom: 4px;
  word-break: break-all;
}
.cp-summary {
  font-size: 12px;
  color: var(--text-primary);
  line-height: 1.4;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  word-break: break-word;
}
.cp-time {
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 4px;
  font-family: var(--font-mono);
}

/* 详情面板 */
.cp-detail-mask {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.5);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 1000;
}
.cp-detail {
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  width: 700px;
  max-width: 90vw;
  max-height: 85vh;
  display: flex;
  flex-direction: column;
}
.cp-detail-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 12px 16px;
  border-bottom: 1px solid var(--border);
}
.cp-detail-header h3 {
  font-size: 14px;
  margin: 0;
}
.cp-close {
  width: 32px;
  height: 32px;
  padding: 0;
  font-size: 20px;
  background: transparent;
  color: var(--text-muted);
  border: none;
  border-radius: 3px;
  cursor: pointer;
}
.cp-close:hover {
  background: var(--bg-hover);
}
.cp-detail-loading,
.cp-detail-error {
  padding: 24px;
  text-align: center;
  color: var(--text-muted);
  font-size: 13px;
}
.cp-detail-error {
  color: var(--danger);
}
.cp-detail-body {
  padding: 16px;
  overflow-y: auto;
  flex: 1;
}
.cp-detail-body h4 {
  font-size: 13px;
  margin: 16px 0 8px;
  color: var(--text-secondary);
}
.cp-row {
  display: flex;
  gap: 12px;
  margin-bottom: 8px;
  font-size: 13px;
  align-items: flex-start;
}
.cp-row label {
  min-width: 80px;
  color: var(--text-muted);
  font-weight: 500;
  flex-shrink: 0;
}
.cp-row code {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  word-break: break-all;
}
.cp-row pre {
  flex: 1;
  margin: 0;
  padding: 8px;
  background: var(--bg-primary);
  border: 1px solid var(--border);
  border-radius: 3px;
  font-family: var(--font-mono);
  font-size: 11px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 160px;
  overflow-y: auto;
}
.cp-stats {
  display: grid;
  grid-template-columns: repeat(5, 1fr);
  gap: 8px;
  margin-top: 8px;
}
.cp-stat {
  padding: 10px;
  background: var(--bg-primary);
  border: 1px solid var(--border);
  border-radius: 3px;
  text-align: center;
}
.cp-stat-num {
  font-size: 20px;
  font-weight: 700;
  color: var(--accent-blue);
}
.cp-stat-lbl {
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 2px;
}
.cp-restore-msg {
  margin-top: 12px;
  padding: 8px 12px;
  background: var(--bg-primary);
  border: 1px solid var(--accent-blue);
  border-radius: 3px;
  font-size: 12px;
  color: var(--accent-blue);
}
.cp-detail-footer {
  display: flex;
  gap: 8px;
  padding: 12px 16px;
  border-top: 1px solid var(--border);
}
.cp-detail-footer .cp-btn {
  margin-left: 0;
}
.cp-detail-footer .cp-btn.danger {
  margin-left: auto;
}
</style>
