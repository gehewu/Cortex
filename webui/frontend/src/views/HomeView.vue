<script setup lang="ts">
import { useRouter } from 'vue-router'
import { onMounted, ref, computed } from 'vue'
import { useSessionStore } from '../stores/session'

const router = useRouter()
const sessionStore = useSessionStore()
const problem = ref('')
const mode = ref('ctf')
const autoMode = ref(true)
const hint = ref('')
const category = ref('')
const creating = ref(false)
const apiKey = ref('')
const apiKeySaved = ref(false)

onMounted(async () => {
  sessionStore.fetchSessions()
  // Pre-fill API key from localStorage if previously set
  const stored = localStorage.getItem('webui_api_key')
  if (stored) {
    apiKey.value = stored
    apiKeySaved.value = true
  }
})

function saveApiKey() {
  const v = apiKey.value.trim()
  if (v) {
    localStorage.setItem('webui_api_key', v)
    apiKeySaved.value = true
  } else {
    localStorage.removeItem('webui_api_key')
    apiKeySaved.value = false
  }
}

async function startSession() {
  if (!problem.value.trim() || creating.value) return
  creating.value = true
  try {
    const sid = await sessionStore.createSession(problem.value.trim(), mode.value, {
      auto_mode: autoMode.value,
      hint: hint.value.trim(),
      category: category.value.trim(),
    })
    if (sid) {
      router.push(`/session/${sid}`)
    }
  } finally {
    creating.value = false
  }
}

async function deleteSession(sid: string) {
  if (!confirm('确定删除此会话？')) return
  await sessionStore.deleteSession(sid)
}

function statusColor(s: { status: string; has_flag: boolean }): string {
  if (s.status === 'running') return 'var(--accent-blue)'
  if (s.status === 'error') return 'var(--danger)'
  if (s.has_flag || s.status === 'success') return 'var(--accent-green)'
  if (s.status === 'failed' || s.status === 'cancelled') return 'var(--accent-yellow)'
  return 'var(--text-muted)'
}
</script>

<template>
  <div class="home-view">
    <div style="text-align:center">
      <h1>Cortex</h1>
      <p>输入 CTF 题目文本，Agent 将自动识别题目类型并执行多阶段解题流程。</p>
    </div>

    <div class="problem-input-area">
      <textarea
        v-model="problem"
        placeholder="将题目描述粘贴到这里……&#10;&#10;支持结构化格式：&#10;题目: xxx&#10;题目类型: web / crypto / pwn / reverse / misc / forensics / stego / android&#10;提示: xxx&#10;题目链接: https://...&#10;描述: xxx"
      />
      <div class="mode-selector">
        <label
          :class="{ active: mode === 'ctf' }"
          @click="mode = 'ctf'"
        >
          <input type="radio" v-model="mode" value="ctf" /> CTF 解题
        </label>
        <label
          :class="{ active: mode === 'pentest' }"
          @click="mode = 'pentest'"
        >
          <input type="radio" v-model="mode" value="pentest" /> 渗透测试
        </label>
      </div>

      <!-- 自动/手动模式 -->
      <div class="option-group">
        <span class="option-label">运行模式：</span>
        <div class="mode-selector compact">
          <label
            :class="{ active: autoMode === true }"
            @click="autoMode = true"
          >
            <input type="radio" :checked="autoMode === true" @change="autoMode = true" /> 自动模式
          </label>
          <label
            :class="{ active: autoMode === false }"
            @click="autoMode = false"
          >
            <input type="radio" :checked="autoMode === false" @change="autoMode = false" /> 手动模式
          </label>
        </div>
      </div>

      <!-- 题目类型（可选） -->
      <div class="option-group">
        <span class="option-label">题目类型：</span>
        <select v-model="category" class="category-select">
          <option value="">自动识别</option>
          <option value="web">web</option>
          <option value="crypto">crypto</option>
          <option value="pwn">pwn</option>
          <option value="reverse">reverse</option>
          <option value="misc">misc</option>
          <option value="forensics">forensics</option>
          <option value="stego">stego</option>
          <option value="android">android</option>
        </select>
      </div>

      <!-- 提示（可选） -->
      <div class="option-group">
        <span class="option-label">提示：</span>
        <input
          v-model="hint"
          class="hint-input"
          placeholder="可选，题目提示或补充说明…"
        />
      </div>

      <button
        class="start-btn"
        :disabled="!problem.trim() || creating"
        @click="startSession"
      >
        {{ creating ? '创建中…' : '开始解题' }}
      </button>
    </div>

    <details class="api-key-box">
      <summary>API Key（如服务器配置了 WEBUI_API_KEY）</summary>
      <div class="api-key-row">
        <input
          v-model="apiKey"
          type="password"
          placeholder="粘贴 API Key…"
          @input="apiKeySaved = false"
        />
        <button @click="saveApiKey">
          {{ apiKeySaved ? '已保存' : '保存' }}
        </button>
      </div>
    </details>

    <div v-if="sessionStore.sessions.length > 0" class="recent-sessions">
      <h3 class="recent-title">最近会话</h3>
      <div class="session-cards">
        <div
          v-for="s in sessionStore.sessions.slice(0,5)"
          :key="s.id"
          class="session-card"
          @click="router.push(`/session/${s.id}`)"
        >
          <div class="card-header">
            <span class="status-dot" :style="{ background: statusColor(s) }" />
            <span class="card-id">{{ s.id }}</span>
            <span v-if="s.has_flag" class="card-flag-badge">Flag</span>
            <span class="card-status">{{ s.status }}</span>
          </div>
          <div v-if="s.problem" class="card-preview">{{ s.problem }}</div>
          <div class="card-actions">
            <button class="card-btn primary" @click.stop="router.push(`/session/${s.id}`)">查看</button>
            <button class="card-btn danger" @click.stop="deleteSession(s.id)">删除</button>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.api-key-box {
  width: 100%;
  max-width: 700px;
  font-size: 13px;
  color: var(--text-muted);
}
.api-key-box summary {
  cursor: pointer;
  padding: 6px 0;
  user-select: none;
}
.api-key-row {
  display: flex;
  gap: 8px;
  margin-top: 6px;
}
.api-key-row input {
  flex: 1;
  padding: 6px 10px;
  font-family: var(--font-mono);
  font-size: 12px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg-surface);
  color: var(--text-primary);
  outline: none;
}
.api-key-row input:focus {
  border-color: var(--accent-blue);
}
.api-key-row button {
  padding: 6px 16px;
  font-size: 12px;
  font-weight: 600;
  background: var(--bg-surface);
  color: var(--text-primary);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  cursor: pointer;
}
.api-key-row button:hover {
  background: var(--bg-hover);
}

.mode-selector {
  display: flex;
  gap: 12px;
  width: 100%;
  max-width: 700px;
  margin: 6px 0;
}
.mode-selector label {
  flex: 1;
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 8px 14px;
  font-size: 13px;
  font-weight: 500;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg-surface);
  cursor: pointer;
  user-select: none;
  transition: all 0.15s;
}
.mode-selector label:hover {
  background: var(--bg-hover);
}
.mode-selector label.active {
  border-color: var(--accent-blue);
  background: color-mix(in srgb, var(--accent-blue) 10%, var(--bg-surface));
}
.mode-selector label.disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
.mode-selector.compact label {
  padding: 6px 12px;
  font-size: 12px;
}
.mode-selector input { display: none; }

.option-group {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  max-width: 700px;
  margin: 2px 0;
}
.option-group .mode-selector {
  margin: 0;
  flex: 1;
}
.option-label {
  font-size: 12px;
  color: var(--text-muted);
  min-width: 84px;
  flex-shrink: 0;
}
.category-select,
.hint-input {
  flex: 1;
  padding: 6px 12px;
  font-size: 12px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg-surface);
  color: var(--text-primary);
  outline: none;
}
.category-select:focus,
.hint-input:focus {
  border-color: var(--accent-blue);
}
.category-select {
  max-width: 200px;
}

/* ── 最近会话卡片 ── */
.recent-sessions {
  width: 100%;
  max-width: 700px;
  margin-top: 20px;
}
.recent-title {
  color: var(--text-muted);
  margin-bottom: 10px;
  font-size: 13px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.session-cards {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.session-card {
  padding: 12px 14px;
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  cursor: pointer;
  transition: all 0.15s;
}
.session-card:hover {
  background: var(--bg-hover);
  border-color: var(--accent-blue);
  transform: translateY(-1px);
  box-shadow: var(--shadow);
}
.card-header {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 6px;
}
.card-id {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-secondary);
  font-weight: 600;
}
.card-flag-badge {
  font-size: 10px;
  padding: 1px 6px;
  background: var(--accent-green);
  color: #fff;
  border-radius: 3px;
  font-weight: 600;
}
.card-status {
  margin-left: auto;
  font-size: 11px;
  color: var(--text-muted);
  text-transform: capitalize;
}
.card-preview {
  font-size: 12px;
  color: var(--text-secondary);
  line-height: 1.4;
  margin-bottom: 8px;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  word-break: break-word;
}
.card-actions {
  display: flex;
  gap: 6px;
  justify-content: flex-end;
}
.card-btn {
  padding: 3px 10px;
  font-size: 11px;
  font-weight: 500;
  background: transparent;
  border: 1px solid var(--border);
  border-radius: 3px;
  color: var(--text-secondary);
  cursor: pointer;
  transition: all 0.15s;
}
.card-btn:hover {
  background: var(--bg-hover);
}
.card-btn.primary {
  color: var(--accent-blue);
  border-color: var(--accent-blue);
}
.card-btn.primary:hover {
  background: var(--accent-blue);
  color: #fff;
}
.card-btn.danger {
  color: var(--danger);
  border-color: var(--danger);
}
.card-btn.danger:hover {
  background: var(--danger);
  color: #fff;
}
</style>
