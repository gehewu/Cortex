<script setup lang="ts">
import { onMounted, onUnmounted, ref, computed } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { useSessionStore } from './stores/session'
import { useWebSocketStore } from './stores/websocket'

const router = useRouter()
const route = useRoute()
const sessionStore = useSessionStore()
const wsStore = useWebSocketStore()

// Token stats polling (only during active session)
const tokenStats = ref({ total_tokens: 0, cost: 0, call_count: 0 })
let tokenTimer: ReturnType<typeof setInterval> | null = null

// ── 主题切换（暗色默认，localStorage 持久化） ──
type Theme = 'dark' | 'light'
const theme = ref<Theme>('dark')

function applyTheme(t: Theme) {
  document.documentElement.setAttribute('data-theme', t)
}

function toggleTheme() {
  theme.value = theme.value === 'dark' ? 'light' : 'dark'
  localStorage.setItem('cortex-theme', theme.value)
  applyTheme(theme.value)
}

// 重连提示条可见性
const showBanner = computed(() => {
  if (!route.path.startsWith('/session/')) return false
  const p = wsStore.reconnectPhase
  return p === 'reconnecting' || p === 'gave_up' || p === 'failed'
    || (p === 'connecting' && wsStore.reconnectAttempts > 0)
})

const bannerInfo = computed(() => {
  const p = wsStore.reconnectPhase
  if (p === 'reconnecting') {
    return {
      kind: 'reconnecting' as const,
      text: `连接已断开，正在重连 (${wsStore.reconnectAttempts}/${wsStore.maxReconnectAttempts}) — ${(wsStore.nextRetryIn / 1000).toFixed(0)} 秒后重试`,
      closable: false,
    }
  }
  if (p === 'gave_up') {
    return {
      kind: 'gave_up' as const,
      text: `重连失败（已达最大重试次数 ${wsStore.maxReconnectAttempts}）— 可点击手动重连`,
      closable: true,
    }
  }
  if (p === 'failed') {
    return {
      kind: 'failed' as const,
      text: '连接失败',
      closable: true,
    }
  }
  return null
})

onMounted(() => {
  // 读取 localStorage，默认暗色
  const saved = localStorage.getItem('cortex-theme') as Theme | null
  theme.value = saved ?? 'dark'
  applyTheme(theme.value)

  sessionStore.fetchSessions()

  // Poll token stats every 3s during active solving
  tokenTimer = setInterval(async () => {
    if (route.path.startsWith('/session/')) {
      try {
        const res = await fetch('/api/stats/tokens')
        if (res.ok) tokenStats.value = await res.json()
      } catch {}
    }
  }, 3000)
})

onUnmounted(() => {
  if (tokenTimer) clearInterval(tokenTimer)
})

function statusColor(s: { status: string; has_flag: boolean }): string {
  if (s.status === 'running') return 'var(--accent-blue)'
  if (s.status === 'error') return 'var(--danger)'
  if (s.has_flag || s.status === 'success') return 'var(--accent-green)'
  if (s.status === 'failed' || s.status === 'cancelled') return 'var(--accent-yellow)'
  return 'var(--text-muted)'
}

function formatCost(cost: number): string {
  if (cost < 0.01) return '$<0.01'
  return `$${cost.toFixed(4)}`
}

function formatTime(ts: number): string {
  if (!ts) return ''
  const d = new Date(ts * 1000)
  const now = new Date()
  const diff = (now.getTime() - d.getTime()) / 1000
  if (diff < 60) return '刚刚'
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`
  if (diff < 86400 * 7) return `${Math.floor(diff / 86400)} 天前`
  return d.toLocaleDateString('zh-CN')
}

function goToCurrentSession() {
  // 已在会话页则不跳转；否则跳到最近一个会话，无会话则回首页
  if (route.path.startsWith('/session/')) return
  const latest = sessionStore.sessions[0]
  if (latest) router.push(`/session/${latest.id}`)
  else router.push('/')
}
</script>

<template>
  <div class="app-layout">
    <header class="app-header">
      <router-link to="/" class="logo">
        Cortex
        <small>LLM-powered</small>
      </router-link>

      <!-- Token stats in header when session active -->
      <div v-if="route.path.startsWith('/session/') && tokenStats.total_tokens > 0" class="header-tokens">
        <span class="token-item">{{ tokenStats.total_tokens }} tok</span>
        <span class="token-item">{{ formatCost(tokenStats.cost) }}</span>
        <span class="token-item">{{ tokenStats.call_count }} 次调用</span>
      </div>

      <!-- 主题切换按钮 -->
      <button
        class="theme-toggle"
        :style="{ marginLeft: 'auto' }"
        @click="toggleTheme"
        :title="theme === 'dark' ? '切换到浅色' : '切换到暗色'"
      >
        <!-- 暗色模式下显示太阳（点击切到浅色） -->
        <svg v-if="theme === 'dark'" width="16" height="16" viewBox="0 0 16 16" fill="currentColor">
          <path d="M8 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM8 0a.75.75 0 0 1 .75.75v1.5a.75.75 0 0 1-1.5 0V.75A.75.75 0 0 1 8 0zm0 13a.75.75 0 0 1 .75.75v1.5a.75.75 0 0 1-1.5 0v-1.5A.75.75 0 0 1 8 13zM2.343 2.343a.75.75 0 0 1 1.06 0l1.061 1.061a.75.75 0 0 1-1.06 1.06L2.343 3.404a.75.75 0 0 1 0-1.06zm9.193 9.193a.75.75 0 0 1 1.06 0l1.061 1.061a.75.75 0 1 1-1.06 1.06l-1.061-1.06a.75.75 0 0 1 0-1.061zM16 8a.75.75 0 0 1-.75.75h-1.5a.75.75 0 0 1 0-1.5h1.5A.75.75 0 0 1 16 8zM3 8a.75.75 0 0 1-.75.75H.75a.75.75 0 0 1 0-1.5h1.5A.75.75 0 0 1 3 8zm10.657-5.657a.75.75 0 0 1 0 1.06l-1.061 1.061a.75.75 0 1 1-1.06-1.06l1.06-1.061a.75.75 0 0 1 1.061 0zm-9.193 9.193a.75.75 0 0 1 0 1.06l-1.061 1.061a.75.75 0 1 1-1.06-1.06l1.06-1.061a.75.75 0 0 1 1.061 0z"/>
        </svg>
        <!-- 浅色模式下显示月亮（点击切到暗色） -->
        <svg v-else width="16" height="16" viewBox="0 0 16 16" fill="currentColor">
          <path d="M9.598 1.591a.75.75 0 0 1 .785-.175 7.001 7.001 0 1 1-8.967 8.967.75.75 0 0 1 .961-.96 5.5 5.5 0 0 0 7.046-7.046.75.75 0 0 1 .175-.786zm1.616 1.945a7 7 0 0 1-7.678 7.678 5.499 5.499 0 1 0 7.678-7.678z"/>
        </svg>
      </button>
    </header>

    <div class="app-body">
      <!-- 重连提示条（仅在会话页 + 非连接状态时显示） -->
      <div v-if="showBanner && bannerInfo" class="reconnect-banner" :class="bannerInfo.kind">
        <span class="reconnect-text">{{ bannerInfo.text }}</span>
        <button class="reconnect-action" @click="wsStore.manualReconnect()">立即重连</button>
      </div>

      <aside class="sidebar">
        <div class="sidebar-header">导航</div>
        <div class="sidebar-list">
          <button
            class="sidebar-item"
            :class="{ active: route.path === '/' }"
            @click="router.push('/')"
          >
            <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">
              <path d="M6.906 14.927c-.755 0-1.18-.617-1.18-1.328 0-.4.15-.816.397-1.062l4.443-4.443a.75.75 0 0 1 1.06 1.06L7.284 13.59c-.038.038-.062.156-.062.219 0 .063.024.094.062.094h5.876c.063 0 .125-.031.125-.094 0-.063-.038-.156-.062-.219l-4.443-4.443a.75.75 0 1 1 1.06-1.06l4.443 4.443c.246.246.397.662.397 1.062 0 .711-.425 1.328-1.18 1.328H6.906zM8 1.5a.75.75 0 0 1 .75.75v6.5a.75.75 0 0 1-1.5 0v-6.5A.75.75 0 0 1 8 1.5z"/>
            </svg>
            <span>首页</span>
          </button>
          <button
            class="sidebar-item"
            :class="{ active: route.path.startsWith('/session/') }"
            @click="goToCurrentSession"
          >
            <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">
              <path d="M0 2.75C0 1.784.784 1 1.75 1h12.5c.966 0 1.75.784 1.75 1.75v10.5A1.75 1.75 0 0 1 14.25 15H1.75A1.75 1.75 0 0 1 0 13.25Zm1.75-.25a.25.25 0 0 0-.25.25v10.5c0 .138.112.25.25.25h12.5a.25.25 0 0 0 .25-.25V2.75a.25.25 0 0 0-.25-.25ZM3.5 4.75a.75.75 0 0 1 .75-.75h7a.75.75 0 0 1 0 1.5h-7a.75.75 0 0 1-.75-.75Zm.75 2.5a.75.75 0 0 0 0 1.5h7a.75.75 0 0 0 0-1.5Zm-.75 3.75a.75.75 0 0 1 .75-.75h4a.75.75 0 0 1 0 1.5h-4a.75.75 0 0 1-.75-.75Z"/>
            </svg>
            <span>当前会话</span>
          </button>
          <button
            class="sidebar-item"
            :class="{ active: route.path === '/kb' }"
            @click="router.push('/kb')"
          >
            <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">
              <path d="M0 1.75A.75.75 0 0 1 .75 1h4.253c1.227 0 2.317.59 3 1.501A3.743 3.743 0 0 1 11.006 1h4.245a.75.75 0 0 1 .75.75v10.5a.75.75 0 0 1-.75.75h-4.507a2.25 2.25 0 0 0-1.591.659l-.622.621a.75.75 0 0 1-1.06 0l-.622-.621A2.25 2.25 0 0 0 5.258 13H.75a.75.75 0 0 1-.75-.75Zm7.251 10.324.004-5.073-.002-2.253A2.25 2.25 0 0 0 5.003 2.5H1.5v9h3.757a3.75 3.75 0 0 1 1.994.574ZM8.755 4.75l-.004 7.322a3.75 3.75 0 0 1 1.992-.572H14.5v-9h-3.495a2.25 2.25 0 0 0-2.25 2.25Z"/>
            </svg>
            <span>知识库</span>
          </button>
          <button
            class="sidebar-item"
            :class="{ active: route.path.startsWith('/writeups') }"
            @click="router.push('/writeups')"
          >
            <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">
              <path d="M0 1.75A.75.75 0 0 1 .75 1h4.253c1.227 0 2.317.59 3 1.501A3.743 3.743 0 0 1 11.006 1h4.245a.75.75 0 0 1 .75.75v10.5a.75.75 0 0 1-.75.75h-4.507a2.25 2.25 0 0 0-1.591.659l-.622.621a.75.75 0 0 1-1.06 0l-.622-.621A2.25 2.25 0 0 0 5.258 13H.75a.75.75 0 0 1-.75-.75Zm7.251 10.324.004-5.073-.002-2.253A2.25 2.25 0 0 0 5.003 2.5H1.5v9h3.757a3.75 3.75 0 0 1 1.994.574ZM8.755 4.75l-.004 7.322a3.75 3.75 0 0 1 1.992-.572H14.5v-9h-3.495a2.25 2.25 0 0 0-2.25 2.25Z"/>
            </svg>
            <span>Writeups</span>
          </button>
          <button
            class="sidebar-item"
            :class="{ active: route.path === '/attachments' }"
            @click="router.push('/attachments')"
          >
            <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">
              <path d="M11.5 1.5a2.5 2.5 0 0 1 3.535 3.535l-7.071 7.071a2.5 2.5 0 0 1-3.535-3.535l7.07-7.071Zm2.828 1.414a1 1 0 0 0-1.414 0L8.355 7.485a1 1 0 1 0 1.414 1.414l4.559-4.559a1 1 0 0 0 0-1.414ZM2.393 9.066a4 4 0 0 1 5.657-5.657l-1.06 1.06a2.5 2.5 0 0 0-3.536 3.536l-1.06 1.061Z"/>
            </svg>
            <span>附件</span>
          </button>
          <button
            class="sidebar-item"
            :class="{ active: route.path === '/diagnostics' }"
            @click="router.push('/diagnostics')"
          >
            <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">
              <path d="M1.5 8a6.5 6.5 0 1 0 13 0 6.5 6.5 0 0 0-13 0ZM0 8a8 8 0 1 1 16 0A8 8 0 0 1 0 8Zm5.611-2.49a.75.75 0 0 1 1.03.27l1.93 3.341 1.93-3.341a.75.75 0 0 1 1.3.74L9.13 10.13a.866.866 0 0 1-1.498 0L5.342 6.37a.75.75 0 0 1 .27-1.03Z"/>
            </svg>
            <span>连接诊断</span>
          </button>
          <button
            class="sidebar-item"
            :class="{ active: route.path === '/checkpoints' }"
            @click="router.push('/checkpoints')"
          >
            <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">
              <path d="M2 1.75C2 .784 2.784 0 3.75 0h6.586c.464 0 .909.184 1.237.513l2.914 2.914c.329.328.513.773.513 1.237v9.586A1.75 1.75 0 0 1 13.25 16h-9.5A1.75 1.75 0 0 1 2 14.25Zm1.75-.25a.25.25 0 0 0-.25.25v12.5c0 .138.112.25.25.25h9.5a.25.25 0 0 0 .25-.25V6h-2.75A1.75 1.75 0 0 1 9 4.25V1.5Zm6.75.5v2.75c0 .138.112.25.25.25h2.75Zm-4.5 7.5a.75.75 0 0 1 .75.75v1.5a.75.75 0 0 1-1.5 0v-1.5a.75.75 0 0 1 .75-.75Z"/>
            </svg>
            <span>Checkpoints</span>
          </button>

          <div class="sidebar-divider">会话历史</div>

          <button
            v-for="s in sessionStore.sessions"
            :key="s.id"
            class="sidebar-item session-item"
            :class="{ active: route.params.id === s.id }"
            @click="router.push(`/session/${s.id}`)"
          >
            <span
              class="status-dot"
              :style="{ background: statusColor(s) }"
            />
            <div class="session-meta">
              <div class="session-id-row">
                <span class="session-id-text">{{ s.id }}</span>
                <span v-if="s.has_flag" class="session-flag-badge">Flag</span>
              </div>
              <div v-if="s.problem" class="session-preview">{{ s.problem }}</div>
              <div class="session-time">{{ formatTime(s.created_at) }}</div>
            </div>
          </button>
          <div v-if="sessionStore.sessions.length === 0" style="padding:12px;color:var(--text-muted);font-size:12px">
            暂无历史会话
          </div>
        </div>
      </aside>

      <main class="main-area">
        <router-view />
      </main>
    </div>
  </div>
</template>

<style scoped>
.header-tokens {
  margin-left: auto;
  display: flex;
  align-items: center;
  gap: 12px;
  font-size: 11px;
  font-family: var(--font-mono);
  color: var(--text-secondary);
}
.token-item {
  white-space: nowrap;
}

.theme-toggle {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  background: transparent;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  color: var(--text-secondary);
  cursor: pointer;
  transition: all 0.15s;
  flex-shrink: 0;
}
.theme-toggle:hover {
  background: var(--bg-hover);
  color: var(--text-primary);
  border-color: var(--text-muted);
}

.sidebar-divider {
  padding: 12px 16px 4px;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  border-top: 1px solid var(--border);
  margin-top: 8px;
}

/* 会话历史项 */
.session-item {
  align-items: flex-start;
}
.session-meta {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.session-id-row {
  display: flex;
  align-items: center;
  gap: 6px;
}
.session-id-text {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-secondary);
}
.session-flag-badge {
  font-size: 9px;
  padding: 0 4px;
  background: var(--accent-green);
  color: #fff;
  border-radius: 2px;
  font-weight: 600;
}
.session-preview {
  font-size: 11px;
  color: var(--text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.session-time {
  font-size: 10px;
  color: var(--text-muted);
  font-family: var(--font-mono);
}

/* 重连提示条 */
.reconnect-banner {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 8px 16px;
  font-size: 13px;
  font-weight: 500;
  flex-shrink: 0;
  animation: slideDown 0.2s ease-out;
}
@keyframes slideDown {
  from { transform: translateY(-100%); opacity: 0; }
  to { transform: translateY(0); opacity: 1; }
}
.reconnect-banner.reconnecting {
  background: var(--accent-yellow);
  color: var(--warn-fg);
}
.reconnect-banner.gave_up,
.reconnect-banner.failed {
  background: var(--danger);
  color: #fff;
}
.reconnect-text {
  flex: 1;
}
.reconnect-action {
  padding: 4px 12px;
  font-size: 12px;
  font-weight: 600;
  background: rgba(255, 255, 255, 0.2);
  color: inherit;
  border: 1px solid currentColor;
  border-radius: 3px;
  cursor: pointer;
  white-space: nowrap;
}
.reconnect-action:hover {
  background: rgba(255, 255, 255, 0.3);
}
</style>
