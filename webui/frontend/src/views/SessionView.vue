<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useWebSocketStore } from '../stores/websocket'
import { useSessionStore } from '../stores/session'
import ChatPanel from '../components/ChatPanel.vue'
import DecisionDialog from '../components/DecisionDialog.vue'
import TextInputDialog from '../components/TextInputDialog.vue'
import FlagAlert from '../components/FlagAlert.vue'
import RuntimeStatus from '../components/RuntimeStatus.vue'
import AttackChainGraph from '../components/AttackChainGraph.vue'
import FactGraph from '../components/FactGraph.vue'
import { useAttackChainStore } from '../stores/attackChain'
import { useFactGraphStore } from '../stores/factGraph'

const route = useRoute()
const router = useRouter()
const wsStore = useWebSocketStore()
const sessionStore = useSessionStore()

const sessionError = ref('')
const pendingStart = ref<{ problem: string; mode: string; hint: string; category: string } | null>(null)
const activeTab = ref<'chat' | 'chain' | 'fact'>('chat')
const chainStore = useAttackChainStore()
const factStore = useFactGraphStore()

watch(activeTab, (tab) => {
  if (tab === 'chain' && !chainStore.loaded) {
    chainStore.fetchChain(route.params.id as string)
  }
  if (tab === 'fact' && !factStore.loaded) {
    factStore.fetchGraph(route.params.id as string)
  }
})

onMounted(async () => {
  const sid = route.params.id as string
  if (!sid) {
    router.replace('/')
    return
  }

  const session = await sessionStore.getSession(sid)
  if (!session) {
    sessionError.value = '会话不存在'
    return
  }

  // Remember problem to auto-start once WS connects
  if (session.status === 'pending' && session.problem) {
    pendingStart.value = {
      problem: session.problem,
      mode: session.mode,
      hint: session.hint || '',
      category: session.category || '',
    }
  }

  wsStore.connect(sid)
})

// Auto-start when WebSocket connects (reliable vs setTimeout)
watch(() => wsStore.connected, (connected) => {
  if (connected && pendingStart.value) {
    const p = pendingStart.value
    wsStore.start(p.problem, p.mode, p.hint, p.category)
    pendingStart.value = null
  }
})

onUnmounted(() => {
  wsStore.disconnect()
  chainStore.clear()
  factStore.clear()
})

function handleStop() {
  wsStore.stop()
}

function goHome() {
  wsStore.disconnect()
  router.push('/')
}
</script>

<template>
  <div class="session-view">
    <div class="session-header">
      <button class="back-btn" @click="goHome">← 返回</button>
      <span class="session-id">{{ route.params.id }}</span>

      <div class="session-status">
        <span v-if="wsStore.status === 'running'" class="status-running">● 运行中</span>
        <span v-else-if="wsStore.status === 'waiting'" class="status-waiting">● 等待用户决策</span>
        <span v-else-if="wsStore.status === 'done'" class="status-done">● 完成</span>
        <span v-else-if="wsStore.status === 'error'" class="status-error">● 错误</span>
        <span v-else class="status-idle" style="color:var(--text-muted)">○ 等待中</span>

        <!-- WS 连接状态指示 -->
        <span
          v-if="!wsStore.connected"
          class="ws-status"
          :class="{
            'ws-connecting': wsStore.reconnectPhase === 'connecting',
            'ws-reconnecting': wsStore.reconnectPhase === 'reconnecting',
            'ws-failed': wsStore.reconnectPhase === 'gave_up' || wsStore.reconnectPhase === 'failed',
          }"
          :title="wsStore.lastCloseReason ? `断开原因: ${wsStore.lastCloseReason}` : ''"
        >
          <template v-if="wsStore.reconnectPhase === 'reconnecting'">
            ◌ 重连 {{ wsStore.reconnectAttempts }}/{{ wsStore.maxReconnectAttempts }}
          </template>
          <template v-else-if="wsStore.reconnectPhase === 'gave_up'">
            ✕ 已断开（重试失败）
          </template>
          <template v-else-if="wsStore.reconnectPhase === 'connecting' && wsStore.reconnectAttempts > 0">
            ◌ 连接中…
          </template>
          <template v-else>
            ○ 未连接
          </template>
        </span>

        <button
          v-if="!wsStore.connected"
          class="reconnect-btn"
          @click="wsStore.manualReconnect()"
        >
          立即重连
        </button>

        <button
          v-if="wsStore.status === 'running'"
          class="stop-btn"
          @click="handleStop"
        >
          停止
        </button>
      </div>
    </div>

    <div v-if="sessionError" class="empty-state">
      <p>{{ sessionError }}</p>
    </div>

    <div v-else class="session-content">
      <div class="session-tabs">
        <button :class="{active: activeTab==='chat'}" @click="activeTab='chat'">对话日志</button>
        <button :class="{active: activeTab==='chain'}" @click="activeTab='chain'">
          攻击链图谱
          <span v-if="chainStore.nodeCount" class="tab-badge">{{ chainStore.nodeCount }}</span>
        </button>
        <button :class="{active: activeTab==='fact'}" @click="activeTab='fact'">
          知识图谱
          <span v-if="factStore.nodeCount" class="tab-badge">{{ factStore.nodeCount }}</span>
        </button>
      </div>
      <ChatPanel v-if="activeTab==='chat'" :entries="wsStore.chatEntries" />
      <AttackChainGraph v-else-if="activeTab==='chain'" />
      <FactGraph v-else-if="activeTab==='fact'" />
    </div>

    <!-- 运行时状态面板 (LLM 熔断/成本/验证/凭据/僵局/多Agent) -->
    <RuntimeStatus />

    <DecisionDialog :decision="wsStore.pendingDecision" />
    <TextInputDialog :request="wsStore.pendingTextRequest" />
    <FlagAlert />
  </div>
</template>

<style scoped>
.session-view {
  display: flex;
  flex-direction: column;
  height: 100%;
  overflow: hidden;
}
.session-header {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 8px 16px;
  background: var(--bg-surface);
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
}
.back-btn {
  padding: 4px 10px;
  font-size: 12px;
  background: transparent;
  color: var(--text-secondary);
  border: 1px solid var(--border);
  border-radius: 3px;
  cursor: pointer;
}
.back-btn:hover {
  background: var(--bg-hover);
}
.session-id {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-muted);
}
.session-status {
  margin-left: auto;
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
}
.status-running { color: var(--accent-green); }
.status-waiting { color: var(--accent-yellow); }
.status-done { color: var(--accent-blue); }
.status-error { color: var(--danger); }

.ws-status {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  font-size: 11px;
  font-weight: 500;
  border-radius: 3px;
  background: var(--bg-primary);
  border: 1px solid var(--border);
  color: var(--text-muted);
  animation: pulse 1.5s ease-in-out infinite;
}
.ws-status.ws-connecting,
.ws-status.ws-reconnecting {
  border-color: var(--accent-yellow);
  color: var(--accent-yellow);
}
.ws-status.ws-failed {
  border-color: var(--danger);
  color: var(--danger);
  animation: none;
}
@keyframes pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.55; }
}
.reconnect-btn {
  padding: 4px 10px;
  font-size: 12px;
  background: var(--accent-blue);
  color: #fff;
  border: 1px solid var(--accent-blue);
  border-radius: 3px;
  cursor: pointer;
  white-space: nowrap;
}
.reconnect-btn:hover {
  background: color-mix(in srgb, var(--accent-blue) 85%, #000);
}
.stop-btn {
  padding: 4px 14px;
  font-size: 12px;
  font-weight: 600;
  background: var(--danger);
  color: #fff;
  border: none;
  border-radius: 3px;
  cursor: pointer;
}
.empty-state {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--text-muted);
  font-size: 14px;
}
.session-content { flex: 1; display: flex; flex-direction: column; overflow: hidden; }
.session-tabs {
  display: flex;
  gap: 4px;
  padding: 8px 16px 0;
  border-bottom: 1px solid var(--border);
  background: var(--bg-secondary);
  flex-shrink: 0;
}
.session-tabs button {
  padding: 8px 16px;
  font-size: 13px;
  font-weight: 500;
  background: transparent;
  border: 1px solid transparent;
  border-bottom: none;
  border-radius: var(--radius) var(--radius) 0 0;
  color: var(--text-secondary);
  cursor: pointer;
  transition: all 0.15s;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.session-tabs button:hover {
  background: var(--bg-hover);
  color: var(--text-primary);
}
.session-tabs button.active {
  background: var(--bg-primary);
  color: var(--accent-blue);
  border-color: var(--border);
  border-bottom: 1px solid var(--bg-primary);
  margin-bottom: -1px;
  font-weight: 600;
}
.tab-badge {
  display: inline-block;
  padding: 0 6px;
  font-size: 10px;
  font-weight: 600;
  background: var(--accent-blue);
  color: #fff;
  border-radius: 8px;
  min-width: 16px;
  text-align: center;
}
</style>
