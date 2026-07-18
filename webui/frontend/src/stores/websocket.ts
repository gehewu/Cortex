import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import type { ServerMessage, DecisionRequest, TextRequest, ChatEntry, RuntimeState } from '../types/messages'

export const useWebSocketStore = defineStore('websocket', () => {
  const ws = ref<WebSocket | null>(null)
  const connected = ref(false)
  const messages = ref<ServerMessage[]>([])
  const sessionId = ref('')
  const status = ref<'idle' | 'running' | 'waiting' | 'done' | 'error'>('idle')
  const pendingDecision = ref<DecisionRequest | null>(null)
  const pendingTextRequest = ref<TextRequest | null>(null)
  const flagFound = ref('')

  // 升级功能状态（与 /api/sessions/{id}/runtime 同步）
  const runtime = ref<RuntimeState | null>(null)
  const costWarning = ref<{ current: number; budget: number; ratio: number } | null>(null)
  const config = ref<{ mode: string; auto_mode: boolean } | null>(null)

  // Reconnect state
  type ReconnectPhase = 'idle' | 'connecting' | 'connected' | 'reconnecting' | 'failed' | 'gave_up'
  const reconnectPhase = ref<ReconnectPhase>('idle')
  const reconnectAttempts = ref(0)
  const maxReconnectAttempts = 10
  const nextRetryIn = ref(0)  // ms 倒计时
  const lastCloseReason = ref('')
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null
  let countdownTimer: ReturnType<typeof setInterval> | null = null
  let lastUrl = ''
  let expectedClose = false

  /** Merge consecutive think messages from the same agent to reduce noise. */
  function deduplicateMessages(msgs: ServerMessage[]): ServerMessage[] {
    const result: ServerMessage[] = []
    // Track last 5 think contents for log dedup
    const recentThinkContents: string[] = []

    for (const msg of msgs) {
      if (msg.type === 'think') {
        // Merge with previous think from same agent?
        const last = result[result.length - 1]
        if (last && last.type === 'think' && last.agent === msg.agent) {
          // Same agent — append content (avoid double newlines)
          const sep = last.content.endsWith('\n') ? '' : '\n'
          last.content += sep + msg.content
          // Update recent think tracker
          recentThinkContents.push(msg.content)
          if (recentThinkContents.length > 5) recentThinkContents.shift()
          continue
        }
        recentThinkContents.push(msg.content)
        if (recentThinkContents.length > 5) recentThinkContents.shift()
        result.push({ ...msg })
      } else if (msg.type === 'log') {
        // Skip log if its content is a substring of a recent think message
        const isDuplicate = recentThinkContents.some(tc => tc.includes(msg.content) || msg.content.includes(tc))
        if (isDuplicate) continue
        result.push({ ...msg })
      } else {
        result.push({ ...msg })
      }
    }
    return result
  }

  /** Extract step number from log messages like "=== Round 2/8 ===" */
  function detectStep(msg: ServerMessage): number | null {
    if (msg.type === 'log' && msg.content) {
      const m = msg.content.match(/Round\s*(\d+)\s*\/\s*(\d+)/i)
      if (m) return parseInt(m[1], 10)
    }
    return null
  }

  /** Step grouping — assign step index to each message. */
  const groupedMessages = computed(() => {
    const deduped = deduplicateMessages(messages.value)
    let currentStep = 0
    return deduped.map(msg => ({
      msg,
      step: detectStep(msg) ?? currentStep,
      isStepMarker: msg.type === 'log' && /Round\s+\d+\s*\/\s*\d+/i.test(msg.content),
    }))
  })

  /** Derived chat entries for display. */
  const chatEntries = computed<ChatEntry[]>(() => {
    const entries: ChatEntry[] = []
    for (const { msg, step, isStepMarker } of groupedMessages.value) {
      // Skip step markers — they're used for grouping only
      if (isStepMarker) continue

      switch (msg.type) {
      case 'phase':
        // 阶段事件 — 渲染为特殊条带
        entries.push({
          id: `ph${entries.length}`,
          kind: msg.phase === 'start' ? 'phase_start' : msg.phase === 'end' ? 'phase_end' : 'phase_info',
          content: msg.title + (msg.detail ? ` — ${msg.detail}` : ''),
          timestamp: msg.timestamp,
          step,
          agent: msg.agent,
          raw: msg,
        })
        break
      case 'think':
        entries.push({
          id: `t${entries.length}`,
          kind: 'think',
          content: msg.content,
          timestamp: msg.timestamp,
          step: msg.step ?? step,
          agent: msg.agent,
          raw: msg,
        })
        break
      case 'tool_call':
        entries.push({
          id: `tc${entries.length}`,
          kind: 'tool_call',
          content: `${msg.tool}`,
          timestamp: msg.timestamp,
          step: msg.step ?? step,
          agent: msg.agent,
          raw: msg,
          toolName: msg.tool,
          toolArgs: msg.arguments,
        })
        break
      case 'tool_result':
        entries.push({
          id: `tr${entries.length}`,
          kind: 'tool_result',
          content: msg.summary || (msg.status === 'ok' ? '执行成功' : msg.status === 'error' ? '执行出错' : '执行超时'),
          timestamp: msg.timestamp,
          step: msg.step ?? step,
          agent: msg.agent,
          raw: msg,
          toolName: msg.tool,
          toolStatus: msg.status,
          rawPreview: msg.raw_preview,
        })
        break
        case 'log':
          entries.push({
            id: `l${entries.length}`,
            kind: 'log',
            content: msg.content,
            timestamp: msg.timestamp,
            step,
            raw: msg,
          })
          break
        case 'flag':
          entries.push({
            id: `f${entries.length}`,
            kind: 'flag',
            content: `Flag 发现: ${msg.flag}`,
            timestamp: Date.now() / 1000,
            step,
            raw: msg,
          })
          break
        case 'done':
          entries.push({
            id: `d${entries.length}`,
            kind: 'done',
            content: msg.result === 'success'
              ? `解题完成！Flag: ${msg.flag}`
              : msg.result === 'cancelled'
                ? '已取消'
                : `执行完成: ${msg.summary}`,
            timestamp: Date.now() / 1000,
            step,
            raw: msg,
          })
          break
        case 'error':
          entries.push({
            id: `e${entries.length}`,
            kind: 'error',
            content: msg.message,
            timestamp: Date.now() / 1000,
            step,
            raw: msg,
          })
          break
        case 'breaker':
          entries.push({
            id: `b${entries.length}`,
            kind: 'breaker',
            content: msg.kind === 'llm_failure'
              ? `[LLM 熔断] 连续失败 ${msg.count}/${msg.max}${msg.triggered ? ' — 已触发' : ''}`
              : `[成本熔断] 超限 ${msg.count}/${msg.max}${msg.triggered ? ' — 已触发' : ''}`,
            timestamp: msg.timestamp,
            step,
            raw: msg,
          })
          break
        case 'verification':
          entries.push({
            id: `v${entries.length}`,
            kind: 'verification',
            content: msg.status === 'started'
              ? `[开始验证] ${msg.vuln_type} @ ${msg.target}`
              : msg.status === 'confirmed'
                ? `[验证通过] ${msg.vuln_type} (${msg.attempts} 次尝试)`
                : msg.status === 'abandoned'
                  ? `[放弃验证] ${msg.vuln_type} (${msg.attempts} 次无果)`
                  : `[验证中] ${msg.vuln_type} (第 ${msg.attempts} 次)`,
            timestamp: msg.timestamp,
            step,
            raw: msg,
          })
          break
        case 'credential':
          entries.push({
            id: `c${entries.length}`,
            kind: 'credential',
            content: `[凭据] [${msg.cred_type}] ${msg.value_preview} (${msg.source})`,
            timestamp: msg.timestamp,
            step,
            raw: msg,
          })
          break
        case 'cost_warning':
          entries.push({
            id: `w${entries.length}`,
            kind: 'cost',
            content: `[成本警告] 已用 $${msg.current} / $${msg.budget} (${Math.round(msg.ratio * 100)}%)`,
            timestamp: msg.timestamp,
            step,
            raw: msg,
          })
          break
        case 'stuck':
          entries.push({
            id: `s${entries.length}`,
            kind: 'stuck',
            content: `[僵局] D${msg.dimension} 触发 (${msg.counter}/${msg.max})`,
            timestamp: msg.timestamp,
            step,
            raw: msg,
          })
          break
        case 'config':
          entries.push({
            id: `cfg${entries.length}`,
            kind: 'system',
            content: `[配置] 模式: ${msg.mode}${msg.auto_mode ? ' / 自动' : ' / 手动'}`,
            timestamp: Date.now() / 1000,
            step,
            raw: msg,
          })
          break
      }
    }
    return entries
  })

  function connect(sid: string) {
    sessionId.value = sid
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const baseUrl = `${proto}//${window.location.host}/ws/session/${sid}`
    // WebSocket protocol cannot send custom headers from the browser,
    // so the API key is passed via the `?token=` query parameter.
    const token = (import.meta as any).env?.VITE_WEBUI_API_KEY
      || localStorage.getItem('webui_api_key')
      || ''
    const url = token ? `${baseUrl}?token=${encodeURIComponent(token)}` : baseUrl

    // Clean up previous connection
    if (ws.value) {
      expectedClose = true
      ws.value.close()
    }

    cancelReconnect()
    reconnectAttempts.value = 0
    reconnectPhase.value = 'connecting'
    expectedClose = false
    lastUrl = url

    reset()
    sessionId.value = sid
    connectSocket(url)
  }

  function connectSocket(url: string) {
    if (ws.value) {
      expectedClose = true
      ws.value.close()
    }
    expectedClose = false
    lastUrl = url || lastUrl

    const socket = new WebSocket(lastUrl)
    socket.onopen = () => {
      connected.value = true
      reconnectAttempts.value = 0
      nextRetryIn.value = 0
      reconnectPhase.value = 'connected'
      lastCloseReason.value = ''
      if (countdownTimer) {
        clearInterval(countdownTimer)
        countdownTimer = null
      }
      // 连接成功后若本地无消息，回填历史日志（重连/刷新场景）
      if (messages.value.length === 0) {
        fetchHistoryLogs()
      }
    }
    socket.onclose = (ev) => {
      connected.value = false
      ws.value = null
      lastCloseReason.value = ev.reason || `code=${ev.code}`
      if (expectedClose) {
        reconnectPhase.value = 'idle'
        return
      }
      scheduleReconnect()
    }
    socket.onerror = () => {
      // onclose will fire after onerror, so reconnect logic lives there
      connected.value = false
    }
    socket.onmessage = (event: MessageEvent) => {
      try {
        const msg: ServerMessage = JSON.parse(event.data as string)
        handleMessage(msg)
      } catch (e) {
        console.warn('Failed to parse WS message:', e)
      }
    }
    ws.value = socket
  }

  function cancelReconnect() {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer)
      reconnectTimer = null
    }
    if (countdownTimer) {
      clearInterval(countdownTimer)
      countdownTimer = null
    }
    nextRetryIn.value = 0
  }

  function scheduleReconnect() {
    if (expectedClose) return
    if (reconnectAttempts.value >= maxReconnectAttempts) {
      reconnectPhase.value = 'gave_up'
      cancelReconnect()
      return
    }
    const delay = Math.min(1000 * Math.pow(2, reconnectAttempts.value), 30000)
    reconnectAttempts.value++
    reconnectPhase.value = 'reconnecting'
    nextRetryIn.value = delay

    // 倒计时显示：每秒减 1
    if (countdownTimer) clearInterval(countdownTimer)
    countdownTimer = setInterval(() => {
      nextRetryIn.value = Math.max(0, nextRetryIn.value - 1000)
      if (nextRetryIn.value <= 0 && countdownTimer) {
        clearInterval(countdownTimer)
        countdownTimer = null
      }
    }, 1000)

    reconnectTimer = setTimeout(() => {
      reconnectTimer = null
      if (countdownTimer) {
        clearInterval(countdownTimer)
        countdownTimer = null
      }
      if (lastUrl) connectSocket(lastUrl)
    }, delay)
  }

  /** 用户主动重连（重置 attempts 计数 + 立即重试） */
  function manualReconnect() {
    if (!lastUrl && !sessionId.value) return
    cancelReconnect()
    reconnectAttempts.value = 0
    reconnectPhase.value = 'connecting'
    const url = lastUrl || (() => {
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
      const baseUrl = `${proto}//${window.location.host}/ws/session/${sessionId.value}`
      const token = localStorage.getItem('webui_api_key') || ''
      return token ? `${baseUrl}?token=${encodeURIComponent(token)}` : baseUrl
    })()
    if (url) connectSocket(url)
  }

  function handleMessage(msg: ServerMessage) {
    messages.value.push(msg)

    switch (msg.type) {
      case 'decision_request':
        pendingDecision.value = msg
        break
      case 'text_request':
        pendingTextRequest.value = msg
        break
      case 'flag':
        flagFound.value = msg.flag
        break
      case 'done':
        status.value = 'done'
        break
      case 'error':
        status.value = 'error'
        break
      case 'status':
        if (msg.status === 'running') status.value = 'running'
        else if (msg.status === 'waiting_hil') status.value = 'waiting'
        break
      case 'cost_warning':
        costWarning.value = { current: msg.current, budget: msg.budget, ratio: msg.ratio }
        break
      case 'breaker':
        if (runtime.value) {
          if (msg.kind === 'llm_failure') {
            runtime.value.llm_breaker = { count: msg.count, max: msg.max, triggered: msg.triggered }
          } else if (msg.kind === 'cost_exceeded') {
            runtime.value.cost_breaker = {
              current: msg.count, budget: msg.max, triggered: msg.triggered, ratio: msg.count / msg.max,
            }
          }
        }
        break
      case 'verification':
        if (runtime.value) {
          runtime.value.verification = {
            vuln_type: msg.vuln_type, target: msg.target, attempts: msg.attempts, description: msg.description,
          }
          if (msg.status === 'confirmed' || msg.status === 'abandoned') {
            runtime.value.verification = null
          }
        }
        break
      case 'credential':
        if (runtime.value) {
          runtime.value.credentials = [...runtime.value.credentials, {
            source: msg.source, type: msg.cred_type, value: msg.value_preview, target: '',
          }]
        }
        break
      case 'stuck':
        if (runtime.value) {
          runtime.value.stuck = {
            counter: msg.counter, max: msg.max, triggered: msg.counter >= msg.max, dimension: msg.dimension,
          }
        }
        break
      case 'config':
        config.value = { mode: msg.mode, auto_mode: msg.auto_mode }
        break
      case 'attack_chain_node':
        // 懒加载 attackChain store 避免循环依赖
        import('./attackChain').then(m => m.useAttackChainStore().addNode(msg as any))
        break
      case 'attack_chain_edge':
        import('./attackChain').then(m => m.useAttackChainStore().addEdge(msg as any))
        break
      case 'fact_graph_node':
        // 懒加载 factGraph store 避免循环依赖
        import('./factGraph').then(m => m.useFactGraphStore().addNode(msg as any))
        break
      case 'fact_graph_edge':
        import('./factGraph').then(m => m.useFactGraphStore().addEdge(msg as any))
        break
    }
  }

  async function fetchRuntime() {
    if (!sessionId.value) return
    try {
      const res = await fetch(`/api/sessions/${sessionId.value}/runtime`)
      if (res.ok) {
        runtime.value = await res.json()
      }
    } catch (e) {
      // network blip — keep last known state
    }
  }

  /** 重连/刷新后从 /api/sessions/{id}/logs 回填历史日志，避免上下文丢失。 */
  async function fetchHistoryLogs() {
    if (!sessionId.value) return
    try {
      const res = await fetch(`/api/sessions/${sessionId.value}/logs`)
      if (!res.ok) return
      const data = await res.json()
      const entries: any[] = data.entries || []
      if (entries.length === 0) return
      // 后端日志条目 {time, level, logger, message} → LogMessage
      const historyMsgs: ServerMessage[] = entries.map((e: any) => ({
        type: 'log' as const,
        level: (e.level || 'info').toLowerCase(),
        content: e.message || '',
        logger: e.logger || '',
        timestamp: e.time ? new Date(e.time).getTime() / 1000 : 0,
      }))
      // 仅在当前无消息时回填，避免覆盖实时流
      if (messages.value.length === 0) {
        messages.value.push(...historyMsgs)
      }
    } catch (e) {
      console.warn('Failed to fetch history logs:', e)
    }
  }

  function sendDecision(decisionId: string, choice: string) {
    if (ws.value?.readyState === WebSocket.OPEN) {
      ws.value.send(JSON.stringify({
        type: 'decision',
        decision_id: decisionId,
        choice,
      }))
    }
    pendingDecision.value = null
  }

  function sendText(decisionId: string, text: string) {
    if (ws.value?.readyState === WebSocket.OPEN) {
      ws.value.send(JSON.stringify({
        type: 'text',
        decision_id: decisionId,
        text,
      }))
    }
    pendingTextRequest.value = null
  }

  function start(problem: string, mode = 'ctf', hint = '', category = '') {
    if (ws.value?.readyState === WebSocket.OPEN) {
      ws.value.send(JSON.stringify({ type: 'start', problem, mode, hint, category }))
      status.value = 'running'
    }
  }

  function stop() {
    if (ws.value?.readyState === WebSocket.OPEN) {
      ws.value.send(JSON.stringify({ type: 'stop' }))
    }
  }

  function reset() {
    messages.value = []
    status.value = 'idle'
    pendingDecision.value = null
    pendingTextRequest.value = null
    flagFound.value = ''
    runtime.value = null
    costWarning.value = null
    config.value = null
  }

  function disconnect() {
    expectedClose = true
    cancelReconnect()
    if (ws.value) {
      ws.value.close()
      ws.value = null
    }
    connected.value = false
    reconnectPhase.value = 'idle'
    reset()
    sessionId.value = ''
    reconnectAttempts.value = 0
  }

  return {
    ws, connected, messages, sessionId, status, pendingDecision, pendingTextRequest, flagFound,
    runtime, costWarning, config,
    // 重连状态
    reconnectPhase, reconnectAttempts, maxReconnectAttempts, nextRetryIn, lastCloseReason,
    chatEntries, groupedMessages,
    connect, sendDecision, sendText, start, stop, reset, disconnect, fetchRuntime,
    manualReconnect,
    handleMessage,
  }
})
