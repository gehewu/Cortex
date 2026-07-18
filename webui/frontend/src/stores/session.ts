import { defineStore } from 'pinia'
import { ref } from 'vue'

export interface SessionSummary {
  id: string
  status: string
  created_at: number
  has_flag: boolean
  problem?: string  // 80 字符预览（侧栏/首页卡片用）
  mode?: string     // ctf | pentest
}

export const useSessionStore = defineStore('session', () => {
  const sessions = ref<SessionSummary[]>([])

  async function fetchSessions() {
    try {
      const res = await fetch('/api/sessions')
      if (res.ok) {
        sessions.value = await res.json()
      }
    } catch (e) {
      console.warn('Failed to fetch sessions:', e)
    }
  }

  async function createSession(
    problem: string,
    mode = 'ctf',
    options: {
      auto_mode?: boolean
      hint?: string
      category?: string
    } = {},
  ): Promise<string | null> {
    try {
      const res = await fetch('/api/sessions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          problem,
          mode,
          auto_mode: options.auto_mode ?? true,
          hint: options.hint ?? '',
          category: options.category ?? '',
        }),
      })
      if (res.ok) {
        const data = await res.json()
        await fetchSessions()
        return data.session_id
      }
    } catch (e) {
      console.warn('Failed to create session:', e)
    }
    return null
  }

  async function getSession(sessionId: string): Promise<any | null> {
    try {
      const res = await fetch(`/api/sessions/${sessionId}`)
      if (res.ok) return await res.json()
    } catch (e) {
      console.warn('Failed to get session:', e)
    }
    return null
  }

  async function deleteSession(sessionId: string): Promise<boolean> {
    try {
      const res = await fetch(`/api/sessions/${sessionId}`, { method: 'DELETE' })
      if (res.ok) {
        await fetchSessions()
        return true
      }
    } catch (e) {
      console.warn('Failed to delete session:', e)
    }
    return false
  }

  return {
    sessions,
    fetchSessions,
    createSession,
    getSession,
    deleteSession,
  }
})
