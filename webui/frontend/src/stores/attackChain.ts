import { defineStore } from 'pinia'
import { ref, computed } from 'vue'

export interface ChainNode {
  node_id: string
  node_type: 'target' | 'service' | 'action' | 'finding' | 'credential'
  label: string
  metadata: Record<string, any>
  risk_score: number
}

export interface ChainEdge {
  source: string
  target: string
  edge_type: string
  weight: number
}

export const useAttackChainStore = defineStore('attackChain', () => {
  const nodes = ref<Map<string, ChainNode>>(new Map())
  const edges = ref<ChainEdge[]>([])
  const loaded = ref(false)
  const selectedNodeId = ref<string | null>(null)

  /** 全量加载（首次切换到攻击链标签页时调） */
  async function fetchChain(sessionId: string) {
    try {
      const res = await fetch(`/api/sessions/${sessionId}/attack-chain`)
      if (!res.ok) return
      const data = await res.json()
      nodes.value = new Map()
      edges.value = []
      for (const n of data.nodes || []) {
        nodes.value.set(n.node_id, n)
      }
      edges.value = data.edges || []
      loaded.value = true
    } catch (e) {
      console.warn('Failed to fetch attack chain:', e)
    }
  }

  /** WS 增量推送 — 新节点 */
  function addNode(msg: ChainNode) {
    if (!nodes.value.has(msg.node_id)) {
      nodes.value.set(msg.node_id, msg)
      // Map 需要重新赋值以触发响应式
      nodes.value = new Map(nodes.value)
    }
  }

  /** WS 增量推送 — 新边 */
  function addEdge(msg: ChainEdge) {
    const exists = edges.value.some(
      e => e.source === msg.source && e.target === msg.target && e.edge_type === msg.edge_type
    )
    if (!exists) {
      edges.value = [...edges.value, msg]
    }
  }

  function clear() {
    nodes.value = new Map()
    edges.value = []
    loaded.value = false
    selectedNodeId.value = null
  }

  /** 转换为 cytoscape elements 格式 */
  const elements = computed(() => {
    const nodeElems = Array.from(nodes.value.values()).map(n => ({
      data: {
        id: n.node_id,
        label: n.label,
        node_type: n.node_type,
        risk_score: n.risk_score,
        metadata: n.metadata,
      }
    }))
    const edgeElems = edges.value.map((e, i) => ({
      data: {
        id: `e${i}_${e.source}_${e.target}`,
        source: e.source,
        target: e.target,
        edge_type: e.edge_type,
        weight: e.weight,
      }
    }))
    return [...nodeElems, ...edgeElems]
  })

  const nodeCount = computed(() => nodes.value.size)
  const edgeCount = computed(() => edges.value.length)

  return {
    nodes, edges, loaded, selectedNodeId,
    elements, nodeCount, edgeCount,
    fetchChain, addNode, addEdge, clear,
  }
})