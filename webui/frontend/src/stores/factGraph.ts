import { defineStore } from 'pinia'
import { ref, computed } from 'vue'

export interface FactNode {
  node_id: string
  node_type: 'fact' | 'hypothesis'
  category: string
  label: string
  metadata: Record<string, any>
}

export interface FactEdge {
  source: string
  target: string
  edge_type: string
  weight: number
}

export const useFactGraphStore = defineStore('factGraph', () => {
  const nodes = ref<Map<string, FactNode>>(new Map())
  const edges = ref<FactEdge[]>([])
  const loaded = ref(false)
  const selectedNodeId = ref<string | null>(null)

  /** 全量加载（首次切换到知识图谱标签页时调） */
  async function fetchGraph(sessionId: string) {
    try {
      const res = await fetch(`/api/sessions/${sessionId}/fact-graph`)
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
      console.warn('Failed to fetch fact graph:', e)
    }
  }

  /** WS 增量推送 — 新节点（或状态更新） */
  function addNode(msg: FactNode) {
    nodes.value.set(msg.node_id, msg)
    nodes.value = new Map(nodes.value)  // 触发响应式
  }

  /** WS 增量推送 — 新边 */
  function addEdge(msg: FactEdge) {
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
        category: n.category,
        metadata: n.metadata,
      }
    }))
    const edgeElems = edges.value.map((e, i) => ({
      data: {
        id: `fe${i}_${e.source}_${e.target}`,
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
    fetchGraph, addNode, addEdge, clear,
  }
})
