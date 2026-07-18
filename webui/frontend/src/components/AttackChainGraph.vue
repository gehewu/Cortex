<script setup lang="ts">
import { onMounted, onUnmounted, watch, ref } from 'vue'
import cytoscape from 'cytoscape'
import dagre from 'cytoscape-dagre'
import { useAttackChainStore } from '../stores/attackChain'

cytoscape.use(dagre)

const store = useAttackChainStore()
const cyRef = ref<HTMLDivElement | null>(null)
let cy: cytoscape.Core | null = null
let themeObserver: MutationObserver | null = null

const layoutOptions = {
  name: 'dagre',
  rankDir: 'TB',
  nodeSep: 40,
  rankSep: 60,
  animate: true,
  animationDuration: 300,
}

/** 从 CSS 变量读取主题色，使图谱跟随明暗主题切换 */
function readThemeColors() {
  const cs = getComputedStyle(document.documentElement)
  return {
    textPrimary: cs.getPropertyValue('--text-primary').trim() || '#e6edf3',
    textMuted: cs.getPropertyValue('--text-muted').trim() || '#6e7681',
    border: cs.getPropertyValue('--border').trim() || '#30363d',
  }
}

function getStyle(): cytoscape.Stylesheet[] {
  const { textPrimary, textMuted, border } = readThemeColors()
  return [
    { selector: 'node', style: {
      'label': 'data(label)', 'text-wrap': 'wrap', 'text-max-width': '120px',
      'font-size': '10px', 'text-valign': 'bottom', 'text-halign': 'center',
      'color': textPrimary, 'background-color': '#9B9B9B', 'width': 40, 'height': 40,
    }},
    { selector: 'node[node_type="target"]', style: {
      'shape': 'round-rectangle', 'background-color': '#4A90D9', 'color': '#fff',
    }},
    { selector: 'node[node_type="service"]', style: {
      'shape': 'ellipse', 'background-color': '#7ED321',
    }},
    { selector: 'node[node_type="action"]', style: {
      'shape': 'rectangle', 'background-color': '#9B9B9B', 'width': 30, 'height': 30,
    }},
    { selector: 'node[node_type="finding"]', style: {
      'shape': 'diamond', 'background-color': '#D0021B', 'color': '#fff',
    }},
    { selector: 'node[node_type="finding"][risk_score=3]', style: {
      'background-color': '#F5A623',
    }},
    { selector: 'node[node_type="finding"][risk_score=2]', style: {
      'background-color': '#F8E71C', 'color': textPrimary,
    }},
    { selector: 'node[node_type="finding"][risk_score<=1]', style: {
      'background-color': '#B8E986',
    }},
    { selector: 'node[node_type="credential"]', style: {
      'shape': 'hexagon', 'background-color': '#F5A623',
    }},
    { selector: 'edge', style: {
      'width': 2, 'line-color': border, 'target-arrow-color': border,
      'target-arrow-shape': 'triangle', 'curve-style': 'bezier',
      'font-size': '8px', 'color': textMuted,
    }},
    { selector: 'edge[edge_type="leads_to"]', style: {
      'line-color': '#4A90D9', 'target-arrow-color': '#4A90D9',
    }},
    { selector: 'edge[edge_type="discovers"]', style: {
      'line-color': '#D0021B', 'target-arrow-color': '#D0021B',
    }},
    { selector: 'edge[edge_type="has_service"]', style: {
      'line-color': '#7ED321', 'target-arrow-color': '#7ED321',
    }},
  ]
}

onMounted(() => {
  if (!cyRef.value) return
  cy = cytoscape({
    container: cyRef.value,
    elements: store.elements,
    style: getStyle(),
    layout: layoutOptions,
    wheelSensitivity: 0.3,
  })
  cy.on('tap', 'node', (evt) => {
    store.selectedNodeId = evt.target.id()
  })

  // 监听 data-theme 变化，重新应用图谱样式
  themeObserver = new MutationObserver(() => {
    if (cy) {
      cy.style(getStyle()).update()
    }
  })
  themeObserver.observe(document.documentElement, {
    attributes: true,
    attributeFilter: ['data-theme'],
  })
})

watch(() => store.elements, (elems) => {
  if (!cy) return
  // 增量添加：只加不存在的元素
  let added = false
  for (const el of elems) {
    const existing = cy.getElementById(el.data.id)
    if (existing.length === 0) {
      cy.add(el)
      added = true
    }
  }
  if (added) {
    cy.layout(layoutOptions).run()
  }
}, { deep: true })

onUnmounted(() => {
  themeObserver?.disconnect()
  themeObserver = null
  cy?.destroy()
  cy = null
})

function rerunLayout() {
  cy?.layout(layoutOptions).run()
}
function fitView() {
  cy?.fit(undefined, 40)
}
</script>

<template>
  <div class="chain-graph-container">
    <div class="chain-toolbar">
      <button @click="rerunLayout">重新布局</button>
      <button @click="fitView">适应屏幕</button>
      <span class="chain-stats">{{ store.nodeCount }} 节点 / {{ store.edgeCount }} 边</span>
    </div>
    <div ref="cyRef" class="cy-canvas" />
  </div>
</template>

<style scoped>
.chain-graph-container { display: flex; flex-direction: column; height: 100%; }
.chain-toolbar { padding: 6px 12px; display: flex; gap: 8px; align-items: center;
  border-bottom: 1px solid var(--border); background: var(--bg-surface); }
.chain-toolbar button { padding: 3px 10px; font-size: 12px; border: 1px solid var(--border);
  border-radius: 3px; background: transparent; color: var(--text-secondary); cursor: pointer; }
.chain-toolbar button:hover { background: var(--bg-hover); }
.chain-stats { margin-left: auto; font-size: 11px; color: var(--text-muted); }
.cy-canvas { flex: 1; min-height: 300px; background: var(--bg-primary); }
</style>