<script setup lang="ts">
import { onMounted, onUnmounted, watch, ref } from 'vue'
import cytoscape from 'cytoscape'
import dagre from 'cytoscape-dagre'
import { useFactGraphStore } from '../stores/factGraph'

cytoscape.use(dagre)

const store = useFactGraphStore()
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
    // ── 节点默认样式 ──
    { selector: 'node', style: {
      'label': 'data(label)', 'text-wrap': 'wrap', 'text-max-width': '120px',
      'font-size': '10px', 'text-valign': 'bottom', 'text-halign': 'center',
      'color': textPrimary, 'background-color': '#9B9B9B', 'width': 36, 'height': 36,
    }},
    // ── fact 节点（按 category 着色） ──
    { selector: 'node[node_type="fact"][category="service"]', style: {
      'shape': 'ellipse', 'background-color': '#7ED321',
    }},
    { selector: 'node[node_type="fact"][category="vuln"]', style: {
      'shape': 'diamond', 'background-color': '#D0021B', 'color': '#fff',
    }},
    { selector: 'node[node_type="fact"][category="cred"]', style: {
      'shape': 'hexagon', 'background-color': '#F5A623',
    }},
    { selector: 'node[node_type="fact"][category="flag"]', style: {
      'shape': 'star', 'background-color': '#FFD700', 'width': 44, 'height': 44,
    }},
    { selector: 'node[node_type="fact"][category="classification"]', style: {
      'shape': 'round-rectangle', 'background-color': '#50E3C2',
    }},
    { selector: 'node[node_type="fact"][category="note"]', style: {
      'shape': 'ellipse', 'background-color': '#9B9B9B',
    }},
    // ── hypothesis 节点（按 status 着色） ──
    { selector: 'node[node_type="hypothesis"]', style: {
      'shape': 'rectangle', 'width': 40, 'height': 40,
    }},
    { selector: 'node[node_type="hypothesis"][category="active"]', style: {
      'background-color': '#9013FE', 'color': '#fff',
    }},
    { selector: 'node[node_type="hypothesis"][category="confirmed"]', style: {
      'background-color': '#7ED321', 'color': '#fff',
    }},
    { selector: 'node[node_type="hypothesis"][category="falsified"]', style: {
      'background-color': '#D0021B', 'color': '#fff',
    }},
    { selector: 'node[node_type="hypothesis"][category="blocked"]', style: {
      'background-color': '#F8E71C',
    }},
    // ── 边默认样式 ──
    { selector: 'edge', style: {
      'width': 2, 'line-color': border, 'target-arrow-color': border,
      'target-arrow-shape': 'triangle', 'curve-style': 'bezier',
      'font-size': '8px', 'color': textMuted,
    }},
    // ── 边按类型着色 ──
    { selector: 'edge[edge_type="supports"]', style: {
      'line-color': '#7ED321', 'target-arrow-color': '#7ED321',
    }},
    { selector: 'edge[edge_type="contradicts"]', style: {
      'line-color': '#D0021B', 'target-arrow-color': '#D0021B',
      'line-style': 'dashed',
    }},
    { selector: 'edge[edge_type="leads_to"]', style: {
      'line-color': '#4A90D9', 'target-arrow-color': '#4A90D9',
    }},
    { selector: 'edge[edge_type="enables"]', style: {
      'line-color': '#F5A623', 'target-arrow-color': '#F5A623',
    }},
    { selector: 'edge[edge_type="depends_on"]', style: {
      'line-color': border, 'target-arrow-color': border,
      'line-style': 'dotted',
    }},
    { selector: 'edge[edge_type="derives_from"]', style: {
      'line-color': '#9013FE', 'target-arrow-color': '#9013FE',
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
  // 增量添加：只加不存在的元素；对已存在的 hypothesis 节点更新 data（状态变更）
  let added = false
  for (const el of elems) {
    const existing = cy.getElementById(el.data.id)
    if (existing.length === 0) {
      cy.add(el)
      added = true
    } else if (existing.is('node')) {
      // 更新节点 data（category/label/metadata 可能变化）
      existing.data(el.data)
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
  <div class="fact-graph-container">
    <div class="fact-toolbar">
      <button @click="rerunLayout">重新布局</button>
      <button @click="fitView">适应屏幕</button>
      <span class="fact-stats">{{ store.nodeCount }} 节点 / {{ store.edgeCount }} 边</span>
    </div>
    <div ref="cyRef" class="cy-canvas" />
  </div>
</template>

<style scoped>
.fact-graph-container { display: flex; flex-direction: column; height: 100%; }
.fact-toolbar { padding: 6px 12px; display: flex; gap: 8px; align-items: center;
  border-bottom: 1px solid var(--border); background: var(--bg-surface); }
.fact-toolbar button { padding: 3px 10px; font-size: 12px; border: 1px solid var(--border);
  border-radius: 3px; background: transparent; color: var(--text-secondary); cursor: pointer; }
.fact-toolbar button:hover { background: var(--bg-hover); }
.fact-stats { margin-left: auto; font-size: 11px; color: var(--text-muted); }
.cy-canvas { flex: 1; min-height: 300px; background: var(--bg-primary); }
</style>