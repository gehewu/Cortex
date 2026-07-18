<script setup lang="ts">
import { ref, onMounted, computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'

const route = useRoute()
const router = useRouter()
const entries = ref<any[]>([])
const selectedContent = ref('')
const selectedFile = ref('')
const loading = ref(false)
const activeTab = ref<'writeup' | 'report'>('writeup')

const isDetail = computed(() => !!route.params.filename)

const filteredEntries = computed(() =>
  entries.value.filter(e => e.type === activeTab.value)
)

onMounted(async () => {
  if (isDetail.value) {
    await loadFile(route.params.filename as string)
  }
  await listEntries()
})

async function listEntries() {
  try {
    const res = await fetch('/api/writeups')
    if (res.ok) {
      const data = await res.json()
      entries.value = data.writeups || []
    }
  } catch {}
}

async function loadFile(filename: string) {
  loading.value = true
  selectedFile.value = filename
  try {
    const res = await fetch(`/api/writeups/${encodeURIComponent(filename)}`)
    if (res.ok) {
      const data = await res.json()
      selectedContent.value = data.content || ''
    } else {
      selectedContent.value = '*文件未找到*'
    }
  } catch {
    selectedContent.value = '*加载失败*'
  } finally {
    loading.value = false
  }
}

function viewFile(filename: string) {
  router.push(`/writeups/${encodeURIComponent(filename)}`)
  loadFile(filename)
}

function goBack() {
  router.push('/writeups')
  selectedContent.value = ''
  selectedFile.value = ''
}

function simpleMarkdown(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/^### (.+)$/gm, '<h3>$1</h3>')
    .replace(/^## (.+)$/gm, '<h2>$1</h2>')
    .replace(/^# (.+)$/gm, '<h1>$1</h1>')
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/\*(.+?)\*/g, '<em>$1</em>')
    .replace(/`(.+?)`/g, '<code>$1</code>')
    .replace(/```(\w*)\n([\s\S]*?)```/g, '<pre><code>$2</code></pre>')
    .replace(/^---$/gm, '<hr>')
    .replace(/\n\n/g, '</p><p>')
    .replace(/\n/g, '<br>')
}

function fileLabel(entry: any): string {
  return entry.filename.replace(/^(writeup|pentest_report)_\w+_/, '')
}
</script>

<template>
  <div class="writeup-view">
    <div v-if="loading" class="writeup-loading">加载中…</div>

    <!-- Detail view -->
    <template v-if="isDetail && selectedContent">
      <div class="writeup-header">
        <button class="back-btn" @click="goBack">← 返回列表</button>
        <span class="writeup-filename">{{ selectedFile }}</span>
      </div>
      <div class="writeup-content" v-html="simpleMarkdown(selectedContent)" />
    </template>

    <!-- List view -->
    <template v-else>
      <h2>报告列表</h2>

      <!-- Tabs -->
      <div class="tab-bar">
        <button
          class="tab-btn"
          :class="{ active: activeTab === 'writeup' }"
          @click="activeTab = 'writeup'"
        >
          CTF Writeups
          <span class="tab-count">{{ entries.filter(e => e.type === 'writeup').length }}</span>
        </button>
        <button
          class="tab-btn"
          :class="{ active: activeTab === 'report' }"
          @click="activeTab = 'report'"
        >
          渗透测试报告
          <span class="tab-count">{{ entries.filter(e => e.type === 'report').length }}</span>
        </button>
      </div>

      <p v-if="filteredEntries.length === 0" class="writeup-empty">暂无 {{ activeTab === 'writeup' ? 'writeup' : '报告' }}</p>
      <div v-for="w in filteredEntries" :key="w.filename" class="writeup-item">
        <span class="writeup-name">{{ fileLabel(w) }}</span>
        <span class="writeup-date">{{ w.modified?.split('T')[0] }}</span>
        <span class="writeup-size">{{ (w.size / 1024).toFixed(1) }} KB</span>
        <button @click="viewFile(w.filename)">查看</button>
      </div>
    </template>
  </div>
</template>

<style scoped>
.writeup-view {
  padding: 24px;
  max-width: 900px;
  overflow-y: auto;
  height: 100%;
}
.writeup-view h2 {
  margin-bottom: 16px;
}
.writeup-loading {
  text-align: center;
  color: var(--text-muted);
  padding: 40px;
}
.writeup-empty {
  color: var(--text-muted);
  text-align: center;
  padding: 40px;
}
.writeup-header {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 20px;
}
.writeup-filename {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-muted);
}
.writeup-content {
  font-size: 14px;
  line-height: 1.7;
}
.writeup-content h1 { font-size: 24px; margin: 16px 0 8px; }
.writeup-content h2 { font-size: 20px; margin: 14px 0 6px; }
.writeup-content h3 { font-size: 16px; margin: 12px 0 4px; }
.writeup-content p { margin: 8px 0; }
.writeup-content code {
  font-family: var(--font-mono);
  font-size: 13px;
  background: var(--bg-surface);
  padding: 2px 6px;
  border-radius: 3px;
}
.writeup-content pre {
  background: var(--bg-secondary);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 12px 16px;
  overflow-x: auto;
  margin: 12px 0;
}
.writeup-content pre code {
  background: none;
  padding: 0;
}
.writeup-content hr {
  border: none;
  border-top: 1px solid var(--border);
  margin: 20px 0;
}
.writeup-item {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 8px 0;
  border-bottom: 1px solid var(--border);
}
.writeup-name {
  flex: 1;
  font-family: var(--font-mono);
  font-size: 13px;
}
.writeup-date {
  font-size: 12px;
  color: var(--text-muted);
}
.writeup-size {
  font-size: 12px;
  color: var(--text-muted);
  width: 60px;
  text-align: right;
}
.writeup-item button {
  padding: 4px 16px;
  font-size: 12px;
  font-weight: 600;
  color: var(--accent-blue);
  background: none;
  border: 1px solid var(--accent-blue);
  border-radius: var(--radius);
  cursor: pointer;
}
.writeup-item button:hover {
  background: var(--accent-blue);
  color: #fff;
}
.back-btn {
  padding: 4px 12px;
  font-size: 13px;
  color: var(--text-secondary);
  background: none;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  cursor: pointer;
}
.back-btn:hover {
  color: var(--text-primary);
  border-color: var(--text-muted);
}

/* Tabs */
.tab-bar {
  display: flex;
  gap: 4px;
  margin-bottom: 16px;
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 3px;
}
.tab-btn {
  flex: 1;
  padding: 7px 16px;
  font-size: 13px;
  font-weight: 500;
  background: none;
  color: var(--text-secondary);
  border: none;
  border-radius: calc(var(--radius) - 2px);
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  transition: all 0.15s;
}
.tab-btn:hover {
  color: var(--text-primary);
  background: var(--bg-hover);
}
.tab-btn.active {
  color: var(--text-primary);
  background: var(--bg-primary);
  font-weight: 600;
}
.tab-count {
  font-size: 11px;
  padding: 1px 6px;
  border-radius: 10px;
  background: var(--bg-hover);
  color: var(--text-muted);
}
.tab-btn.active .tab-count {
  background: var(--accent-blue);
  color: #fff;
}
</style>
