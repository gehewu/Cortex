<script setup lang="ts">
import { ref, onMounted, computed } from 'vue'

interface KBEntry {
  id: string
  content: string
  metadata: Record<string, any>
  content_preview?: string
}

interface ListResp {
  items: KBEntry[]
  total: number
  total_filtered: number
  page: number
  page_size: number
  total_pages: number
}

const query = ref('')
const results = ref<any[]>([])
const searching = ref(false)
const stats = ref({ total_entries: 0 })
const addContent = ref('')
const addTags = ref('')
const adding = ref(false)
const addMessage = ref('')

// 分页浏览
const entries = ref<KBEntry[]>([])
const totalFiltered = ref(0)
const total = ref(0)
const page = ref(1)
const pageSize = ref(10)
const totalPages = ref(0)
const browseSearch = ref('')
const typeFilter = ref('')
const loadingList = ref(false)

// 详情面板
const selectedEntry = ref<KBEntry | null>(null)
const editContent = ref('')
const editTags = ref('')
const editMode = ref(false)
const detailLoading = ref(false)
const detailMessage = ref('')

const tagOf = (meta: any) => {
  if (!meta) return ''
  return meta.tags || ''
}

onMounted(async () => {
  try {
    const res = await fetch('/api/kb/stats')
    if (res.ok) stats.value = await res.json()
  } catch {}
  await loadList()
})

async function loadList() {
  loadingList.value = true
  try {
    const params = new URLSearchParams({
      page: String(page.value),
      page_size: String(pageSize.value),
    })
    if (typeFilter.value) params.set('type_filter', typeFilter.value)
    if (browseSearch.value.trim()) params.set('search', browseSearch.value.trim())
    const res = await fetch(`/api/kb/entries?${params}`)
    if (!res.ok) throw new Error('加载失败')
    const data: ListResp = await res.json()
    entries.value = data.items
    total.value = data.total
    totalFiltered.value = data.total_filtered
    totalPages.value = data.total_pages
  } catch (e) {
    console.warn('List failed:', e)
    entries.value = []
  } finally {
    loadingList.value = false
  }
}

function goPage(p: number) {
  if (p < 1 || p > totalPages.value) return
  page.value = p
  loadList()
}

function onBrowseSearch() {
  page.value = 1
  loadList()
}

function onFilterChange() {
  page.value = 1
  loadList()
}

async function search() {
  if (!query.value.trim()) return
  searching.value = true
  try {
    const res = await fetch(`/api/kb/search?q=${encodeURIComponent(query.value)}&n=20`)
    const data = await res.json()
    results.value = data.results || []
  } catch (e) {
    console.warn('Search failed:', e)
  } finally {
    searching.value = false
  }
}

async function addEntry() {
  if (!addContent.value.trim()) return
  adding.value = true
  addMessage.value = ''
  try {
    const tags = addTags.value.split(',').map(t => t.trim()).filter(Boolean)
    const res = await fetch('/api/kb/entries', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: addContent.value.trim(), tags }),
    })
    if (res.ok) {
      addMessage.value = '添加成功'
      addContent.value = ''
      addTags.value = ''
      const s = await (await fetch('/api/kb/stats')).json()
      stats.value = s
      await loadList()
    } else {
      addMessage.value = '添加失败'
    }
  } catch (e) {
    addMessage.value = `${e}`
  } finally {
    adding.value = false
  }
}

async function viewEntry(entry: KBEntry) {
  detailLoading.value = true
  detailMessage.value = ''
  editMode.value = false
  try {
    const res = await fetch(`/api/kb/entries/${encodeURIComponent(entry.id)}`)
    if (!res.ok) throw new Error('加载详情失败')
    selectedEntry.value = await res.json()
    editContent.value = selectedEntry.value.content
    editTags.value = tagOf(selectedEntry.value.metadata)
  } catch (e) {
    detailMessage.value = `${e}`
  } finally {
    detailLoading.value = false
  }
}

function closeDetail() {
  selectedEntry.value = null
  editMode.value = false
  detailMessage.value = ''
}

function enterEdit() {
  if (!selectedEntry.value) return
  editContent.value = selectedEntry.value.content
  editTags.value = tagOf(selectedEntry.value.metadata)
  editMode.value = true
  detailMessage.value = ''
}

function cancelEdit() {
  editMode.value = false
  detailMessage.value = ''
}

async function saveEdit() {
  if (!selectedEntry.value || !editContent.value.trim()) return
  detailLoading.value = true
  detailMessage.value = ''
  try {
    const tags = editTags.value.split(',').map(t => t.trim()).filter(Boolean)
    const res = await fetch(`/api/kb/entries/${encodeURIComponent(selectedEntry.value.id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: editContent.value.trim(), tags }),
    })
    if (!res.ok) throw new Error('保存失败')
    detailMessage.value = '已保存'
    editMode.value = false
    await viewEntry(selectedEntry.value)
    await loadList()
  } catch (e) {
    detailMessage.value = `${e}`
  } finally {
    detailLoading.value = false
  }
}

async function deleteEntry(entry: KBEntry) {
  if (!confirm(`确定要删除此条目吗？\n\n${(entry.content_preview || entry.content).slice(0, 80)}...`)) return
  detailLoading.value = true
  try {
    const res = await fetch(`/api/kb/entries/${encodeURIComponent(entry.id)}`, {
      method: 'DELETE',
    })
    if (!res.ok) throw new Error('删除失败')
    detailMessage.value = '已删除'
    if (selectedEntry.value?.id === entry.id) {
      closeDetail()
    }
    await loadList()
    const s = await (await fetch('/api/kb/stats')).json()
    stats.value = s
  } catch (e) {
    detailMessage.value = `${e}`
  } finally {
    detailLoading.value = false
  }
}

const pageRange = computed(() => {
  const tp = totalPages.value
  if (tp <= 7) return Array.from({ length: tp }, (_, i) => i + 1)
  const cur = page.value
  const range: number[] = []
  if (cur <= 4) {
    for (let i = 1; i <= 5; i++) range.push(i)
    range.push(-1, tp)
  } else if (cur >= tp - 3) {
    range.push(1, -1)
    for (let i = tp - 4; i <= tp; i++) range.push(i)
  } else {
    range.push(1, -1, cur - 1, cur, cur + 1, -1, tp)
  }
  return range
})
</script>

<template>
  <div class="kb-view">
    <h2>知识库管理</h2>
    <p v-if="stats.total_entries > 0" class="kb-stats">共 {{ stats.total_entries }} 条知识条目</p>

    <!-- Add entry -->
    <div class="kb-section">
      <h3>添加条目</h3>
      <textarea
        v-model="addContent"
        placeholder="输入知识内容…"
        rows="4"
      />
      <input
        v-model="addTags"
        placeholder="标签（逗号分隔，如: web, sql-injection）"
      />
      <button @click="addEntry" :disabled="adding || !addContent.trim()">
        {{ adding ? '添加中…' : '添加' }}
      </button>
      <p v-if="addMessage" class="kb-msg">{{ addMessage }}</p>
    </div>

    <!-- Search -->
    <div class="kb-section">
      <h3>搜索</h3>
      <div class="kb-search-row">
        <input
          v-model="query"
          placeholder="输入搜索关键词（向量检索）…"
          @keyup.enter="search"
        />
        <button @click="search" :disabled="searching || !query.trim()">
          {{ searching ? '搜索中…' : '搜索' }}
        </button>
      </div>
      <div v-if="results.length > 0" class="kb-results">
        <div v-for="(r, i) in results" :key="i" class="kb-result-item">
          <div class="kb-result-content">{{ r.content }}</div>
          <div class="kb-result-meta">
            <span>相关度: {{ ((r.relevance_score || 0) * 100).toFixed(0) }}%</span>
            <span v-if="r.metadata?.tags"> 标签: {{ r.metadata.tags }}</span>
          </div>
        </div>
      </div>
      <div v-else-if="searching" class="kb-empty">搜索中…</div>
    </div>

    <!-- Browse all entries -->
    <div class="kb-section">
      <h3>浏览所有条目</h3>

      <div class="kb-browse-filters">
        <input
          v-model="browseSearch"
          placeholder="按内容过滤（子串）…"
          @keyup.enter="onBrowseSearch"
        />
        <select v-model="typeFilter" @change="onFilterChange">
          <option value="">所有类型</option>
          <option value="general">general</option>
          <option value="tool">tool</option>
          <option value="problem_solution">problem_solution</option>
          <option value="step_memory">step_memory</option>
          <option value="prompt_weakness">prompt_weakness</option>
          <option value="tool_feedback">tool_feedback</option>
        </select>
        <button @click="onBrowseSearch" :disabled="loadingList">应用</button>
      </div>

      <div v-if="loadingList" class="kb-empty">加载中…</div>
      <div v-else-if="entries.length === 0" class="kb-empty">无匹配条目</div>
      <div v-else class="kb-list">
        <div
          v-for="entry in entries"
          :key="entry.id"
          class="kb-list-item"
          :class="{ active: selectedEntry?.id === entry.id }"
          @click="viewEntry(entry)"
        >
          <div class="kb-list-preview">{{ entry.content_preview || entry.content }}</div>
          <div class="kb-list-meta">
            <span v-if="entry.metadata?.type" class="kb-type">{{ entry.metadata.type }}</span>
            <span v-if="entry.metadata?.tags"> {{ entry.metadata.tags }}</span>
            <span class="kb-id">{{ entry.id.slice(0, 8) }}</span>
            <button
              class="kb-del-btn"
              title="删除"
              @click.stop="deleteEntry(entry)"
            >×</button>
          </div>
        </div>
      </div>

      <!-- 分页 -->
      <div v-if="totalPages > 1" class="kb-pagination">
        <button :disabled="page <= 1" @click="goPage(1)">«</button>
        <button :disabled="page <= 1" @click="goPage(page - 1)">‹</button>
        <template v-for="(p, i) in pageRange" :key="i">
          <span v-if="p === -1" class="kb-ellipsis">…</span>
          <button
            v-else
            :class="{ active: p === page }"
            @click="goPage(p)"
          >{{ p }}</button>
        </template>
        <button :disabled="page >= totalPages" @click="goPage(page + 1)">›</button>
        <button :disabled="page >= totalPages" @click="goPage(totalPages)">»</button>
        <span class="kb-page-info">第 {{ page }}/{{ totalPages }} 页 · 共 {{ totalFiltered }} 条</span>
      </div>
    </div>

    <!-- 详情面板（模态） -->
    <div v-if="selectedEntry" class="kb-detail-mask" @click="closeDetail">
      <div class="kb-detail" @click.stop>
        <div class="kb-detail-header">
          <h3>知识详情</h3>
          <button class="kb-close" @click="closeDetail">×</button>
        </div>
        <div class="kb-detail-body">
          <div class="kb-detail-row">
            <label>ID</label>
            <code>{{ selectedEntry.id }}</code>
          </div>
          <div class="kb-detail-row">
            <label>类型</label>
            <span>{{ selectedEntry.metadata?.type || '-' }}</span>
          </div>
          <div class="kb-detail-row">
            <label>标签</label>
            <span v-if="!editMode">{{ tagOf(selectedEntry.metadata) || '-' }}</span>
            <input v-else v-model="editTags" />
          </div>
          <div class="kb-detail-row kb-detail-content">
            <label>内容</label>
            <textarea
              v-if="editMode"
              v-model="editContent"
              rows="12"
            />
            <pre v-else>{{ selectedEntry.content }}</pre>
          </div>
          <p v-if="detailMessage" class="kb-msg">{{ detailMessage }}</p>
        </div>
        <div class="kb-detail-footer">
          <button v-if="!editMode" @click="enterEdit" :disabled="detailLoading">编辑</button>
          <template v-else>
            <button @click="saveEdit" :disabled="detailLoading || !editContent.trim()">保存</button>
            <button @click="cancelEdit" :disabled="detailLoading">取消</button>
          </template>
          <button
            class="kb-danger"
            @click="deleteEntry(selectedEntry)"
            :disabled="detailLoading"
          >删除</button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.kb-view {
  padding: 24px;
  max-width: 900px;
  overflow-y: auto;
  height: 100%;
}
.kb-view h2 {
  margin-bottom: 4px;
}
.kb-stats {
  color: var(--text-muted);
  font-size: 13px;
  margin-bottom: 20px;
}
.kb-section {
  margin-bottom: 24px;
  padding: 16px;
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
}
.kb-section h3 {
  font-size: 14px;
  margin-bottom: 12px;
}
.kb-search-row {
  display: flex;
  gap: 8px;
}
.kb-search-row input {
  flex: 1;
  padding: 8px 12px;
  font-size: 13px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg-primary);
  color: var(--text-primary);
  outline: none;
}
.kb-search-row input:focus {
  border-color: var(--accent-blue);
}
.kb-search-row button {
  padding: 8px 20px;
  font-size: 13px;
  font-weight: 600;
  background: var(--accent-blue);
  color: #fff;
  border: none;
  border-radius: var(--radius);
  cursor: pointer;
}
.kb-search-row button:disabled {
  opacity: 0.5;
}
.kb-results {
  margin-top: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.kb-result-item {
  padding: 10px 12px;
  background: var(--bg-primary);
  border: 1px solid var(--border);
  border-radius: var(--radius);
}
.kb-result-content {
  font-size: 13px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
}
.kb-result-meta {
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 6px;
}
.kb-empty {
  color: var(--text-muted);
  font-size: 13px;
  text-align: center;
  padding: 20px;
}
.kb-section textarea {
  width: 100%;
  padding: 8px 12px;
  font-size: 13px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg-primary);
  color: var(--text-primary);
  resize: vertical;
  outline: none;
  margin-bottom: 8px;
  font-family: var(--font-mono);
}
.kb-section textarea:focus {
  border-color: var(--accent-blue);
}
.kb-section input,
.kb-section select {
  padding: 8px 12px;
  font-size: 13px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg-primary);
  color: var(--text-primary);
  outline: none;
  margin-bottom: 8px;
}
.kb-section input:focus,
.kb-section select:focus {
  border-color: var(--accent-blue);
}
.kb-section button {
  padding: 8px 20px;
  font-size: 13px;
  font-weight: 600;
  background: var(--accent);
  color: #fff;
  border: none;
  border-radius: var(--radius);
  cursor: pointer;
}
.kb-section button:disabled {
  opacity: 0.5;
}
.kb-msg {
  font-size: 13px;
  margin-top: 8px;
}

/* 浏览过滤 */
.kb-browse-filters {
  display: flex;
  gap: 8px;
  margin-bottom: 12px;
}
.kb-browse-filters input {
  flex: 1;
  margin: 0;
}
.kb-browse-filters select {
  width: 160px;
  margin: 0;
}
.kb-browse-filters button {
  width: auto;
}

/* 条目列表 */
.kb-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-height: 480px;
  overflow-y: auto;
}
.kb-list-item {
  padding: 10px 12px;
  background: var(--bg-primary);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  cursor: pointer;
  transition: background 0.1s;
}
.kb-list-item:hover {
  background: var(--bg-hover);
}
.kb-list-item.active {
  background: color-mix(in srgb, var(--accent-blue) 12%, var(--bg-primary));
  border-color: var(--accent-blue);
}
.kb-list-preview {
  font-size: 13px;
  line-height: 1.5;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  word-break: break-word;
}
.kb-list-meta {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 6px;
}
.kb-type {
  background: var(--accent-blue);
  color: #fff;
  padding: 1px 6px;
  border-radius: 3px;
  font-size: 10px;
  text-transform: uppercase;
}
.kb-id {
  font-family: var(--font-mono);
  opacity: 0.6;
}
.kb-del-btn {
  margin-left: auto;
  width: 24px;
  height: 24px;
  padding: 0;
  background: transparent;
  color: var(--text-muted);
  font-size: 18px;
  line-height: 1;
  border: 1px solid var(--border);
  border-radius: 3px;
  cursor: pointer;
}
.kb-del-btn:hover {
  background: var(--danger);
  color: #fff;
  border-color: var(--danger);
}

/* 分页 */
.kb-pagination {
  display: flex;
  align-items: center;
  gap: 4px;
  margin-top: 12px;
  flex-wrap: wrap;
}
.kb-pagination button {
  width: 32px;
  height: 32px;
  padding: 0;
  font-size: 12px;
  background: var(--bg-primary);
  color: var(--text-primary);
  border: 1px solid var(--border);
}
.kb-pagination button.active {
  background: var(--accent-blue);
  color: #fff;
  border-color: var(--accent-blue);
}
.kb-pagination button:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}
.kb-ellipsis {
  width: 24px;
  text-align: center;
  color: var(--text-muted);
}
.kb-page-info {
  margin-left: auto;
  font-size: 11px;
  color: var(--text-muted);
}

/* 详情面板 */
.kb-detail-mask {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.5);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 1000;
}
.kb-detail {
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  width: 700px;
  max-width: 90vw;
  max-height: 85vh;
  display: flex;
  flex-direction: column;
}
.kb-detail-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 12px 16px;
  border-bottom: 1px solid var(--border);
}
.kb-detail-header h3 {
  font-size: 14px;
  margin: 0;
}
.kb-close {
  width: 32px;
  height: 32px;
  padding: 0;
  font-size: 20px;
  background: transparent;
  color: var(--text-muted);
  border: none;
  border-radius: 3px;
  cursor: pointer;
}
.kb-close:hover {
  background: var(--bg-hover);
}
.kb-detail-body {
  padding: 16px;
  overflow-y: auto;
  flex: 1;
}
.kb-detail-row {
  display: flex;
  gap: 12px;
  margin-bottom: 12px;
  font-size: 13px;
}
.kb-detail-row label {
  min-width: 60px;
  color: var(--text-muted);
  font-weight: 500;
}
.kb-detail-row code {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  word-break: break-all;
}
.kb-detail-content pre {
  flex: 1;
  margin: 0;
  padding: 12px;
  background: var(--bg-primary);
  border: 1px solid var(--border);
  border-radius: 3px;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 320px;
  overflow-y: auto;
}
.kb-detail-content textarea {
  flex: 1;
  padding: 12px;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.5;
  background: var(--bg-primary);
  color: var(--text-primary);
  border: 1px solid var(--border);
  border-radius: 3px;
  resize: vertical;
  outline: none;
}
.kb-detail-content textarea:focus {
  border-color: var(--accent-blue);
}
.kb-detail-row input {
  flex: 1;
  margin: 0;
}
.kb-detail-footer {
  display: flex;
  gap: 8px;
  padding: 12px 16px;
  border-top: 1px solid var(--border);
}
.kb-detail-footer button {
  padding: 6px 16px;
  font-size: 13px;
  font-weight: 500;
  background: var(--accent);
  color: #fff;
  border: none;
  border-radius: var(--radius);
  cursor: pointer;
}
.kb-detail-footer button:disabled {
  opacity: 0.5;
}
.kb-danger {
  margin-left: auto;
  background: var(--danger) !important;
}
</style>
