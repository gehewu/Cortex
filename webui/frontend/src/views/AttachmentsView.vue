<script setup lang="ts">
import { ref, onMounted } from 'vue'

interface Attachment {
  filename: string
  size: number
  modified: string
}

const attachments = ref<Attachment[]>([])
const loading = ref(false)
const uploading = ref(false)
const error = ref('')
const dragOver = ref(false)

onMounted(() => fetchAttachments())

async function fetchAttachments() {
  loading.value = true
  error.value = ''
  try {
    const res = await fetch('/api/attachments')
    if (res.ok) {
      attachments.value = (await res.json()).attachments || []
    }
  } catch (e) {
    error.value = '加载附件列表失败'
  } finally {
    loading.value = false
  }
}

async function uploadFile(file: File) {
  uploading.value = true
  error.value = ''
  try {
    const form = new FormData()
    form.append('file', file)
    const res = await fetch('/api/attachments', { method: 'POST', body: form })
    if (res.ok) {
      await fetchAttachments()
    } else {
      const msg = (await res.json()).detail || '上传失败'
      error.value = msg
    }
  } catch {
    error.value = '上传失败'
  } finally {
    uploading.value = false
  }
}

function onFileInput(e: Event) {
  const input = e.target as HTMLInputElement
  if (input.files?.length) {
    uploadFile(input.files[0])
    input.value = ''
  }
}

function onDrop(e: DragEvent) {
  dragOver.value = false
  if (e.dataTransfer?.files.length) {
    uploadFile(e.dataTransfer.files[0])
  }
}

async function deleteFile(filename: string) {
  if (!confirm(`确定删除 "${filename}"？`)) return
  try {
    const res = await fetch(`/api/attachments/${encodeURIComponent(filename)}`, { method: 'DELETE' })
    if (res.ok) {
      await fetchAttachments()
    }
  } catch {
    error.value = '删除失败'
  }
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

function formatDate(iso: string): string {
  return iso?.split('T')[0] || ''
}
</script>

<template>
  <div class="attachments-view">
    <h2>附件管理</h2>
    <p class="subtitle">CTF 和渗透测试模式共用 attachments/ 目录。支持任意文件类型。</p>

    <!-- Upload zone -->
    <div
      class="upload-zone"
      :class="{ dragover: dragOver, uploading }"
      @dragover.prevent="dragOver = true"
      @dragleave.prevent="dragOver = false"
      @drop.prevent="onDrop"
      @click="$refs.fileInput?.click()"
    >
      <input
        ref="fileInput"
        type="file"
        style="display:none"
        @change="onFileInput"
      />
      <div class="upload-icon">+</div>
      <div class="upload-text">
        {{ uploading ? '上传中…' : '点击选择文件或将文件拖拽到这里上传' }}
      </div>
      <div v-if="uploading" class="upload-spinner" />
    </div>

    <!-- Error -->
    <div v-if="error" class="upload-error">{{ error }}</div>

    <!-- File list -->
    <div v-if="loading" class="loading">加载中…</div>

    <div v-else-if="attachments.length === 0" class="empty">
      暂无附件
    </div>

    <div v-else class="file-list">
      <div v-for="f in attachments" :key="f.filename" class="file-item">
        <div class="file-icon">{{ f.filename.match(/\.(\w+)$/)?.[1]?.toUpperCase() || 'BIN' }}</div>
        <div class="file-info">
          <div class="file-name">{{ f.filename }}</div>
          <div class="file-meta">
            <span>{{ formatSize(f.size) }}</span>
            <span>{{ formatDate(f.modified) }}</span>
          </div>
        </div>
        <div class="file-actions">
          <a
            class="action-btn download"
            :href="`/api/attachments/${encodeURIComponent(f.filename)}`"
            :download="f.filename"
            title="下载"
          >下载</a>
          <button
            class="action-btn delete"
            @click="deleteFile(f.filename)"
            title="删除"
          >删除</button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.attachments-view {
  padding: 24px;
  max-width: 800px;
  overflow-y: auto;
  height: 100%;
}
.attachments-view h2 {
  margin-bottom: 4px;
}
.subtitle {
  color: var(--text-muted);
  font-size: 13px;
  margin-bottom: 20px;
}

/* Upload zone */
.upload-zone {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 32px;
  margin-bottom: 20px;
  border: 2px dashed var(--border);
  border-radius: var(--radius);
  background: var(--bg-surface);
  cursor: pointer;
  transition: all 0.15s;
  position: relative;
}
.upload-zone:hover,
.upload-zone.dragover {
  border-color: var(--accent-blue);
  background: color-mix(in srgb, var(--accent-blue) 5%, var(--bg-surface));
}
.upload-zone.uploading {
  pointer-events: none;
  opacity: 0.6;
}
.upload-icon {
  font-size: 32px;
  font-weight: 300;
  color: var(--text-muted);
  line-height: 1;
}
.upload-text {
  font-size: 13px;
  color: var(--text-muted);
}
.upload-spinner {
  width: 20px;
  height: 20px;
  border: 2px solid var(--border);
  border-top-color: var(--accent-blue);
  border-radius: 50%;
  animation: spin 0.6s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }

.upload-error {
  color: var(--danger);
  font-size: 13px;
  margin-bottom: 12px;
  padding: 8px 12px;
  background: color-mix(in srgb, var(--danger) 10%, var(--bg-surface));
  border-radius: var(--radius);
}

.loading, .empty {
  text-align: center;
  color: var(--text-muted);
  padding: 40px;
  font-size: 13px;
}

/* File list */
.file-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.file-item {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 14px;
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  transition: border-color 0.15s;
}
.file-item:hover {
  border-color: var(--text-muted);
}
.file-icon {
  flex-shrink: 0;
  width: 40px;
  height: 40px;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 10px;
  font-weight: 700;
  color: var(--accent-blue);
  background: color-mix(in srgb, var(--accent-blue) 12%, transparent);
  border-radius: 6px;
}
.file-info {
  flex: 1;
  min-width: 0;
}
.file-name {
  font-family: var(--font-mono);
  font-size: 13px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.file-meta {
  display: flex;
  gap: 12px;
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 2px;
}
.file-actions {
  display: flex;
  gap: 6px;
  flex-shrink: 0;
}
.action-btn {
  padding: 4px 12px;
  font-size: 12px;
  font-weight: 600;
  border-radius: var(--radius);
  cursor: pointer;
  text-decoration: none;
  background: none;
  border: 1px solid var(--border);
  color: var(--text-secondary);
  transition: all 0.15s;
}
.action-btn:hover {
  border-color: var(--text-muted);
  color: var(--text-primary);
}
.action-btn.download {
  color: var(--accent-blue);
  border-color: var(--accent-blue);
}
.action-btn.download:hover {
  background: var(--accent-blue);
  color: #fff;
}
.action-btn.delete {
  color: var(--danger);
  border-color: var(--danger);
}
.action-btn.delete:hover {
  background: var(--danger);
  color: #fff;
}
</style>
