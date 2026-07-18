<script setup lang="ts">
import { ref, watch } from 'vue'
import type { TextRequest } from '../types/messages'
import { useWebSocketStore } from '../stores/websocket'

const props = defineProps<{
  request: TextRequest | null
}>()

const wsStore = useWebSocketStore()
const text = ref('')
const inputRef = ref<HTMLInputElement | null>(null)

watch(
  () => props.request,
  (r) => {
    if (r) {
      text.value = ''
      // Focus the input after the dialog appears
      setTimeout(() => inputRef.value?.focus(), 50)
    }
  }
)

function submit() {
  if (props.request) {
    wsStore.sendText(props.request.id, text.value)
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="request" class="dialog-overlay" @click.self>
      <div class="dialog-box">
        <div class="dialog-question">{{ request.question }}</div>
        <input
          ref="inputRef"
          v-model="text"
          class="dialog-input"
          placeholder="输入回复…"
          @keyup.enter="submit"
        />
        <div class="dialog-options">
          <button
            class="primary"
            @click="submit"
          >
            提交
          </button>
        </div>
      </div>
    </div>
  </Teleport>
</template>

<style scoped>
.dialog-input {
  width: 100%;
  padding: 8px 12px;
  font-size: 14px;
  font-family: var(--font-mono);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg-surface);
  color: var(--text-primary);
  outline: none;
  margin-bottom: 16px;
}
.dialog-input:focus {
  border-color: var(--accent-blue);
}
</style>
