<script setup lang="ts">
import { useWebSocketStore } from '../stores/websocket'

const wsStore = useWebSocketStore()

function dismiss() {
  wsStore.flagFound = ''
}
</script>

<template>
  <Teleport to="body">
    <div v-if="wsStore.flagFound" class="flag-overlay" @click.self="dismiss">
      <div class="flag-box">
        <h2>Flag 已发现</h2>
        <div class="flag-text">{{ wsStore.flagFound }}</div>
        <button @click="dismiss">关闭</button>
      </div>
    </div>
  </Teleport>
</template>
