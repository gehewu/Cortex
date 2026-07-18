<script setup lang="ts">
import type { DecisionRequest } from '../types/messages'
import { useWebSocketStore } from '../stores/websocket'

const props = defineProps<{
  decision: DecisionRequest | null
}>()

const wsStore = useWebSocketStore()

function choose(option: string) {
  if (props.decision) {
    wsStore.sendDecision(props.decision.id, option)
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="decision" class="dialog-overlay" @click.self>
      <div class="dialog-box">
        <div class="dialog-question">{{ decision.question }}</div>
        <div class="dialog-options">
          <button
            v-for="opt in decision.options"
            :key="opt"
            :class="{ primary: opt === decision.options[0] }"
            @click="choose(opt)"
          >
            {{ opt }}
          </button>
        </div>
      </div>
    </div>
  </Teleport>
</template>
