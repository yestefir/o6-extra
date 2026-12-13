<script setup lang="ts">
import { ref } from 'vue'
import { Network } from '@lucide/vue'

const { t } = useConsoleLocale()
type Result = {
  trusted_peer: boolean
  resolution: { ip: string; source: string; skipped_hops: number } | null
}
const peer = ref('')
const forwarded = ref('')
const cloudflare = ref('')
const busy = ref(false)
const result = ref<Result>()
const error = ref('')
function reset() {
  result.value = undefined
  error.value = ''
}
async function resolve() {
  reset()
  busy.value = true
  try {
    result.value = await $fetch<Result>('/api/manage/client-ip/resolve', {
      method: 'POST',
      body: { peer: peer.value, forwarded_for: forwarded.value, cf_connecting_ip: cloudflare.value },
    })
  } catch (reason) {
    const status = (reason as { statusCode?: number }).statusCode
    error.value = t(status === 400 ? 'invalidPeer' : status === 501 ? 'delegatedIP' : 'upstreamFailure')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <form class="panel diagnostics" @submit.prevent="resolve" @input="reset">
    <h2><Network :size="18" /> {{ t('ipDiagnostics') }}</h2>
    <p>{{ t('ipHint') }}</p>
    <fieldset :disabled="busy">
      <label>{{ t('ipPeer') }}<input v-model.trim="peer" required maxlength="64" placeholder="192.0.2.10" /></label>
      <label>X-Forwarded-For<input v-model.trim="forwarded" maxlength="16384" placeholder="203.0.113.19, 192.0.2.1" /></label>
      <label>CF-Connecting-IP<input v-model.trim="cloudflare" maxlength="128" placeholder="203.0.113.19" /></label>
      <button class="secondary-button" type="submit">{{ t('resolveIP') }}</button>
    </fieldset>
    <p v-if="error" role="alert">{{ error }}</p>
    <output v-if="result">
      <strong>{{ t(result.trusted_peer ? 'trustedPeer' : 'directPeer') }}</strong>
      <template v-if="result.resolution">
        <code>{{ result.resolution.ip }}</code>
        <span>{{ result.resolution.source }}</span>
        <span v-if="result.resolution.source === 'x-forwarded-for'">{{ t('skippedHops', { count: result.resolution.skipped_hops }) }}</span>
      </template>
      <span v-else>{{ t('invalidChain') }}</span>
    </output>
  </form>
</template>

<style scoped>
.diagnostics { padding: 20px; display: grid; gap: 12px; margin-top: 18px; font-size: 13px }
h2, fieldset, output { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; padding: 0; margin: 0; border: none; min-width: 0 }
h2 { font-size: 16px }
fieldset { align-items: flex-end }
p { margin: 0; color: var(--muted); line-height: 1.5 }
label { display: grid; gap: 6px; flex: 1 1 160px; min-width: 0 }
label:nth-child(2) { flex: 2 1 240px }
input, output { padding: 10px; border-radius: 6px; background: var(--surface-2); color: var(--text); min-width: 0; border: 1px solid var(--line) }
code { overflow-wrap: anywhere }
</style>
