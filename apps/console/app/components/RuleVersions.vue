<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { GitCompare, History } from '@lucide/vue'

type State = { digest: string; source_digest: string | null; version: number; persistent: boolean; history: string[] }
type Choice = { base_digest: string; base_version: number; digest: string; source: boolean }
type Change = { name: string; site: string | null; change: 'added' | 'removed' | 'changed' | 'moved' }
const props = defineProps<{ updated: Date | null }>()
const { t } = useConsoleLocale()
const { data, refresh, error, status } = await useFetch<State>('/api/manage/rules/versions', { server: false })
const review = ref<{ choice: Choice; changes: Change[] }>()
const pending = ref<{ version: number; digest: string }>()
const busy = ref(false)
const failure = ref('')
const candidates = computed(() => {
  const state = data.value
  if (!state) return []
  const choices = state.history.map(digest => ({ digest, source: false }))
  if (state.source_digest && state.source_digest !== state.digest)
    choices.unshift({ digest: state.source_digest, source: true })
  return choices
})
const stale = computed(() => {
  const selection = review.value?.choice
  return selection && (selection.base_version !== data.value?.version || selection.base_digest !== data.value?.digest
    || !candidates.value.some(c => c.digest === selection.digest && c.source === selection.source))
})
watch(() => props.updated, () => { if (!busy.value) void refresh() })
const confirmed = computed(() => pending.value && pending.value.version === data.value?.version
  && pending.value.digest === data.value?.digest)

function describe(reason: unknown) {
  const code = (reason as { statusCode?: number }).statusCode
  return t(code === 409 ? 'ruleConflict' : code === 422 ? 'ruleInvalid' : 'upstreamFailure')
}
async function preview(digest: string, source: boolean) {
  if (!data.value || busy.value) return
  review.value = undefined
  pending.value = undefined
  failure.value = ''
  busy.value = true
  const choice = { base_digest: data.value.digest, base_version: data.value.version, digest, source }
  try {
    const { changes } = await $fetch<{ changes: Change[] }>('/api/manage/rules/preview', { method: 'POST', body: choice })
    review.value = { choice, changes }
  } catch (reason) {
    failure.value = describe(reason)
    await refresh()
  } finally { busy.value = false }
}
async function activate() {
  if (!review.value || busy.value || stale.value) return
  busy.value = true
  failure.value = ''
  try {
    pending.value = await $fetch('/api/manage/rules/activate', { method: 'POST', body: review.value.choice })
    review.value = undefined
  } catch (reason) {
    failure.value = describe(reason)
    review.value = undefined
  } finally {
    await refresh()
    busy.value = false
  }
}
</script>

<template>
  <section class="panel versions">
    <p v-if="error" role="alert">{{ t('ruleVersionsUnavailable') }}</p>
    <p v-else-if="!data">{{ t('loadingRules') }}</p>
    <template v-else>
      <div class="row">
        <strong>{{ t('active') }} · #{{ data.version }}</strong>
        <code>{{ data.digest }}</code>
      </div>
      <p>{{ t(data.persistent ? 'rulesShared' : 'rulesLocal') }}</p>
      <p v-if="data.source_digest === null" role="alert">{{ t('ruleFilesMissing') }}</p>
      <p v-if="failure" role="alert">{{ failure }}</p>
      <p v-if="pending" role="status">{{ t(confirmed ? 'ruleInstalled' : data.version > pending.version ? 'ruleConflict' : 'rulePending', { version: pending.version }) }}</p>
      <p v-if="!candidates.length">{{ t('noRuleCandidates') }}</p>
      <div v-for="item in candidates" :key="String(item.source) + item.digest" class="row">
        <span>{{ t(item.source ? 'ruleFiles' : 'ruleSnapshot') }}</span>
        <code>{{ item.digest }}</code>
        <button class="secondary-button" :disabled="busy || !data.version" @click="preview(item.digest, item.source)">
          <GitCompare :size="15" />{{ t('compareRules') }}
        </button>
      </div>
      <div v-if="review" class="diff">
        <strong>{{ t('ruleDiff', { count: review.changes.length }) }}</strong>
        <code>{{ review.choice.base_digest.slice(0, 12) }} → {{ review.choice.digest.slice(0, 12) }}</code>
        <ul v-if="review.changes.length">
          <li v-for="(change, index) in review.changes" :key="index">
            <b :class="change.change">{{ t(change.change) }}</b>
            <span>{{ change.site ?? t('coreRules') }}</span><code>{{ change.name }}</code>
          </li>
        </ul>
        <p v-if="stale" role="alert">{{ t('ruleConflict') }}</p>
        <div class="actions">
          <button class="secondary-button" :disabled="busy" @click="review = undefined">{{ t('cancel') }}</button>
          <button class="primary-button" :disabled="busy || stale || status !== 'success'" @click="activate">
            <History :size="15" />{{ t(review.choice.source ? 'publish' : 'restore') }}
          </button>
        </div>
      </div>
    </template>
  </section>
</template>

<style scoped>
.versions, .diff { padding: 20px; display: grid; grid-template-columns: minmax(0, 1fr); gap: 14px; font-size: 13px }
.row, li, .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 12px }
.row, li { padding-bottom: 10px; border-bottom: 1px solid var(--line) }
.row > :first-child, li b { min-width: 106px }
code { font: 12px var(--mono); overflow-wrap: anywhere; flex: 1 1 210px }
p { margin: 0; color: var(--muted); line-height: 1.5 }
.diff { background: var(--surface-2); border-radius: 8px }
.actions { justify-content: flex-end }
ul { margin: 0; padding: 0; max-height: 46vh; overflow: auto }
li { padding: 10px 0 }
.added, [role=status] { color: var(--green) }
.removed, [role=alert] { color: var(--red) }
</style>
