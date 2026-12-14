<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Download } from '@lucide/vue'

const props = defineProps<{ updated: Date | null }>()
const { t, formatLocale } = useConsoleLocale()
const { data, error, status, refresh } = await useFetch('/api/matches', { server: false })
watch(() => props.updated, () => refresh())
type Match = NonNullable<typeof data.value>['matches'][number]
const query = ref('')
const site = ref('')
const selected = ref('')
const labels = ref<Record<string, 'legitimate' | 'expectedMatch' | ''>>({})
const identity = (e: Match) => JSON.stringify([e.site, e.time, e.id, e.rule])
const sites = computed(() => [...new Set(data.value?.matches.map(e => e.site))].sort())
const groups = computed(() => {
  const index = new Map<string, Match[]>()
  for (const e of data.value?.matches ?? []) {
    if (site.value && e.site !== site.value) continue
    const key = JSON.stringify([e.site, e.rule, e.method, e.path, e.response])
    if (!index.has(key)) index.set(key, [])
    index.get(key)!.push(e)
  }
  const term = query.value.trim().toLowerCase()
  return Array.from(index, ([key, events]) => ({
    key, events, first: events[0]!,
    blocked: events.filter(e => e.action === 'blocked').length,
    clients: new Set(events.map(e => e.client).filter(Boolean)).size,
    legitimate: events.filter(e => labels.value[identity(e)] === 'legitimate').length,
  })).filter(({ first, events }) => !term
    || [first.rule, first.path, first.method].some(s => s.toLowerCase().includes(term))
    || events.some(e => e.ray?.toLowerCase().includes(term)))
    .sort((a, b) => b.events.length - a.events.length)
})
const current = computed(() => groups.value.find(g => g.key === selected.value))
const candidate = computed(() => {
  const e = current.value?.first
  if (!e?.rule || !e.path.startsWith('/') || e.path.endsWith('...') || !e.method || e.response) return
  try {
    const path = decodeURIComponent(e.path).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    return [{ path: '^' + path + '$', methods: [e.method], rules: [e.rule] }]
  } catch { return }
})
function download(value: unknown, filename: string) {
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }))
  link.download = filename
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}
const reviewed = computed(() => (data.value?.matches ?? [])
  .filter(e => labels.value[identity(e)])
  .map(e => ({ id: e.id, time: e.time, site: e.site, rule: e.rule, ray: e.ray, verdict: labels.value[identity(e)] })))
</script>

<template>
  <section class="panel review">
    <div class="tools">
      <input v-model="query" type="search" :placeholder="t('findMatch')" :aria-label="t('findMatch')" />
      <select v-model="site" :aria-label="t('site')">
        <option value="">{{ t('everySite') }}</option>
        <option v-for="name in sites" :key="name">{{ name }}</option>
      </select>
      <button class="secondary-button" :disabled="!reviewed.length" @click="download(reviewed, 'reviews.json')">
        <Download :size="15" /> {{ t('exportReviews', { count: reviewed.length }) }}
      </button>
    </div>
    <p v-if="error" role="alert">{{ t('eventsUnavailable') }}</p>
    <p v-else-if="status === 'pending' && !data">{{ t('loadingMatches') }}</p>
    <template v-else>
      <p>{{ t('reviewWindow', { count: data?.scanned ?? 0 }) }}</p>
      <p v-if="!groups.length">{{ t('noEventRecords') }}</p>
      <div v-else class="scroll">
        <table>
          <thead><tr>
            <th>{{ t('ruleRoute') }}</th><th>{{ t('site') }}</th><th>{{ t('uniqueIPs') }}</th>
            <th>{{ t('blocked') }}</th><th>{{ t('monitored') }}</th><th>{{ t('legitimate') }}</th>
          </tr></thead>
          <tbody v-for="g in groups" :key="g.key">
            <tr :class="{ chosen: current === g }">
              <td><button class="open" :aria-expanded="current === g" @click="selected = current === g ? '' : g.key">
                <b>{{ g.first.rule }}</b><code>{{ g.first.method }} {{ g.first.path }}</code>
              </button></td>
              <td>{{ g.first.site }}</td><td>{{ g.clients || '—' }}</td><td>{{ g.blocked }}</td>
              <td>{{ g.events.length - g.blocked }}</td><td>{{ g.legitimate }}</td>
            </tr>
            <tr v-if="current === g"><td colspan="6" class="detail">
              <div v-for="e in g.events" :key="identity(e)" class="entry">
                <time>{{ new Date(e.time).toLocaleString(formatLocale) }}</time>
                <span>{{ t(e.action === 'blocked' ? 'blocked' : 'monitored') }} · {{ e.status || '—' }}</span>
                <code>{{ e.ray || '#' + e.id }}</code>
                <select v-model="labels[identity(e)]" :aria-label="t('verdict', { id: e.id })">
                  <option :value="undefined">{{ t('unreviewed') }}</option>
                  <option value="legitimate">{{ t('legitimate') }}</option>
                  <option value="expectedMatch">{{ t('expectedMatch') }}</option>
                </select>
              </div>
              <template v-if="candidate && g.legitimate">
                <p>{{ t('candidateHint', { count: g.events.length, site: g.first.site }) }}</p>
                <code>{{ JSON.stringify(candidate) }}</code>
                <button class="secondary-button" @click="download(candidate, 'exclusions.json')">{{ t('exportCandidate') }}</button>
              </template>
            </td></tr>
          </tbody>
        </table>
      </div>
    </template>
  </section>
</template>

<style scoped>
.review { padding: 20px; min-width: 0; color: var(--text); font-size: 13px }
.tools, .entry { display: flex; align-items: center; gap: 12px; flex-wrap: wrap }
input, select { background: var(--surface); color: inherit; font: inherit; border: 1px solid var(--line); padding: 9px 12px; border-radius: 7px }
input { flex: 1; min-width: 180px }
.scroll { overflow-x: auto }
table { border-collapse: collapse; width: 100% }
p, th { color: var(--muted); line-height: 1.6 }
td, th { text-align: left; padding: 12px; border-bottom: 1px solid var(--line) }
th { white-space: nowrap; font-weight: 500 }
.open { background: none; border: 0; padding: 0; text-align: left; color: var(--blue) }
code { display: block; color: var(--text); overflow-wrap: anywhere; margin: 5px 0 }
.chosen, .detail { background: var(--surface-2) }
.entry { padding: 6px 0; border-bottom: 1px solid var(--line) }
.entry select { margin-left: auto }
.detail button { margin-top: 8px }
</style>
