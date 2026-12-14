<script setup lang="ts">
const props = defineProps<{ updated: Date | null; site?: string }>()
const { t, formatLocale } = useConsoleLocale()
const empty = () => ({ site: '', category: '', ray: '', ip: '', severity: '' })
const draft = ref(empty())
const applied = ref(empty())
const cursor = ref<number>()
const search = ref('')
const query = computed(() => ({ ...applied.value, site: props.site || applied.value.site, before_id: cursor.value }))
const { data, status, error, refresh } = useFetch('/api/events', { query, server: false })
watch(() => props.updated, () => { if (!cursor.value) refresh() })
const shown = computed(() => {
  const term = search.value.trim().toLowerCase()
  return (data.value?.events ?? []).filter(event =>
    !term || [event.path, event.rule].some(value => value?.toLowerCase().includes(term)))
})
const rules = computed(() => {
  const totals = new Map<string, number>()
  for (const event of data.value?.events ?? []) {
    if (event.rule) totals.set(event.rule, (totals.get(event.rule) ?? 0) + 1)
  }
  return [...totals].sort((a, b) => b[1] - a[1]).slice(0, 8)
})
function apply(reset = false) {
  if (reset) draft.value = empty()
  search.value = ''
  cursor.value = undefined
  applied.value = { ...draft.value }
}
</script>

<template>
  <section class="panel explorer">
    <div class="panel-heading"><h2>{{ t('securityEvents') }}</h2></div>
    <form @submit.prevent="apply()">
      <label>{{ t('eventRay') }}<input v-model.trim="draft.ray" maxlength="16" pattern="[0-9a-fA-F]{16}" placeholder="0123456789abcdef" /></label>
      <label v-if="!site">{{ t('site') }}<input v-model.trim="draft.site" /></label>
      <label>{{ t('siteBanIP') }}<input v-model.trim="draft.ip" /></label>
      <label>{{ t('eventCategory') }}<input v-model.trim="draft.category" /></label>
      <label>{{ t('eventSeverity') }}
        <select v-model="draft.severity">
          <option value="">{{ t('eventSeverityAny') }}</option>
          <option v-for="level in ['critical', 'high', 'medium', 'low', 'info']" :key="level">{{ level }}</option>
        </select>
      </label>
      <button class="primary-button">{{ t('eventFilter') }}</button>
      <button class="text-button" type="button" @click="apply(true)">{{ t('eventReset') }}</button>
    </form>
    <p v-if="error" role="alert">{{ t('eventsUnavailable') }}</p>
    <template v-else>
      <div v-if="rules.length" class="facets">
        <span>{{ t('ruleBreakdown') }}</span>
        <button v-for="[rule, count] in rules" :key="rule" class="text-button" :aria-pressed="search === rule"
          @click="search = search === rule ? '' : rule">{{ rule }} · {{ count }}</button>
      </div>
      <input v-model="search" type="search" :placeholder="t('eventRuleFilter')" :aria-label="t('eventRuleFilter')" />
      <div v-if="shown.length" class="scroll">
        <table>
          <thead><tr>
            <th v-for="key in ['auditTime', 'site', 'siteBanIP', 'ruleRoute', 'eventAction', 'status', 'eventRay'] as const" :key="key">{{ t(key) }}</th>
          </tr></thead>
          <tbody>
            <tr v-for="event in shown" :key="event.id">
              <td>{{ new Date(event.time).toLocaleString(formatLocale) }}</td>
              <td>{{ event.site }}</td><td><code>{{ event.ip }}</code></td>
              <td class="route"><b>{{ event.rule || event.category }}</b><code>{{ event.method }} {{ event.path }}</code></td>
              <td>{{ event.action }}<small>{{ event.severity }} · {{ event.category }}</small></td>
              <td>{{ event.status || '—' }}</td><td><code>{{ event.ray || '—' }}</code></td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else-if="status !== 'pending'">{{ t('noEventRecords') }}</p>
      <div class="facets">
        <button v-if="cursor" class="secondary-button" @click="cursor = undefined">{{ t('latestEvents') }}</button>
        <button v-if="data?.next" class="secondary-button" :disabled="status === 'pending'" @click="cursor = data.next">{{ t('olderEvents') }}</button>
      </div>
    </template>
  </section>
</template>

<style scoped>
.explorer { display: grid; gap: 14px; min-width: 0; padding: 20px; font-size: 12px; color: var(--muted) }
form, .facets { display: flex; gap: 12px; flex-wrap: wrap; align-items: end }
.facets { align-items: center }
label { display: grid; flex: 1 1 130px; gap: 6px; min-width: 0 }
input, select { border: 1px solid var(--line); color: var(--text); background: var(--surface-2); padding: 10px; border-radius: 6px; min-width: 0 }
.scroll { overflow-x: auto }
table { border-collapse: collapse; width: 100%; text-align: left }
th, td { padding: 12px 10px; border-bottom: 1px solid var(--line); white-space: nowrap }
td { color: var(--text) }
.route { min-width: 170px; max-width: 350px; white-space: normal; overflow-wrap: anywhere }
.route code, small { display: block; margin-top: 4px; color: var(--muted) }
[aria-pressed=true] { text-decoration: underline }
</style>
