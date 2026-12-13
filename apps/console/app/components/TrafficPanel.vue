<script setup lang="ts">
const props = defineProps<{ updated: Date | null; compact?: boolean }>()
const { t, formatLocale } = useConsoleLocale()
type Counters = { requests: number; client_errors: number; server_errors: number; latency: number[] }
type Snapshot = {
  minute: number; latency_ms: number[]
  sites: Record<string, Record<string, Record<string, Counters>>>
}
const { data, refresh, error } = useFetch<Snapshot>('/api/manage/traffic', { server: false })
watch(() => props.updated, () => refresh())
const site = ref('')
const endpoint = ref('')
const minutes = ref(props.compact ? 15 : 60)
const names = computed(() => Object.keys(data.value?.sites ?? {}))
const points = computed(() => {
  const snapshot = data.value
  if (!snapshot) return []
  return Object.entries(snapshot.sites).flatMap(([name, buckets]) =>
    site.value && name !== site.value ? [] : Object.entries(buckets).flatMap(([time, rows]) =>
      Number(time) <= snapshot.minute - minutes.value ? [] :
        Object.entries(rows).map(([route, row]) => ({ route, minute: Number(time), ...row }))))
})
const routes = computed(() => [...new Set(points.value.map(row => row.route))].sort())
watch(routes, values => { if (!values.includes(endpoint.value)) endpoint.value = '' })
watch(names, values => { if (!values.includes(site.value)) site.value = '' })
const totals = computed(() => {
  const limits = data.value?.latency_ms ?? []
  const histogram = Array<number>(limits.length + 1).fill(0)
  const end = data.value?.minute ?? 0
  const series = Array.from({ length: minutes.value }, (_, index) => ({
    at: end - minutes.value + index + 1, requests: 0, errors: 0,
  }))
  let requests = 0, client = 0, server = 0
  for (const row of points.value) {
    if (endpoint.value && row.route !== endpoint.value) continue
    requests += row.requests
    client += row.client_errors
    server += row.server_errors
    row.latency.forEach((count, index) => { histogram[index] = (histogram[index] ?? 0) + count })
    const slot = series[row.minute - end + minutes.value - 1]!
    slot.requests += row.requests
    slot.errors += row.client_errors + row.server_errors
  }
  function percentile(p: number) {
    if (!requests) return '—'
    let remaining = Math.ceil(requests * p / 100)
    const bucket = histogram.findIndex(count => (remaining -= count) <= 0)
    return bucket < limits.length ? '≤ ' + limits[bucket] + ' ms' : '> ' + limits.at(-1) + ' ms'
  }
  return { requests, client, server, series, percentile, max: Math.max(1, ...series.map(slot => slot.requests)) }
})
const label = (at: number) => new Date(at * 60000).toLocaleTimeString(formatLocale.value, { hour: '2-digit', minute: '2-digit' })
</script>

<template>
  <section class="panel traffic-window">
    <div class="panel-heading">
      <h2>{{ t('trafficChart') }}</h2>
      <div v-if="!compact" class="filters">
        <select v-model="site" :aria-label="t('site')">
          <option value="">{{ t('everySite') }}</option>
          <option v-for="name in names" :key="name">{{ name }}</option>
        </select>
        <select v-model="endpoint" :aria-label="t('trafficRoute')">
          <option value="">{{ t('allRoutes') }}</option>
          <option v-for="route in routes" :key="route">{{ route }}</option>
        </select>
        <select v-model.number="minutes" :aria-label="t('trafficWindow')">
          <option v-for="n in [5, 15, 30, 60]" :key="n" :value="n">{{ t('trafficMinutes', { n }) }}</option>
        </select>
      </div>
      <span v-else>{{ t('trafficMinutes', { n: minutes }) }}</span>
    </div>
    <span v-if="error" role="alert">{{ t('trafficFailed') }}</span>
    <template v-else-if="data">
      <div class="summary">
        <span>{{ t('totalRequests') }} <b>{{ totals.requests.toLocaleString(formatLocale) }}</b></span>
        <span>4xx <b>{{ totals.client }}</b></span><span>5xx <b>{{ totals.server }}</b></span>
        <span v-for="p in compact ? [95] : [50, 95, 99]" :key="p">p{{ p }} <b>{{ totals.percentile(p) }}</b></span>
      </div>
      <div class="plot">
        <div v-for="slot in totals.series" :key="slot.at" class="slot"
          :title="label(slot.at) + ' · ' + slot.requests + ' · 4xx/5xx ' + slot.errors">
          <i :style="{ height: 100 * slot.requests / totals.max + '%' }">
            <em :style="{ height: 100 * slot.errors / (slot.requests || 1) + '%' }" />
          </i>
        </div>
      </div>
      <div class="axis"><span>{{ label(data.minute - minutes + 1) }}</span><span>{{ label(data.minute) }}</span></div>
      <span>{{ t('trafficScope') }}</span>
    </template>
  </section>
</template>

<style scoped>
.traffic-window { min-width: 0; display: grid; align-content: start; gap: 12px; padding: 18px 20px; font-size: 12px; color: var(--muted) }
.panel-heading, .filters, .summary, .summary span, .axis { display: flex; flex-wrap: wrap; align-items: center; gap: 8px }
.panel-heading, .axis { justify-content: space-between }
.summary { gap: 10px 20px; font: 11px var(--mono) }
.summary b { color: var(--text); font-size: 13px }
select { max-width: 190px; padding: 7px; background: var(--surface-2); border: 1px solid var(--line); border-radius: 6px; color: var(--text) }
.plot { display: flex; height: 90px; gap: 3px; border-bottom: 1px solid var(--line) }
.slot { flex: 1; display: flex; align-items: end; background: var(--surface-2) }
i { display: flex; align-items: end; width: 100%; background: var(--blue); border-radius: 3px 3px 0 0; overflow: hidden }
em { width: 100%; background: var(--red) }
.axis { font: 11px var(--mono) }
</style>
