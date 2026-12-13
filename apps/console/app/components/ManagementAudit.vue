<script setup lang="ts">
const props = defineProps<{ updated: Date | null }>()
const { t, formatLocale } = useConsoleLocale()
type Entry = { at: number; actor: string; role: string; site: string | null; method: string; path: string; status: number }
type Audit = { entries: Entry[]; source: 'memory' | 'postgres' | 'fallback'; write_errors: number }
const { data, error, refresh } = useFetch<Audit>('/api/manage/audit', { server: false })
watch(() => props.updated, () => refresh())
const query = ref('')
const rows = computed(() => {
  const text = query.value.trim().toLowerCase()
  return (data.value?.entries ?? []).filter(entry =>
    [entry.actor, entry.role, entry.site, entry.method, entry.path, entry.status].join(' ').toLowerCase().includes(text))
})
</script>

<template>
  <section class="panel audit">
    <p v-if="error" role="alert">{{ t('auditError') }}</p>
    <template v-else-if="data">
      <div class="panel-heading">
        <h2>{{ t('auditSource') }}</h2>
        <span :class="{ warning: data.source === 'fallback' }">
          {{ data.source === 'postgres' ? 'PostgreSQL' : t(data.source === 'memory' ? 'auditMemory' : 'auditFallback') }}
        </span>
      </div>
      <p v-if="data.write_errors" role="alert">{{ t('auditWriteErrors') }} · {{ data.write_errors }}</p>
      <input v-model="query" type="search" :placeholder="t('auditFilter')" :aria-label="t('auditFilter')" />
      <div class="scroll">
        <table>
          <thead><tr>
            <th v-for="key in ['auditTime', 'auditActor', 'auditRole', 'site', 'auditOperation', 'status'] as const" :key="key">{{ t(key) }}</th>
          </tr></thead>
          <tbody>
            <tr v-for="(entry, i) in rows" :key="i">
              <td>{{ new Date(entry.at * 1000).toLocaleString(formatLocale) }}</td>
              <td><code>{{ entry.actor }}</code></td><td>{{ entry.role }}</td>
              <td>{{ entry.site ?? '—' }}</td><td><code>{{ entry.method }} {{ entry.path }}</code></td>
              <td :class="{ warning: entry.status >= 400 }">{{ entry.status }}</td>
            </tr>
          </tbody>
        </table>
        <p v-if="!rows.length">{{ t('noEvents') }}</p>
      </div>
    </template>
  </section>
</template>

<style scoped>
.audit { display: grid; gap: 16px; min-width: 0; padding: 20px 22px; color: var(--muted); font-size: 13px }
.scroll { overflow-x: auto }
table { width: 100%; text-align: left; white-space: nowrap; border-collapse: collapse }
td, th { border-bottom: 1px solid var(--line); padding: 12px 10px }
td { color: var(--text) }
input { background: var(--surface-2); color: var(--text); padding: 10px; border: 1px solid var(--line); border-radius: 6px; min-width: 0 }
.warning, [role="alert"] { color: var(--red) }
</style>
