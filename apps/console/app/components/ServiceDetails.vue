<script setup lang="ts">
const props = defineProps<{ updated: Date | null }>()
const { t } = useConsoleLocale()
const { data, refresh, error } = useFetch('/api/health', { server: false })
watch(() => props.updated, () => refresh())
const challenge = computed(() => data.value?.challenge)
let refreshTimer: ReturnType<typeof setInterval> | undefined
onMounted(() => { refreshTimer = setInterval(() => { if (challenge.value?.measurement?.refreshing) refresh() }, 5000) })
onUnmounted(() => { if (refreshTimer) clearInterval(refreshTimer) })
const challengeSites = computed(() => [...new Set([...Object.keys(challenge.value?.site_stats ?? {}), ...Object.keys(challenge.value?.measurement?.sites ?? {})])].sort())
const drift = computed(() => new Set(data.value?.nodes.map(node => node.rules?.digest).filter(Boolean)).size > 1)
const unknown = computed(() => error.value || data.value?.nodes.some(node => node.ready == null || !node.rules?.digest))
</script>

<template>
  <section class="panel details">
    <div class="panel-heading"><h2>{{ t('replicaHealth') }}</h2></div>
    <span v-if="drift" role="alert">{{ t('replicaDrift') }}</span>
    <span v-if="unknown" role="alert">{{ t('replicaUnknown') }}</span>
    <div v-for="node in data?.nodes" :key="node.name" class="node">
      <div class="line">
        <b>{{ node.name }}</b>
        <span :class="{ bad: !node.ready }">{{ node.ready == null ? '—' : t(node.ready ? 'ready' : 'degraded') }}</span>
        <span v-if="node.rules">{{ t('replicaVersion') }} {{ node.rules.version }} · <code :title="node.rules.digest">{{ node.rules.digest.slice(0, 12) }}</code></span>
      </div>
      <div class="line">
        <span v-for="(status, name) in node.checks" :key="name" :class="{ bad: !['ok', 'disabled'].includes(status) }">
          {{ name === 'database' ? 'PostgreSQL' : name === 'redis' ? 'Redis' : name }} · {{ status }}
        </span>
      </div>
    </div>
  </section>
  <section class="panel details">
    <div class="panel-heading"><h2>{{ t('challengeCounts') }}</h2></div>
    <template v-if="challenge">
      <div class="line">
        <span>{{ t('proofPages') }} <b>{{ challenge.pages_issued_total }}</b></span>
        <span>{{ t('proofAttempts') }} <b>{{ challenge.verification_attempts_total }}</b></span>
        <span>{{ t('proofSuccess') }} <b>{{ challenge.verified_total }}</b></span>
        <span>{{ t('proofMean') }} <b>{{ challenge.solve_duration_count ? Math.round(1000 * challenge.solve_duration_sum_seconds / challenge.solve_duration_count) + ' ms' : '—' }}</b></span>
        <span>{{ t('proofStorage') }} <b>{{ challenge.storage_errors_total }}</b></span>
        <template v-if="challenge.device_recognition_enabled">
          <span>{{ t('deviceIssued') }} <b>{{ challenge.device_issued_total ?? '—' }}</b></span>
          <span>{{ t('deviceRecognized') }} <b>{{ challenge.device_recognized_total ?? '—' }}</b></span>
          <span>{{ t('deviceStorageErrors') }} <b>{{ challenge.device_storage_errors_total ?? '—' }}</b></span>
        </template>
      </div>
      <div v-if="Object.keys(challenge.rejected_total).length" class="line">
        <b>{{ t('proofRejected') }}</b>
        <span v-for="(count, reason) in challenge.rejected_total" :key="reason">{{ reason }} · {{ count }}</span>
      </div>
      <div class="site-stats">
        <h3>{{ t('challengeBySite') }}</h3>
        <p>{{ t('challengeSiteScope') }}</p>
        <p v-if="challenge.site_stats_dropped_total" role="alert">{{ t('challengeSiteDropped') }}: {{ challenge.site_stats_dropped_total }}</p>
        <p v-if="challenge.measurement_errors_total" role="alert">{{ t('challengeMeasurementErrors') }}: {{ challenge.measurement_errors_total }}</p>
        <div v-if="!challengeSites.length">{{ t('challengeSiteEmpty') }}</div>
        <div v-for="site in challengeSites" :key="site" class="site-row">
          <b>{{ site }}</b>
          <span>{{ t('proofPages') }}: {{ challenge.site_stats?.[site]?.pages ?? '—' }}</span>
          <span>{{ t('proofAttempts') }}: {{ challenge.site_stats?.[site]?.attempts ?? '—' }}</span>
          <span>{{ t('proofSuccess') }}: {{ challenge.site_stats?.[site]?.verified ?? '—' }}</span>
          <span>{{ t('proofRejected') }}: {{ challenge.site_stats?.[site]?.rejected ?? '—' }}</span>
          <span>{{ t('challengeAbandonment') }}: {{ challenge.measurement?.sites?.[site]?.reported_exit_rate == null ? '—' : (100 * challenge.measurement.sites[site].reported_exit_rate).toFixed(1) + '%' }}</span>
          <span v-if="challenge.measurement?.sites?.[site]">{{ t('challengeUnknown') }}: {{ challenge.measurement.sites[site].counts.unknown }}</span>
          <span v-if="challenge.measurement?.sites?.[site]">{{ t('challengePending') }}: {{ challenge.measurement.sites[site].counts.pending }}</span>
          <span v-for="(count, reason) in challenge.site_stats?.[site]?.decisions" :key="reason">{{ reason }}: {{ count }}</span>
        </div>
        <p>{{ t(challenge.measurement?.available ? 'challengeMeasurementHint' : 'challengeAbandonmentUnavailable') }}</p>
        <p v-if="challenge.measurement?.refreshing">{{ t('challengeMeasurementRefreshing') }}</p>
        <p v-if="challenge.measurement?.stale" role="alert">{{ t('challengeMeasurementStale') }}</p>
        <p v-if="challenge.measurement?.last_success_ms">{{ t('challengeMeasurementUpdated') }}: {{ new Date(challenge.measurement.last_success_ms).toLocaleString() }}</p>
      </div>
    </template>
    <span v-else>—</span>
  </section>
</template>

<style scoped>
.details, .node { display: grid; gap: 12px }
.details { padding: 18px 22px; color: var(--muted); font-size: 13px }
.line { display: flex; align-items: baseline; flex-wrap: wrap; gap: 8px 20px }
.node { border-top: 1px solid var(--line); padding: 14px 0 }
.site-stats { border-top: 1px solid var(--line); padding-top: 12px }
.site-stats h3 { color: var(--text); margin: 0 0 8px }
.site-stats p { margin: 8px 0; color: var(--muted) }
.site-row { display: flex; flex-wrap: wrap; gap: 8px 20px; padding: 10px 0; border-bottom: 1px solid var(--line) }
b { color: var(--text) }
.bad, [role="alert"] { color: var(--red) }
</style>
