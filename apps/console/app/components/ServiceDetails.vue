<script setup lang="ts">
const props = defineProps<{ updated: Date | null }>()
const { t } = useConsoleLocale()
const { data, refresh, error } = useFetch('/api/health', { server: false })
watch(() => props.updated, () => refresh())
const challenge = computed(() => data.value?.challenge)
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
      </div>
      <div v-if="Object.keys(challenge.rejected_total).length" class="line">
        <b>{{ t('proofRejected') }}</b>
        <span v-for="(count, reason) in challenge.rejected_total" :key="reason">{{ reason }} · {{ count }}</span>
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
b { color: var(--text) }
.bad, [role="alert"] { color: var(--red) }
</style>
