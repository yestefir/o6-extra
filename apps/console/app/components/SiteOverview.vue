<script setup lang="ts">
import type { SiteAccess } from '../../server/utils/waf'

const props = defineProps<{ scope: SiteAccess; updated: Date | null }>()
const { t, formatLocale } = useConsoleLocale()
const admin = computed(() => props.scope.role === 'site_admin')
const busy = ref(false)
const message = ref('')
const ip = ref('')
const reason = ref('')
const hours = ref(24)
type Switch = { enabled: boolean; version: number }
type Ban = { ip: string; reason: string; expires_at: string | null }
const challenge = ref<{ enabled: boolean; override: boolean | null }>()
const maintenance = ref<Switch>()
const bans = ref<Ban[]>()
const suffix = computed(() => '?site=' + encodeURIComponent(props.scope.site))
const base = '/api/manage/'
let generation = 0

async function load() {
  const id = ++generation
  const [proof, outage, blocked] = await Promise.allSettled([
    $fetch<{ sites: Record<string, NonNullable<typeof challenge.value>> }>(base + 'challenge/sites' + suffix.value),
    $fetch<Switch>(base + 'maintenance' + suffix.value),
    $fetch<Ban[]>(base + 'site-bans' + suffix.value),
  ])
  if (id !== generation) return
  challenge.value = proof.status === 'fulfilled' ? proof.value.sites[props.scope.site] : undefined
  maintenance.value = outage.status === 'fulfilled' ? outage.value : undefined
  bans.value = blocked.status === 'fulfilled' ? blocked.value : undefined
}
onMounted(load)
watch(() => props.updated, load)

async function change(path: string, method: 'POST' | 'DELETE' | 'PUT', body?: Record<string, unknown>) {
  if (busy.value || !admin.value) return
  message.value = ''
  busy.value = true
  try {
    await $fetch(base + path, { method, body })
    if (method === 'POST') {
      ip.value = ''
      reason.value = ''
    }
    await load()
  } catch (error) {
    message.value = readConsoleError(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <section class="panel scoped">
    <div class="panel-heading">
      <h2>{{ scope.site }}</h2>
      <span>{{ t(admin ? 'siteAdmin' : 'siteViewer') }}</span>
    </div>
    <p v-if="message" role="alert">{{ message }}</p>
    <div class="row">
      <b>{{ t('challenge') }}</b>
      <span>{{ challenge ? t(challenge.enabled ? 'enabled' : 'disabled') : t('siteUnavailable') }}</span>
      <template v-if="admin && challenge">
        <button v-if="challenge.override !== null" class="text-button" :disabled="busy"
          @click="change('challenge/sites', 'PUT', { site: scope.site, enabled: null })">{{ t('revertToFile') }}</button>
        <button class="secondary-button" :disabled="busy"
          @click="change('challenge/sites', 'PUT', { site: scope.site, enabled: !challenge.enabled })">
          {{ t(challenge.enabled ? 'disableChallenge' : 'enableChallenge') }}
        </button>
      </template>
    </div>
    <div class="row">
      <b>{{ t('maintenanceLocal') }}</b>
      <span>{{ maintenance ? t(maintenance.enabled ? 'enabled' : 'disabled') : t('siteUnavailable') }}</span>
      <button v-if="admin && maintenance" class="secondary-button" :disabled="busy"
        @click="change('maintenance', 'PUT', { site: scope.site, enabled: !maintenance.enabled, version: maintenance.version + 1 })">
        {{ t(maintenance.enabled ? 'disableMaintenance' : 'enableMaintenance') }}
      </button>
    </div>
    <h3>{{ t('siteBanTitle') }}</h3>
    <span v-if="!bans">{{ t('siteUnavailable') }}</span>
    <template v-else>
      <form v-if="admin" class="row" @submit.prevent="change('site-bans' + suffix, 'POST', { ip, hours, reason })">
        <label>{{ t('siteBanIP') }}<input v-model.trim="ip" required /></label>
        <label>{{ t('banDuration') }}<input v-model.number="hours" type="number" min="0" max="8760" required /></label>
        <label>{{ t('siteBanReason') }}<input v-model.trim="reason" required maxlength="512" /></label>
        <button class="primary-button" :disabled="busy || !ip || !reason">{{ t('siteBanAdd') }}</button>
      </form>
      <span v-if="!bans.length">{{ t('siteBanEmpty') }}</span>
      <div v-for="ban in bans" :key="ban.ip" class="row">
        <b>{{ ban.ip }}</b><span>{{ ban.reason }}</span>
        <span>{{ ban.expires_at ? t('expiresAt', { date: new Date(ban.expires_at).toLocaleString(formatLocale) }) : t('siteBanForever') }}</span>
        <button v-if="admin" class="secondary-button" :disabled="busy"
          @click="change('site-bans' + suffix + '&ip=' + encodeURIComponent(ban.ip), 'DELETE')">{{ t('siteBanRemove') }}</button>
      </div>
    </template>
  </section>
</template>

<style scoped>
.scoped { display: grid; gap: 16px; padding: 20px 22px; font-size: 13px }
.row { display: flex; gap: 14px; align-items: center; flex-wrap: wrap; padding: 12px 0; border-bottom: 1px solid var(--line) }
.row b { margin-right: auto }
form.row { align-items: end }
label { display: grid; gap: 6px; flex: 1 1 180px }
span, label { color: var(--muted); overflow-wrap: anywhere }
input { padding: 10px; border: 1px solid var(--line); border-radius: 6px; background: var(--surface-2); color: var(--text) }
[role="alert"] { color: var(--red) }
</style>
