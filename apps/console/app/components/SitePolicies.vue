<script setup lang="ts">
const props = defineProps<{ site: Record<string, any> }>()
const emit = defineEmits<{ change: [key: string, value: unknown] }>()
const { t } = useConsoleLocale()
const { data: defaults, error } = useFetch<Record<string, boolean>>('/api/manage/rules', { server: false })
const categories = computed(() => [...new Set([
  ...Object.keys(defaults.value ?? {}), ...Object.keys(props.site.rules ?? {}),
])].sort())
const lists = [
  ['ip_filter', 'allow', 'ipAllow'], ['ip_filter', 'block', 'ipBlock'],
  ['paths', 'private', 'privatePaths'], ['paths', 'static_paths', 'staticPaths'],
  ['paths', 'no_inspect', 'uncheckedPaths'], ['paths', 'shielded', 'shieldPaths'],
  ['paths', 'xml_body', 'xmlPaths'], ['paths', 'multipart_body', 'multipartPaths'],
  ['paths', 'trusted_domains', 'trustedHosts'],
] as const
const limits = [
  ['threshold', 'banThreshold', 1], ['window_hours', 'banWindow', 1], ['ban_hours', 'banDuration', 0],
] as const
const profile = [['difficulty', 'proofBits', 20], ['ttl_seconds', 'clearanceSecs', 2591940]] as const
const value = (event: Event) => (event.target as HTMLInputElement).value
const number = (event: Event) => value(event) === '' ? undefined : Number(value(event))
const flag = (event: Event) => value(event) === '' ? undefined : value(event) === 'true'
const scope = computed(() => !props.site.reputation ? 'shared'
  : props.site.reputation.enabled === false ? 'off' : 'isolated')

function update(group: string, key: string, next: unknown) {
  const settings = { ...props.site[group], [key]: next }
  if (next === undefined) delete settings[key]
  emit('change', group, Object.keys(settings).length || group === 'reputation' ? settings : undefined)
}

function setScope(event: Event) {
  const mode = value(event)
  emit('change', 'reputation', mode === 'shared' ? undefined : { ...props.site.reputation, enabled: mode === 'isolated' })
}

// Keep trailing newlines while typing, but always save the normalized array.
const editing = ref<Record<string, string>>({})
watch(() => props.site, () => { editing.value = {} })

function editList(group: string, key: string, event: Event) {
  const text = value(event)
  editing.value[key] = text
  const lines = text.split('\n').map(line => line.trim()).filter(Boolean)
  update(group, key, lines)
}

function editEndpoints(event: Event) {
  const text = value(event)
  editing.value.traffic_endpoints = text
  emit('change', 'traffic_endpoints', text.split('\n').map(line => line.trim()).filter(Boolean))
}
</script>

<template>
  <section class="policies">
    <details open>
      <summary>{{ t('policyLists') }}</summary>
      <p>{{ t('policyListsHint') }}</p>
      <div class="fields">
        <div v-for="[group, key, label] in lists" :key="key" class="list-field">
          <label>{{ t(label) }}
            <select :value="site[group]?.[key] == null ? 'inherit' : 'custom'"
              @change="update(group, key, value($event) === 'custom' ? [] : undefined)">
              <option value="inherit">{{ t('globalDefault') }}</option>
              <option value="custom">{{ t('ownList') }}</option>
            </select>
          </label>
          <textarea v-if="site[group]?.[key] != null" :aria-label="t(label)" rows="3" spellcheck="false"
            :value="editing[key] ?? site[group][key].join('\n')" @input="editList(group, key, $event)"
            @blur="delete editing[key]" />
        </div>
        <label>{{ t('emptyUA') }}
          <select :value="site.ip_filter?.block_empty_user_agent ?? ''"
            @change="update('ip_filter', 'block_empty_user_agent', flag($event))">
            <option value="">{{ t('globalDefault') }}</option>
            <option value="true">{{ t('enabled') }}</option>
            <option value="false">{{ t('disabled') }}</option>
          </select>
        </label>
      </div>
    </details>

    <details>
      <summary>{{ t('ruleCategories') }}</summary>
      <p v-if="error" role="alert">{{ t('categoryError') }}</p>
      <div class="fields">
        <label v-for="key in categories" :key="key">{{ key }}
          <select :value="site.rules?.[key] ?? ''" @change="update('rules', key, flag($event))">
            <option value="">{{ t('globalDefault') }} {{ defaults?.[key] == null ? '' : ' · ' + t(defaults[key] ? 'enabled' : 'disabled') }}</option>
            <option value="true">{{ t('enabled') }}</option>
            <option value="false">{{ t('disabled') }}</option>
          </select>
        </label>
      </div>
    </details>

    <details>
      <summary>{{ t('reputation') }}</summary>
      <div class="fields">
        <label>{{ t('reputation') }}
          <select :value="scope" @change="setScope">
            <option value="shared">{{ t('globalDefault') }}</option>
            <option value="isolated">{{ t('isolated') }}</option>
            <option value="off">{{ t('disabled') }}</option>
          </select>
        </label>
        <template v-if="scope === 'isolated'">
          <label>{{ t('autoBan') }}
            <select :value="site.reputation.auto_ban ?? ''" @change="update('reputation', 'auto_ban', flag($event))">
              <option value="">{{ t('globalDefault') }}</option>
              <option value="true">{{ t('enabled') }}</option>
              <option value="false">{{ t('disabled') }}</option>
            </select>
          </label>
          <label v-for="[key, label, min] in limits" :key="key">{{ t(label) }}
            <input type="number" :min="min" :max="key === 'threshold' ? undefined : 8760"
              :value="site.reputation[key] ?? ''" :placeholder="t('globalPlaceholder')"
              @input="update('reputation', key, number($event))" />
          </label>
        </template>
      </div>
      <p v-if="scope === 'isolated'">{{ t('isolatedHint') }}</p>
    </details>

    <details>
      <summary>{{ t('siteProfile') }}</summary>
      <p>{{ t('policyProfileHint') }}</p>
      <div class="fields">
        <label>{{ t('proofMode') }}
          <select :value="site.challenge_profile?.mode ?? ''" @change="update('challenge_profile', 'mode', value($event) || undefined)">
            <option value="">{{ t('globalDefault') }}</option>
            <option value="pow">{{ t('proofWork') }}</option>
            <option value="interactive">{{ t('interactiveProof') }}</option>
          </select>
        </label>
        <label v-for="[key, label, max] in profile" :key="key">{{ t(label) }}
          <input type="number" min="1" :max="max" :value="site.challenge_profile?.[key] ?? ''"
            :placeholder="t('globalPlaceholder')" @input="update('challenge_profile', key, number($event))" />
        </label>
      </div>
    </details>

    <label>{{ t('trafficLabels') }}
      <textarea rows="3" :value="editing.traffic_endpoints ?? site.traffic_endpoints?.join('\n') ?? ''"
        placeholder="/catalog&#10;/api/orders" @input="editEndpoints" @blur="delete editing.traffic_endpoints" />
      <span>{{ t('trafficHint') }}</span>
    </label>
    <label>{{ t('eventRetention') }}
      <input type="number" min="1" :value="site.event_retention_days ?? ''"
        :placeholder="t('globalPlaceholder')" @input="emit('change', 'event_retention_days', number($event))" />
      <span>{{ t('retentionNote') }}</span>
    </label>
  </section>
</template>

<style scoped>
.policies, .fields, label, .list-field { display: grid; gap: 8px; align-content: start; min-width: 0 }
.policies { gap: 14px }
.fields { grid-template-columns: repeat(auto-fit, minmax(min(240px, 100%), 1fr)); gap: 16px; margin-top: 14px }
details { padding: 13px 15px; border: 1px solid var(--line); border-radius: 8px }
summary { font-size: 13px; font-weight: 600; cursor: pointer }
label, p { color: var(--muted); font-size: 12px; line-height: 1.5; overflow-wrap: anywhere }
select, input, textarea {
  min-width: 0; border: 1px solid var(--line); border-radius: 6px; background: var(--surface-2);
  color: var(--text); padding: 9px 11px; font: 13px var(--mono); resize: vertical;
}
select:focus, input:focus, textarea:focus { outline: 1px solid var(--blue) }
</style>
