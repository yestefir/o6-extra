<script setup lang="ts">
const props = defineProps<{ sites: string[] }>()
const { t } = useConsoleLocale()
type Match = { rule: string; category: string; severity: string } | null
type Result = { current: Match; candidate: Match; mode: string }
const form = reactive({ site: props.sites[0] ?? '', method: 'GET', target: '/', body: '', headers: '{}', exceptions: '[]' })
const busy = ref(false)
const error = ref('')
const result = ref<Result>()
watch(form, () => { result.value = undefined; error.value = '' })

async function compare() {
  busy.value = true
  result.value = undefined
  error.value = ''
  try {
    const { site, method, target, headers, body, exceptions } = form
    result.value = await $fetch<Result>('/api/manage/rules/simulate', {
      method: 'POST',
      body: { site, method, target, body, headers: JSON.parse(headers), extra_exclusions: JSON.parse(exceptions) },
    })
  } catch (reason) {
    error.value = reason instanceof SyntaxError || (reason as { statusCode?: number }).statusCode === 400
      ? t('simulateFailed') : readConsoleError(reason)
  } finally { busy.value = false }
}
</script>

<template>
  <form class="panel simulator" autocomplete="off" @submit.prevent="compare">
    <div class="panel-heading"><h2>{{ t('simulateTitle') }}</h2></div>
    <p>{{ t('simulateHint') }}</p>
    <fieldset :disabled="busy">
      <label>{{ t('site') }}
        <input v-model.trim="form.site" required list="sample-sites" />
        <datalist id="sample-sites"><option v-for="name in sites" :key="name" :value="name" /></datalist>
      </label>
      <label>{{ t('simulateMethod') }}<input v-model.trim="form.method" required /></label>
      <label class="wide">{{ t('simulateTarget') }}<input v-model.trim="form.target" required /></label>
      <label>{{ t('simulateHeaders') }}<textarea v-model="form.headers" spellcheck="false" rows="3" /></label>
      <label>{{ t('simulateBody') }}<textarea v-model="form.body" spellcheck="false" rows="3" /></label>
      <label class="wide">{{ t('simulateExceptions') }}<textarea v-model="form.exceptions" rows="3" spellcheck="false" /></label>
      <button class="primary-button">{{ t('simulateRun') }}</button>
    </fieldset>
    <p v-if="error" role="alert">{{ error }}</p>
    <output v-if="result">
      <span>{{ t('operatingMode') }} · {{ result.mode }}</span>
      <div v-for="key in ['current', 'candidate'] as const" :key="key">
        <b>{{ t(key === 'current' ? 'simulateBefore' : 'simulateAfter') }}</b>
        <span v-if="result[key]">{{ result[key].rule }} · {{ result[key].category }} · {{ result[key].severity }}</span>
        <span v-else>{{ t('simulateNone') }}</span>
      </div>
    </output>
  </form>
</template>

<style scoped>
.simulator { padding: 18px 22px; color: var(--muted); font-size: 13px }
fieldset, label, output { display: grid; gap: 8px; min-width: 0 }
fieldset { border: 0; margin: 16px 0; padding: 0; grid-template-columns: repeat(2,minmax(0,1fr)); gap: 14px }
.wide { grid-column: 1 / -1 }
input, textarea { min-width: 0; resize: vertical; border: 1px solid var(--line); background: var(--surface-2); color: var(--text); font: 13px var(--mono); padding: 10px; border-radius: 6px }
output { border-top: 1px solid var(--line); padding-top: 12px }
b { color: var(--text); margin-right: 12px }
[role=alert] { color: var(--red) }
@media (max-width: 650px) { fieldset { grid-template-columns: 1fr } }
</style>
