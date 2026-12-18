import { consoleSession } from '../utils/session'
import { sessionCredentials, verifyCredentials, wafCall, wafRequest } from '../utils/waf'

type Readiness = { ready: boolean; checks: Record<string, string>; rules?: { version: number; digest: string } }
type Challenge = {
  pages_issued_total: number; verification_attempts_total: number; verified_total: number
  storage_errors_total: number; solve_duration_count: number; solve_duration_sum_seconds: number
  rejected_total: Record<string, number>
  site_stats?: Record<string, { pages: number; attempts: number; verified: number; rejected: number; decisions: Record<string, number> }>
  site_stats_dropped_total?: number
  measurement_errors_total?: number
  device_recognition_enabled?: boolean; device_issued_total?: number; device_recognized_total?: number; device_storage_errors_total?: number
  measurement?: { available: boolean; reason?: string; stale?: boolean; refreshing?: boolean; last_success_ms?: number | null; from_ms?: number; until_ms?: number; sites?: Record<string, { counts: { pending: number; verified: number; reported_exit: number; unknown: number }; reported_exit_rate: number | null }> }
}

function replicas(setting: string) {
  const targets = new Map<string, URL | undefined>([['primary', undefined]])
  for (const item of setting.split(',').map(item => item.trim()).filter(Boolean)) {
    const match = /^([a-zA-Z0-9_-]{1,64})=(https?:\/\/[^/?#@]+)\/?$/.exec(item)
    if (!match || targets.has(match[1]!) || targets.size >= 16) throw new Error('Invalid replica configuration')
    targets.set(match[1]!, new URL(match[2]!))
  }
  return targets
}

export default defineEventHandler(async event => {
  setResponseHeader(event, 'Cache-Control', 'no-store')
  const credentials = sessionCredentials((await consoleSession(event)).data)
  if (!credentials) throw createError({ statusCode: 401, statusMessage: 'Not authenticated' })
  if (await verifyCredentials(credentials)) throw createError({ statusCode: 403, statusMessage: 'Forbidden' })
  // Only server-configured origins receive signed requests. Return labels, never addresses.
  const targets = replicas(useRuntimeConfig(event).wafReplicas)
  const checks = [...targets].map(async ([name, url]) => {
    try {
      const response = await wafCall(credentials, 'GET', '/v1/readyz', '', url)
      if (![200, 503].includes(response.status)) throw new Error()
      const result = JSON.parse(response.text) as Readiness
      if (typeof result.ready !== 'boolean' || !result.checks) throw new Error()
      return { name, ready: result.ready, checks: result.checks, rules: result.rules }
    } catch {
      return { name, ready: null, checks: {}, rules: undefined }
    }
  })
  const [nodes, challenge] = await Promise.all([
    Promise.all(checks),
    wafRequest<Challenge>(credentials, '/v1/challenge').catch(() => null),
  ])
  return { nodes, challenge }
})
