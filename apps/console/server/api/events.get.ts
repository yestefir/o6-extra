import { consoleSession } from '../utils/session'
import { sessionCredentials, wafRequest } from '../utils/waf'

type SecurityEvent = {
  id: number; time: string; site: string; method: string; path: string; category: string
  severity: string; status: number; rule: string; action: string; ip: string; detail: string
}

export default defineEventHandler(async event => {
  const credentials = sessionCredentials((await consoleSession(event)).data)
  if (!credentials) throw createError({ statusCode: 401, statusMessage: 'Not authenticated' })
  setResponseHeader(event, 'Cache-Control', 'no-store')
  const query = getQuery(event)
  const params = new URLSearchParams({ limit: '101' })
  for (const key of ['site', 'category', 'severity', 'ray', 'ip', 'before_id']) {
    const value = query[key]
    if (typeof value === 'string' && value.trim()) params.set(key, value.trim())
  }
  const rows = await wafRequest<SecurityEvent[]>(credentials, '/v1/events?' + params.toString())
  const events = rows.slice(0, 100).map(({ id, time, site, method, path, category, severity, status, rule, action, ip, detail }) => ({
    id, time, site, method, path: path.split('?')[0], category, severity, status, rule, action, ip,
    ray: /^ray=([a-f0-9]{16})(?:;|$)/i.exec(detail)?.[1],
  }))
  return { events, next: rows.length > 100 ? events.at(-1)?.id : null }
})
