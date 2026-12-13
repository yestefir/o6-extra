import { consoleSession } from '../utils/session'
import { sessionCredentials, wafRequest } from '../utils/waf'

type Event = {
  id: number; time: string; site: string; ip: string; method: string; path: string
  action: string; rule: string; status: number; detail: string
}

export default defineEventHandler(async (event) => {
  const credentials = sessionCredentials((await consoleSession(event)).data)
  if (!credentials) throw createError({ statusCode: 401, statusMessage: 'Not authenticated' })
  setResponseHeader(event, 'Cache-Control', 'no-store')
  const events = await wafRequest<Event[]>(credentials, '/v1/events?limit=1000')
  const clients = new Map<string, number>()
  const matches = events.filter(e => e.action === 'monitored' || e.action === 'blocked')
    .map(({ id, time, site, ip, method, path, action, rule, status, detail }) => {
      if (ip && !clients.has(ip)) clients.set(ip, clients.size + 1)
      return {
        id, time, site, method, path: path.split('?')[0], action, rule, status,
        client: clients.get(ip), ray: /^ray=([a-f0-9]{16})\b/i.exec(detail)?.[1],
        response: detail?.includes('response rule matched') ?? false,
      }
    })
  return { scanned: events.length, matches }
})
