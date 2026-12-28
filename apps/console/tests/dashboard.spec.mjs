import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { expect, test } from '@playwright/test'

const accessKey = randomBytes(12).toString('hex')
const secretKey = randomBytes(24).toString('hex')

async function listen(server) {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return server.address().port
}

function close(server) {
  return new Promise(resolve => server.close(resolve))
}

test('loads the dashboard on login and keeps available data during a WAF outage', async ({ page }) => {
  let degraded = false
  let scope = {}
  const scopedRequests = []
  let bans = []
  const current = 'a'.repeat(64)
  const previous = 'b'.repeat(64)
  let activated
  let draft
  const config = {
    source: 'file', pending_restart: [], pages: { enabled: false },
    published: { revision: 1, sites: [
      { name: 'shop', hosts: ['shop.test'], allowed_methods: ['GET'], upstream: 'http://shop:80',
        listen: '0.0.0.0:8080', paths: { private: ['^/staff'] }, ip_filter: { allow: ['192.0.2.10'] } },
    ] },
  }
  const sample = {
    site: 'shop', rule: 'search-rule', method: 'GET', time: '2026-01-10T12:00:00Z',
    ip: '192.0.2.10', path: '/catalog.v2?q=private', action: 'monitored', status: 200,
    detail: '', body: 'private sample',
  }
  const events = [
    { ...sample, id: 4, action: 'blocked', status: 403, detail: 'ray=1234567890abcdef' },
    { ...sample, id: 3 },
    { ...sample, id: 2, ip: '192.0.2.11' },
    { ...sample, id: 1, site: 'blog' },
  ]
  const waf = createServer(async (request, response) => {
    const path = new URL(request.url, 'http://localhost').pathname
    if (scope.site) scopedRequests.push(request.url)
    if (path === '/internal/site-bans') {
      if (request.method === 'POST') {
        let body = ''
        for await (const chunk of request) body += chunk
        bans = [JSON.parse(body)]
      }
      if (request.method === 'DELETE') bans = []
    }
    if (path === '/internal/config/draft') {
      let body = ''
      for await (const chunk of request) body += chunk
      draft = { ...JSON.parse(body), base_revision: 1, changes: [], page_changes: [] }
    }
    if (path === '/internal/rules/activate') {
      let body = ''
      for await (const chunk of request) body += chunk
      activated = JSON.parse(body)
    }
    const routes = {
      '/v1/auth/verify': scope,
      '/v1/traffic': { minute: 100, latency_ms: [1, 5, 100], sites: {
        shop: {
          100: { '/catalog': { requests: 120, client_errors: 4, server_errors: 1, latency: [70, 45, 4, 1] } },
          85: { other: { requests: 80, client_errors: 1, server_errors: 0, latency: [0, 80, 0, 0] } },
        },
      } },
      '/v1/audit': {
        source: 'postgres', write_errors: 0,
        entries: [{ at: 1760000000, actor: 'af8392ababcd9876', role: 'admin', site: null,
          method: 'POST', path: '/internal/rules/activate', status: 409 }],
      },
      '/internal/site-bans': bans,
      '/v1/config': config,
      '/internal/config/draft': { ...config, draft },
      '/v1/frameworks': { sites: [] },
      '/v1/rules': { sql_injection: true, data_leak: false },
      '/v1/stats': { total_requests: degraded ? 43 : 42, mode: 'block' },
      '/v1/readyz': { ready: !degraded, checks: { database: degraded ? 'unavailable' : 'ok', redis: 'ok' },
        rules: { version: 7, digest: current } },
      '/v1/challenge': {
        pages_issued_total: 11, verification_attempts_total: 9, verified_total: 7,
        storage_errors_total: 0, solve_duration_count: 7, solve_duration_sum_seconds: 3.5,
        rejected_total: { expired: 2 },
        device_recognition_enabled: true, device_issued_total: 2, device_recognized_total: 3, device_storage_errors_total: 0,
        site_stats: { shop: { pages: 6, attempts: 4, verified: 3, rejected: 1, decisions: {} } },
        measurement: { available: true, stale: true, last_success_ms: 1730000000000, sites: { shop: { counts: { pending: 2, verified: 3, reported_exit: 1, unknown: 4 }, reported_exit_rate: 0.25 } } },
      },
      '/v1/events': degraded ? { error: 'Events unavailable' } :
        request.url.includes('ray=1234567890abcdef') ? [events[0]] :
          request.url.includes('limit=1000') || request.url.includes('limit=101') ? events : [],
      '/v1/rules/status': { status: 'loaded' },
      '/v1/rules/versions': {
        version: activated ? 8 : 7, persistent: true,
        digest: activated ? previous : current, source_digest: current, history: activated ? [current] : [previous],
      },
      '/internal/rules/preview': { changes: [{ site: 'shop', name: 'old-rule', change: 'added' }] },
      '/internal/rules/simulate': {
        current: { rule: 'catalog-rule', category: 'sample', severity: 'low' }, candidate: null, mode: 'monitor',
      },
      '/internal/rules/activate': { version: 8, digest: previous },
      '/v1/rate-limit': { enabled: true },
      '/v1/maintenance': { enabled: false, sites: {} },
      '/v1/challenge/sites': { sites: scope.site ? { shop: { enabled: true, override: null } } : {} },
      '/internal/client-ip/resolve': {
        trusted_peer: true, resolution: { ip: '203.0.113.19', source: 'x-forwarded-for', skipped_hops: 1 },
      },
    }
    response.statusCode = !(path in routes) ? 404 : degraded && ['/v1/readyz', '/v1/events'].includes(path) ? 503 : 200
    response.setHeader('Content-Type', 'application/json')
    response.end(JSON.stringify(routes[path] ?? {}))
  })
  const wafPort = await listen(waf)
  const peer = createServer((request, response) => {
    response.setHeader('Content-Type', 'application/json')
    response.end(JSON.stringify({ ready: true, checks: { database: 'ok' }, rules: { version: 6, digest: previous } }))
  })
  const peerPort = await listen(peer)
  const reservation = createServer()
  const port = await listen(reservation)
  await close(reservation)
  const base = `http://127.0.0.1:${port}`
  const server = spawn(process.execPath, ['.output/server/index.mjs'], {
    env: {
      ...process.env,
      NODE_ENV: 'production',
      NITRO_HOST: '127.0.0.1',
      NITRO_PORT: String(port),
      NUXT_WAF_API_URL: `http://127.0.0.1:${wafPort}`,
      NUXT_WAF_REPLICAS: `secondary=http://127.0.0.1:${peerPort}`,
      NUXT_SESSION_PASSWORD: randomBytes(32).toString('hex'),
    },
    stdio: 'inherit',
  })

  try {
    await expect.poll(async () => {
      try {
        return (await page.request.get(`${base}/api/auth/session`, { timeout: 1000 })).status()
      } catch {
        return 0
      }
    }).toBe(200)

    await page.goto(base)
    expect((await page.request.get(base + '/api/matches')).status()).toBe(401)
    await expect(page).toHaveTitle('o6-extra WAF Console')
    const favicon = page.locator('link[rel="icon"]')
    await expect(favicon).toHaveAttribute('href', '/brand/o6-extra-mark.svg')
    expect((await page.request.get(`${base}/brand/o6-extra-mark.svg`)).ok()).toBe(true)
    await page.locator('#access-key').fill(accessKey)
    await page.locator('#secret-key').fill(secretKey)
    const firstOverview = page.waitForResponse(response => new URL(response.url()).pathname === '/api/overview', { timeout: 5000 })
    await page.locator('button[type=submit]').click()
    expect((await firstOverview).ok()).toBe(true)
    await expect(page.locator('.sidebar-brand')).toContainText('o6-extra')
    await expect(page.getByText('42', { exact: true })).toBeVisible()
    await expect(page.locator('.traffic-window .summary')).toContainText('120')
    await page.getByRole('button', { name: 'Traffic', exact: true }).click()
    await expect(page.locator('.traffic-window .summary')).toContainText('200')
    await page.getByRole('combobox', { name: 'Endpoint' }).selectOption('/catalog')
    await expect(page.locator('.traffic-window .summary')).toContainText('120')
    await expect(page.locator('.traffic-window .summary')).toContainText('p95 ≤ 5 ms')
    await expect(page.locator('.traffic-window .summary')).toContainText('p99 ≤ 100 ms')
    await page.getByRole('combobox', { name: 'Time window' }).selectOption('5')
    await expect(page.locator('.traffic-window .slot')).toHaveCount(5)
    await expect(page.locator('.explorer tbody tr')).toHaveCount(4)
    await page.getByLabel('Ray ID', { exact: true }).fill('1234567890abcdef')
    await page.getByRole('button', { name: 'Find events' }).click()
    await expect(page.locator('.explorer tbody tr')).toHaveCount(1)
    await expect(page.locator('.explorer tbody')).toContainText('1234567890abcdef')
    expect(await (await page.request.get(base + '/api/events?ray=1234567890abcdef')).text()).not.toContain('private')

    await page.getByRole('button', { name: 'False positives' }).click()
    const matches = await page.request.get(base + '/api/matches')
    expect(await matches.text()).not.toMatch(/private|192\.0\.2\./)
    const shop = page.getByRole('row').filter({ hasText: 'shop' })
    await expect(shop.getByRole('cell')).toHaveText(['search-ruleGET /catalog.v2', 'shop', '2', '1', '2', '0'])
    await page.getByRole('searchbox').fill('1234567890abcdef')
    await expect(page.getByRole('cell', { name: 'blog' })).toHaveCount(0)
    await shop.getByRole('button').click()
    await page.getByLabel('Review event 4', { exact: true }).selectOption('legitimate')
    await expect(page.getByText('Export reviews (1)')).toBeVisible()
    const downloading = page.waitForEvent('download')
    await page.getByRole('button', { name: 'Export test exclusion' }).click()
    const file = await (await downloading).path()
    expect(JSON.parse(await readFile(file, 'utf8'))).toEqual([
      { path: '^/catalog\\.v2$', methods: ['GET'], rules: ['search-rule'] },
    ])
    await page.getByRole('button', { name: 'Rule versions', exact: true }).click()
    await page.locator('.simulator').getByLabel('Site', { exact: true }).fill('shop')
    await page.getByLabel('Path and query').fill('/catalog')
    await page.getByLabel('Additional exclusions').fill('[{"path":"^/catalog$","rules":["catalog-rule"]}]')
    await page.getByRole('button', { name: 'Compare matches' }).click()
    await expect(page.locator('.simulator output')).toContainText('catalog-rule')
    await expect(page.locator('.simulator output')).toContainText('No request rule matched')
    await page.getByLabel('Path and query').fill('/other')
    await expect(page.locator('.simulator output')).toHaveCount(0)
    await page.getByRole('button', { name: 'Compare', exact: true }).click()
    await expect(page.getByText('old-rule', { exact: true })).toBeVisible()
    expect(activated).toBeUndefined()
    await page.getByRole('button', { name: 'Restore', exact: true }).click()
    await expect(page.getByText('Version 8 is active on this replica.')).toBeVisible()
    expect(activated).toEqual({ digest: previous, source: false, base_digest: current, base_version: 7 })

    await page.getByRole('button', { name: 'Sites', exact: true }).click()
    await page.getByRole('row').filter({ hasText: 'shop.test' }).click()
    await page.getByRole('button', { name: 'Site policies' }).click()
    const choose = (name, option) => page.getByRole('combobox', { name, exact: true }).selectOption(option)
    await choose('Skip response inspection', 'custom')
    await choose('Blocked IPs and networks', 'custom')
    await page.getByRole('textbox', { name: 'Blocked IPs and networks' }).fill('192.0.2.0/24\n2001:db8::1')
    await choose('Block empty User-Agent', 'false')
    await page.getByText('Rule categories', { exact: true }).click()
    await choose('sql_injection', 'false')
    await page.locator('summary').filter({ hasText: 'IP reputation' }).click()
    await choose('IP reputation', 'isolated')
    await page.getByLabel('Blocked request threshold').fill('12')
    await page.getByText('Challenge profile', { exact: true }).click()
    await choose('Verification method', 'interactive')
    await page.getByLabel('Difficulty (bits)').fill('17')
    await page.getByLabel('Event retention (days)').fill('15')
    await page.getByLabel('Traffic endpoint prefixes').fill('/catalog\n/api/orders')
    await page.getByRole('button', { name: 'Save to draft' }).click()
    await expect(page.getByText('Draft saved. Changes go live when you publish.')).toBeVisible()
    expect(draft.sites[0]).toMatchObject({
      paths: { private: ['^/staff'], no_inspect: [] },
      rules: { sql_injection: false },
      ip_filter: { allow: ['192.0.2.10'], block: ['192.0.2.0/24', '2001:db8::1'], block_empty_user_agent: false },
      reputation: { enabled: true, threshold: 12 },
      challenge_profile: { mode: 'interactive', difficulty: 17 },
      event_retention_days: 15,
      traffic_endpoints: ['/catalog', '/api/orders'],
    })
    await choose('Skip response inspection', 'inherit')
    await choose('sql_injection', '')
    await page.getByRole('button', { name: 'Save to draft' }).click()
    await expect(page.getByRole('button', { name: 'Save to draft' })).toHaveCount(0)
    expect(draft.sites[0].paths).toEqual({ private: ['^/staff'] })
    expect(draft.sites[0].rules).toBeUndefined()

    await page.getByRole('button', { name: 'Audit log' }).click()
    await expect(page.getByRole('cell', { name: 'POST /internal/rules/activate' })).toBeVisible()
    await page.getByRole('searchbox').fill('409')
    await expect(page.getByRole('cell', { name: 'af8392ababcd9876' })).toBeVisible()
    await page.getByRole('searchbox').fill('200')
    await expect(page.getByRole('cell', { name: 'af8392ababcd9876' })).toHaveCount(0)

    await page.getByRole('navigation').getByRole('button', { name: 'Protection', exact: true }).click()
    await expect(page.getByText('Active rule digests differ across replicas.')).toBeVisible()
    await expect(page.getByText('Redis · ok')).toBeVisible()
    await expect(page.getByText('500 ms', { exact: true })).toBeVisible()
    await expect(page.getByText('expired · 2')).toBeVisible()
    await expect(page.getByText('Recognized device requests')).toContainText('3')
    await expect(page.locator('.site-row').filter({ hasText: 'shop' })).toContainText('25.0%')
    await expect(page.locator('.site-row').filter({ hasText: 'shop' })).toContainText('Unknown: 4')
    await expect(page.getByText('The last refresh failed; the displayed measurement may be stale.')).toBeVisible()
    await page.getByLabel('Direct peer IP').fill('192.0.2.10')
    await page.getByLabel('X-Forwarded-For').fill('203.0.113.19, 192.0.2.1')
    await page.getByRole('button', { name: 'Resolve IP' }).click()
    await expect(page.locator('.diagnostics output')).toContainText('203.0.113.19')
    await expect(page.locator('.diagnostics output')).toContainText('Trusted hops skipped in the chain: 1')
    await page.getByLabel('Direct peer IP').fill('192.0.2.11')
    await expect(page.locator('.diagnostics output')).toHaveCount(0)
    await page.getByRole('button', { name: 'Overview', exact: true }).click()

    degraded = true
    await page.getByRole('button', { name: 'Refresh', exact: true }).click()
    await expect(page.getByText('43', { exact: true })).toBeVisible()
    await expect(page.getByText('Degraded', { exact: true }).first()).toBeVisible()
    await expect(page.getByText('Some dashboard data is unavailable.')).toBeVisible()
    await expect(page.getByText('Event data is unavailable')).toBeVisible()

    degraded = false
    for (const role of ['viewer', 'site_admin']) {
      await page.getByRole('button', { name: 'Sign out', exact: true }).click()
      await expect(page.locator('#access-key')).toBeVisible()
      scope = { site: 'shop', role }
      await page.locator('#access-key').fill(randomBytes(12).toString('hex'))
      await page.locator('#secret-key').fill(randomBytes(24).toString('hex'))
      await page.locator('button[type=submit]').click()
      await expect(page.getByText('No active site bans')).toBeVisible()
      await expect(page.getByRole('button', { name: 'Sites', exact: true })).toHaveCount(0)
      await expect(page.getByRole('button', { name: 'Rule versions' })).toHaveCount(0)
      await expect(page.getByRole('button', { name: 'Audit log' })).toHaveCount(0)
      expect((await page.request.get(base + '/api/health')).status()).toBe(403)
      const addBan = page.getByRole('button', { name: 'Ban IP', exact: true })
      if (role === 'viewer') {
        await expect(addBan).toHaveCount(0)
        await expect(page.locator('.scoped button')).toHaveCount(0)
      } else {
        await page.getByLabel('IP address', { exact: true }).fill('192.0.2.30')
        await page.getByLabel('Ban reason').fill('sample')
        await addBan.click()
        await expect(page.getByText('192.0.2.30')).toBeVisible()
        await page.getByRole('button', { name: 'Remove ban' }).click()
        await expect(page.getByText('No active site bans')).toBeVisible()
      }
    }
    expect(scopedRequests.filter(url => url.startsWith('/internal/site-bans')).every(url => url.includes('?site=shop'))).toBe(true)
    expect(scopedRequests).not.toContain('/v1/stats')
  } finally {
    if (server.exitCode === null && server.signalCode === null) {
      const exited = once(server, 'exit')
      server.kill()
      await exited
    }
    await close(waf)
    await close(peer)
  }
})
