import { chromium, expect, test } from '@playwright/test'
import { createHash } from 'node:crypto'
import { createConnection } from 'node:net'

const wafUrl = process.env.WAF_E2E_URL
const redisPort = process.env.WAF_E2E_REDIS_PORT
const secret = process.env.WAF_E2E_CHALLENGE_SECRET
test.skip(!wafUrl, 'Set WAF_E2E_URL to a local WAF with interactive challenge and a test upstream')

async function readSession(token) {
  if (!redisPort || !secret) return null
  const sha = value => createHash('sha256').update(value).digest('hex')
  const key = `waf:module:challenge:v1:${sha(secret)}:measurement:${sha(token)}`
  return await new Promise((resolve, reject) => {
    const socket = createConnection({ host: '127.0.0.1', port: Number(redisPort) })
    let buffer = Buffer.alloc(0)
    socket.setTimeout(3000, () => socket.destroy(new Error('Redis timeout')))
    socket.on('error', reject)
    socket.on('connect', () => socket.write(`*2\r\n$3\r\nGET\r\n$${Buffer.byteLength(key)}\r\n${key}\r\n`))
    socket.on('data', chunk => {
      buffer = Buffer.concat([buffer, chunk])
      const end = buffer.indexOf('\r\n')
      if (end < 0) return
      const length = Number(buffer.subarray(1, end).toString())
      if (length < 0) { socket.end(); resolve(null); return }
      if (buffer.length < end + 2 + length + 2) return
      try { resolve(JSON.parse(buffer.subarray(end + 2, end + 2 + length).toString())) } catch (error) { reject(error) }
      socket.end()
    })
  })
}

async function sessionToken(page) {
  const html = await page.content()
  const match = html.match(/var TOKEN = "([^"]+)"/)
  expect(match).not.toBeNull()
  return match[1]
}

async function openBrowser() {
  const browser = await chromium.launch({ args: ['--disable-blink-features=AutomationControlled', '--disable-features=BackForwardCache'] })
  const context = await browser.newContext({
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    extraHTTPHeaders: { 'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24"' },
    viewport: { width: 1100, height: 700 },
  })
  const page = await context.newPage()
  const cdp = await context.newCDPSession(page)
  await cdp.send('Network.setUserAgentOverride', {
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    userAgentMetadata: { brands: [{ brand: 'Chromium', version: '131' }], fullVersion: '131.0.0.0', platform: 'Windows', platformVersion: '10.0.0', architecture: 'x86', model: '', mobile: false },
  })
  return { browser, context, page }
}

test('live WAF receives the page exit report', async () => {
  const { browser, context, page } = await openBrowser()
  try {
    const response = await page.goto(wafUrl + '/catalog')
    expect(response.status(), await response.text()).toBe(503)
    await expect(page.locator('#human-check-button')).toBeVisible()
    const token = await sessionToken(page)
    const exit = context.waitForEvent('response', { predicate: r => r.url().endsWith('/__waf/challenge') && r.request().headers()['x-waf-measurement'] === 'exit', timeout: 8000 })
    await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: false })))
    expect((await exit).status()).toBe(204)
    if (redisPort && secret) expect((await readSession(token)).session.reported_exit).toBe(true)
  } finally {
    await context.close()
    await browser.close()
  }
})

test('live WAF verifies a browser and delivers the upstream page', async () => {
  const { browser, context, page } = await openBrowser()
  try {
    const response = await page.goto(wafUrl + '/catalog')
    expect(response.status(), await response.text()).toBe(503)
    const token = await sessionToken(page)
    const proof = page.waitForResponse(r => r.url().endsWith('/__waf/challenge') && !r.request().headers()['x-waf-measurement'])
    await page.locator('#human-check-button').click()
    const proofResponse = await proof
    expect(proofResponse.status()).toBe(200)
    await expect(page.getByRole('heading', { name: 'Upstream OK' })).toBeVisible()
    expect((await context.cookies()).some(cookie => cookie.name === '__waf_clearance')).toBe(true)
    if (redisPort && secret) expect((await readSession(token)).session.verified).toBe(true)
  } finally {
    await context.close()
    await browser.close()
  }
})
