import { chromium, expect, test } from '@playwright/test'
import { createHash } from 'node:crypto'
import { createConnection } from 'node:net'

const url = process.env.WAF_DEVICE_E2E_URL
const secret = process.env.WAF_E2E_CHALLENGE_SECRET
const redisPort = process.env.WAF_E2E_REDIS_PORT
test.skip(!url || !secret || !redisPort, 'Requires the local HTTPS device-recognition WAF and Redis test setup')

async function redisGet(key) {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ host: '127.0.0.1', port: Number(redisPort) })
    let buffer = Buffer.alloc(0)
    socket.setTimeout(3000, () => socket.destroy(new Error('Redis timeout')))
    socket.on('error', reject)
    socket.on('connect', () => socket.write(`*2\r\n$3\r\nGET\r\n$${Buffer.byteLength(key)}\r\n${key}\r\n`))
    socket.on('data', chunk => {
      buffer = Buffer.concat([buffer, chunk])
      const end = buffer.indexOf('\r\n')
      if (end < 0) return
      const size = Number(buffer.subarray(1, end).toString())
      if (size < 0) { socket.end(); resolve(null); return }
      if (buffer.length < end + size + 4) return
      resolve(buffer.subarray(end + 2, end + 2 + size).toString())
      socket.end()
    })
  })
}

test('HTTPS WAF retains a device across an IP change and revokes it', async () => {
  const browser = await chromium.launch({ args: ['--disable-blink-features=AutomationControlled'] })
  const hints = '"Chromium";v="131", "Not_A Brand";v="24"'
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    viewport: { width: 1100, height: 700 },
    extraHTTPHeaders: { 'sec-ch-ua': hints, 'x-forwarded-for': '192.0.2.10' },
  })
  const page = await context.newPage()
  const cdp = await context.newCDPSession(page)
  await cdp.send('Network.setUserAgentOverride', {
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    userAgentMetadata: { brands: [{ brand: 'Chromium', version: '131' }], fullVersion: '131.0.0.0', platform: 'Windows', platformVersion: '10.0.0', architecture: 'x86', model: '', mobile: false },
  })
  try {
    expect((await page.goto(url + '/catalog')).status()).toBe(503)
    const proof = page.waitForResponse(r => r.url().endsWith('/__waf/challenge') && !r.request().headers()['x-waf-measurement'])
    await page.locator('#human-check-button').click()
    expect((await proof).status()).toBe(200)
    await expect(page.getByRole('heading', { name: 'Upstream OK' })).toBeVisible()
    const device = (await context.cookies()).find(cookie => cookie.name === '__Host-waf_device')
    expect(device).toBeTruthy()
    expect(device.secure).toBe(true)
    expect(device.httpOnly).toBe(true)
    const sha = value => createHash('sha256').update(value).digest('hex')
    const scope = sha(`browser-test\0https\0${new URL(url).host}\0`)
    const key = `waf:module:challenge:v1:${sha(secret)}:device:${scope}:${sha(device.value)}`
    expect(await redisGet(key)).toBe('v1')
    await context.setExtraHTTPHeaders({ 'sec-ch-ua': hints, 'x-forwarded-for': '198.51.100.20' })
    expect((await page.goto(url + '/catalog')).status()).toBe(503)
    expect((await context.cookies()).find(cookie => cookie.name === '__Host-waf_device').value).toBe(device.value)
    expect(await redisGet(key)).toBe('v1')
    expect(await page.evaluate(async () => (await fetch('/__waf/challenge', { method: 'POST', headers: { 'X-WAF-Device': 'forget' } })).status)).toBe(204)
    expect((await context.cookies()).some(cookie => cookie.name === '__Host-waf_device')).toBe(false)
    expect(await redisGet(key)).toBeNull()
  } finally {
    await context.close()
    await browser.close()
  }
})
