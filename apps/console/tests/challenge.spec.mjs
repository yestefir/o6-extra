import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { expect, test } from '@playwright/test'

async function challengePage(mode) {
  const read = path => readFile(new URL('../../engine/pages/challenge/' + path, import.meta.url), 'utf8')
  const scripts = await Promise.all(['runtime', 'pow', 'app'].map(name => read('src/' + name + '.js')))
  const fields = { ray: 'test-ray', token: 'test-token', target: 'test-target', difficulty: 4, mode }
  return (await read('index.html'))
    .replace('/* __INJECT_STYLE__ */', await read('src/styles.css'))
    .replace('/* __INJECT_SCRIPT__ */', () => scripts.join('\n'))
    .replace(/{{ waf\.(\w+) }}/g, (_, name) => fields[name])
}

// Exercise the page independently. The actual WAF rejects automated browsers.
for (const mode of ['pow', 'interactive']) {
  test(`challenge page retries and reloads the original document in ${mode} mode`, async ({ page }) => {
    const html = await challengePage(mode)
    const proofs = []
    const navigations = []
    const server = createServer(async (request, response) => {
      if (request.url === '/__waf/challenge' && request.method === 'POST') {
        if (request.headers['x-waf-measurement'] === 'exit') {
          response.writeHead(204).end()
          return
        }
        let raw = ''
        for await (const chunk of request) raw += chunk
        proofs.push(JSON.parse(raw))
        if (proofs.length === 1) {
          response.writeHead(403, { 'Content-Type': 'application/json' })
          response.end('{"error":"verification failed"}')
        } else {
          response.writeHead(200, {
            'Content-Type': 'application/json',
            'Set-Cookie': 'test_clearance=ok; Path=/; HttpOnly; SameSite=Lax',
          })
          response.end('{"ok":true}')
        }
        return
      }
      if (request.url !== '/catalog?page=2') {
        response.writeHead(404).end()
        return
      }
      const cleared = request.headers.cookie === 'test_clearance=ok'
      navigations.push(cleared)
      response.writeHead(cleared ? 200 : 503, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
      response.end(cleared ? '<h1>Catalog</h1>' : html)
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    try {
      const url = `http://127.0.0.1:${server.address().port}/catalog?page=2`
      await page.goto(url)
      if (mode === 'interactive') await page.locator('#human-check-button').click()
      await expect(page.locator('#retry')).toBeVisible()
      expect(navigations).toEqual([false])
      await page.locator('#retry').click()
      if (mode === 'interactive') await page.locator('#human-check-button').click()
      await expect(page.getByRole('heading', { name: 'Catalog' })).toBeVisible()
      expect(page.url()).toBe(url)
      expect(navigations).toEqual([false, false, true])
      expect(proofs).toHaveLength(2)
      for (const proof of proofs) {
        expect(proof.target_id).toBe('test-target')
        expect(proof.behavior.webdriver).toBe(true)
        const digest = createHash('sha256').update('test-token:' + proof.nonce).digest()
        expect(digest[0]).toBeLessThan(16)
      }
    } finally {
      server.close()
      server.closeAllConnections()
    }
  })
}
