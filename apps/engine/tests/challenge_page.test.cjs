const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../pages/challenge/src/app.js'), 'utf8')
  .replace('{{ waf.difficulty }}', '1')
  .replace('{{ waf.mode }}', 'interactive');

function page() {
  const documentHandlers = {};
  const buttonHandlers = {};
  const windowHandlers = {};
  let submitted;
  let requestOptions;
  const button = {
    addEventListener: (name, fn) => { buttonHandlers[name] = fn; },
    getBoundingClientRect: () => ({ left: 100, right: 360, top: 200, bottom: 260 })
  };
  const elements = { 'human-check': {}, 'human-check-button': button };
  const document = {
    visibilityState: 'visible',
    addEventListener: (name, fn) => { documentHandlers[name] = fn; }
  };
  const runtime = {
    el: name => elements[name],
    createStore: () => ({ set() {} })
  };
  let clock = 1000;
  const context = {
    WafChallengeRuntime: runtime,
    WafPoWSolver: { solve: async () => '1' },
    document,
    window: { addEventListener: (name, fn) => { windowHandlers[name] = fn; }, innerWidth: 1000, screen: { width: 1200, height: 900 } },
    navigator: { userAgent: 'Browser', languages: ['en'] },
    performance: { now: () => clock },
    fetch: async (_url, options) => { requestOptions = options; submitted = JSON.parse(options.body); return { ok: false, status: 403, json: async () => ({}) }; },
    setTimeout, setInterval, clearInterval
  };
  vm.runInNewContext(source, context);
  return {
    documentHandlers, buttonHandlers, windowHandlers,
    advance: () => { clock += 1000; },
    submitted: () => submitted, requestOptions: () => requestOptions
  };
}

test('leaving before verification reports the signed challenge token', async () => {
  const p = page();
  p.windowHandlers.pagehide();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(p.requestOptions().headers['X-WAF-Measurement'], 'exit');
  assert.equal(p.requestOptions().keepalive, true);
  assert.equal(p.submitted().token, '{{ waf.token }}');
});

test('script-dispatched clicks cannot start interactive verification', async () => {
  const p = page();
  p.buttonHandlers.click({ isTrusted: false, detail: 1 });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(p.submitted(), undefined);
});

test('only trusted pointer events are counted for a trusted click', async () => {
  const p = page();
  p.documentHandlers.pointerdown({ isTrusted: false, pointerType: 'mouse' });
  p.documentHandlers.pointerdown({ isTrusted: true, pointerType: 'mouse' });
  p.advance();
  p.buttonHandlers.click({ isTrusted: true, detail: 1, pointerType: 'mouse', clientX: 200, clientY: 220 });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(p.submitted().behavior.pointer_events, 1);
  assert.equal(p.submitted().behavior.target_hits, 1);
});

test('touch activation inside the button records a target hit', async () => {
  const p = page();
  p.documentHandlers.pointerdown({ isTrusted: true, pointerType: 'touch' });
  p.advance();
  p.buttonHandlers.click({ isTrusted: true, detail: 1, pointerType: 'touch', clientX: 130, clientY: 240 });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(p.submitted().behavior.interaction_mode, 'touch');
  assert.equal(p.submitted().behavior.target_hits, 1);
});

test('pointer activation outside the button does not start verification', async () => {
  const p = page();
  p.buttonHandlers.click({ isTrusted: true, detail: 1, clientX: 50, clientY: 220 });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(p.submitted(), undefined);
});

test('trusted keyboard activation works without fabricated pointer events', async () => {
  const p = page();
  p.advance();
  p.buttonHandlers.click({ isTrusted: true, detail: 0 });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(p.submitted().behavior.interaction_mode, 'keyboard');
  assert.equal(p.submitted().behavior.pointer_events, 0);
  assert.equal(p.submitted().behavior.target_hits, 1);
});
