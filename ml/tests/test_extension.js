const { readFileSync } = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const storage = {};
const listeners = {};
let fetchMode = 'ok';
const requests = [];
const bodies = [];
const tick = () => new Promise(resolve => setImmediate(resolve));
const context = {
  console: { error() {} }, AbortController, setTimeout, clearTimeout,
  fetch: async (endpoint, options) => {
    const body = JSON.parse(options.body); bodies.push(body);
    if (fetchMode === 'error') throw new Error('offline');
    if (fetchMode === 'defer') return new Promise(resolve => requests.push(resolve));
    return { ok: true, json: async () => body.mode === 'url'
      ? ({ status: body.page_url.includes('reported') ? 'phishing' : 'pending', source: 'known_url', lookup: { status: 'no_match' } })
      : ({ status: 'inconclusive', reason: 'insufficient_content' }) };
  },
  chrome: {
    runtime: { onMessage: { addListener: f => { listeners.message = f; } } },
    tabs: { onRemoved: { addListener: f => { listeners.removed = f; } }, onUpdated: { addListener: f => { listeners.updated = f; } } },
    storage: { session: { set: async x => Object.assign(storage, x), remove: k => { delete storage[k]; } } },
  },
};
vm.runInNewContext(readFileSync('phishing-mitigation-system/extension/background.js', 'utf8'), context);
const scan = (tabId, url) => new Promise(resolve => listeners.message({ type: 'SCAN_PAGE', pageText: 'test', pageUrl: url }, { tab: { id: tabId } }, resolve));
const checkUrl = (tabId, url) => new Promise(resolve => listeners.message({ type: 'CHECK_URL', pageUrl: url }, { tab: { id: tabId } }, resolve));
(async () => {
  const check = checkUrl(3, 'https://unknown.invalid');
  assert.equal(storage['scan:3'].status, 'checking_url');
  assert.equal((await check).status, 'pending');
  assert.equal(storage['scan:3'].status, 'pending');
  assert.equal(bodies[0].mode, 'url');
  assert.equal('page_text' in bodies[0], false);
  assert.equal((await checkUrl(3, 'https://reported.invalid')).status, 'phishing');
  await scan(1, 'https://one.invalid'); await scan(2, 'https://two.invalid');
  assert.equal(storage['scan:1'].url, 'https://one.invalid');
  assert.equal(storage['scan:2'].url, 'https://two.invalid');
  assert.equal(storage['scan:1'].status, 'inconclusive');
  fetchMode = 'error'; await scan(1, 'https://one.invalid');
  assert.equal(storage['scan:1'].status, 'error');
  fetchMode = 'defer';
  const old = scan(1, 'https://old.invalid'); await tick();
  const latest = scan(1, 'https://new.invalid'); await tick();
  requests[1]({ ok: true, json: async () => ({ status: 'phishing' }) }); await latest;
  requests[0]({ ok: true, json: async () => ({ status: 'no_phishing_detected' }) });
  assert.equal((await old).status, 'superseded');
  assert.equal(storage['scan:1'].url, 'https://new.invalid');
  // A same-document 'loading' signal (client-side router update) must not erase a finished result.
  listeners.updated?.(1, { status: 'loading' }); assert.equal(storage['scan:1'].status, 'phishing');
  listeners.removed(2); assert.equal(storage['scan:2'], undefined);
  const navigating = checkUrl(4, 'https://departed.invalid'); await tick();
  const arrived = checkUrl(4, 'https://arrived.invalid'); await tick();
  requests[3]({ ok: true, json: async () => ({ status: 'pending' }) }); await arrived;
  requests[2]({ ok: true, json: async () => ({ status: 'phishing' }) });
  assert.equal((await navigating).status, 'superseded');
  assert.equal(storage['scan:4'].url, 'https://arrived.invalid');
  assert.equal(storage['scan:4'].status, 'pending');
  console.log('Extension worker tests passed: early URL-only requests, pending state, per-tab isolation, failures, and stale/navigation rejection.');
})().catch(error => { console.error(error); process.exitCode = 1; });
