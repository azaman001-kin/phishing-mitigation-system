const { readFileSync } = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const storage = {};
const listeners = { messages: [] };
const tabCalls = [];
let windowTabs = 2, removeFails = false;
const evidence = {}, reportBodies = [], localStore = {}, sentToTabs = [], reloaded = [];
let fetchMode = 'ok';
const requests = [];
const bodies = [];
const tick = () => new Promise(resolve => setImmediate(resolve));
const context = {
  console: { error() {} }, AbortController, setTimeout, clearTimeout, URL,
  fetch: async (endpoint, options) => {
    const body = JSON.parse(options.body);
    if (endpoint.endsWith('/report.php')) { reportBodies.push(body); return { ok: true, json: async () => ({ status: 'recorded', id: 'r1' }) }; }
    bodies.push(body);
    if (fetchMode === 'error') throw new Error('offline');
    if (fetchMode === 'defer') return new Promise(resolve => requests.push(resolve));
    return { ok: true, json: async () => body.mode === 'url'
      ? ({ status: body.page_url.includes('reported') ? 'phishing' : 'pending', source: 'known_url', lookup: { status: 'no_match' } })
      : ({ status: 'inconclusive', reason: 'insufficient_content' }) };
  },
  chrome: {
    runtime: { onMessage: { addListener: f => { listeners.messages.push(f); } } },
    tabs: {
      sendMessage: async (tabId, message) => { sentToTabs.push([tabId, message.type]); return evidence[tabId]; },
      reload: async tabId => { reloaded.push(tabId); },
      query: async () => Array.from({ length: windowTabs }, (_, i) => ({ id: i })),
      create: async options => { tabCalls.push(['create', options.windowId]); },
      remove: async id => { if (removeFails) throw new Error('tab gone'); tabCalls.push(['remove', id]); },
      onRemoved: { addListener: f => { listeners.removed = f; } }, onUpdated: { addListener: f => { listeners.updated = f; } } },
    storage: { session: { get: async k => ({ [k]: storage[k] }), set: async x => Object.assign(storage, x), remove: k => { delete storage[k]; } },
      local: { get: async k => ({ [k]: localStore[k] }), set: async x => Object.assign(localStore, x) } },
  },
};
vm.runInNewContext(readFileSync('phishing-mitigation-system/extension/background.js', 'utf8'), context);
listeners.message = (...args) => listeners.messages.map(f => f(...args)).some(Boolean);
const scan = (tabId, url) => new Promise(resolve => listeners.message({ type: 'SCAN_PAGE', pageText: 'test', pageUrl: url }, { tab: { id: tabId } }, resolve));
const leave = (tabId, windowId = 9) => new Promise(resolve => { listeners.message({ type: 'LEAVE_PAGE' }, { tab: { id: tabId, windowId } }, resolve); setTimeout(() => resolve('no response'), 20); });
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
  await leave(5); assert.deepEqual(tabCalls, [['remove', 5]]); // Leave closes the warned tab.
  windowTabs = 1; tabCalls.length = 0;
  await leave(6, 7); assert.deepEqual(tabCalls, [['create', 7], ['remove', 6]]); // Keep the window open.
  removeFails = true; windowTabs = 2;
  assert.equal((await leave(8)).closed, false); // Content script then blanks the page instead.
  const report = (message, sender) => new Promise(resolve => listeners.message(message, sender, resolve));
  storage['scan:10'] = { status: 'phishing', source: 'content_model', phishing_score: 0.9, algorithm: 'tfidf_context_logistic', url: 'https://ten.invalid/' };
  evidence[10] = { pageUrl: 'https://ten.invalid/', pageText: 'verify account', pageContext: { version: 1 } };
  const first = await report({ type: 'REPORT_MISTAKE', correction: 'legitimate' }, { tab: { id: 10 } });
  assert.equal(first.status, 'recorded');
  assert.equal(first.applied, 'user_safe'); // The overlay can now disappear.
  assert.equal(localStore.decisions['https://ten.invalid'].decision, 'safe');
  assert.equal(storage['scan:10'].status, 'user_safe');
  assert.equal(storage['scan:10'].model.status, 'phishing'); // The model's own verdict stays visible.
  assert.ok(sentToTabs.some(([id, type]) => id === 10 && type === 'APPLY_DECISION'));
  assert.equal(reportBodies[0].correction, 'legitimate');
  assert.equal(reportBodies[0].page_text, 'verify account');
  assert.equal(reportBodies[0].verdict.phishing_score, 0.9);
  assert.equal((await report({ type: 'REPORT_MISTAKE', tabId: 10, correction: 'phishing' }, {})).status, 'recorded'); // Popup names the tab.
  assert.equal(reportBodies[1].verdict.status, 'phishing'); // Reports carry the model's verdict, not the earlier decision.
  assert.equal(storage['scan:10'].source, 'user_decision');
  evidence[10].pageUrl = 'https://elsewhere.invalid/';
  assert.equal((await report({ type: 'REPORT_MISTAKE', tabId: 10, correction: 'phishing' }, {})).status, 'error'); // Page changed after the scan.
  assert.equal((await report({ type: 'REPORT_MISTAKE', tabId: 11, correction: 'phishing' }, {})).status, 'error'); // Nothing scanned yet.
  assert.equal(reportBodies.length, 2);
  fetchMode = 'ok';
  const remembered = await scan(12, 'https://ten.invalid/other'); // Same site, later visit.
  assert.equal(remembered.status, 'phishing');
  assert.equal(remembered.source, 'user_decision');
  assert.equal(remembered.model.status, 'inconclusive');
  localStore.decisions['https://ten.invalid'] = { decision: 'safe', at: 1 };
  assert.equal((await scan(12, 'https://ten.invalid/other')).status, 'user_safe');
  const listed = await checkUrl(12, 'https://ten.invalid/reported');
  assert.equal(listed.status, 'phishing'); // A reported-phishing URL always beats a "safe" decision.
  assert.equal(listed.source, 'known_url');
  assert.equal((await checkUrl(12, 'https://ten.invalid/fine')).status, 'pending'); // URL misses still go to the model.
  assert.equal((await new Promise(resolve => listeners.message({ type: 'UNDO_DECISION', tabId: 12 }, {}, resolve))).status, 'undone');
  assert.equal(localStore.decisions['https://ten.invalid'], undefined);
  assert.equal(reloaded.at(-1), 12);
  console.log('Extension worker tests passed: early URL-only requests, pending state, per-tab isolation, failures, stale/navigation rejection, leave-page tab closing, mistake reports, remembered decisions, and undo.');
})().catch(error => { console.error(error); process.exitCode = 1; });
