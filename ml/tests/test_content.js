// Exercise document_start ordering without loading or visiting any website.
const { readFileSync } = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const code = readFileSync('phishing-mitigation-system/extension/explain.js', 'utf8') + '\n'
  + readFileSync('phishing-mitigation-system/extension/content.js', 'utf8');

function page() {
  const messages = [], timers = new Map(), events = {}, elements = new Map(), runtimeListeners = [];
  let timerId = 0, observe, interval;
  const element = () => ({
    children: [], append(...items) { this.children.push(...items); for (const item of items) if (item.id) elements.set(item.id, item); },
    appendChild(item) { this.append(item); },
    addEventListener(name, fn) { this[name] = fn; }, remove() { elements.delete(this.id); },
  });
  const document = {
    readyState: 'loading', body: null, documentElement: null,
    getElementById: id => elements.get(id), createElement: element,
    querySelectorAll: () => [],
    addEventListener: (name, fn) => { events[name] = fn; },
  };
  const context = {
    document, location: { href: 'https://first.invalid/', replace(url) { this.replaced = url; } }, history: { length: 1 },
    chrome: { runtime: { lastError: null, sendMessage: (message, callback) => messages.push({ message, callback }),
      onMessage: { addListener: fn => runtimeListeners.push(fn) } } },
    MutationObserver: class { constructor(fn) { observe = fn; } observe() {} },
    setInterval(fn) { interval = fn; },
    setTimeout(fn, delay) { const id = ++timerId; timers.set(id, { fn, delay }); return id; },
    clearTimeout(id) { timers.delete(id); }, Date,
  };
  vm.runInNewContext(code, context);
  return { context, messages, timers, elements,
    root() { document.documentElement = element(); observe(); },
    ready() { document.body = { innerText: 'Welcome products' }; document.readyState = 'interactive'; events.DOMContentLoaded(); },
    navigate(url) { context.location.href = url; interval(); },
    mutate() { observe(); },
    ask(message) { let answer; runtimeListeners.forEach(fn => fn(message, {}, a => { answer = a; })); return answer; },
  };
}

let p = page();
assert.equal(p.messages.length, 1);
assert.equal(p.messages[0].message.type, 'CHECK_URL');
assert.equal('pageText' in p.messages[0].message, false);
p.messages[0].callback({ status: 'pending' });
assert.equal(p.messages.length, 1); // No text scan before the DOM is ready.
p.root(); p.ready();
assert.equal(p.messages[1].message.type, 'SCAN_PAGE');
assert.equal(p.messages[1].message.pageText, 'Welcome products');
assert.equal(p.messages[1].message.pageContext.version, 1);
assert.equal(p.messages[1].message.pageContext.passwords, 0);
p.messages[1].callback({ status: 'error' });
assert.ok([...p.timers.values()].some(t => t.delay === 3000)); // Unchanged pages retry an outage.

p = page(); p.root(); p.ready(); p.messages[0].callback({ status: 'pending' });
p.messages[1].callback({ status: 'inconclusive' });
p.context.document.body.innerText = 'verify account';
p.mutate();
const scheduled = [...p.timers.keys()];
p.mutate(); p.mutate();
assert.deepEqual([...p.timers.keys()], scheduled); // Animation cannot defer every rescan forever.

p = page();
p.messages[0].callback({ status: 'phishing', source: 'known_url', lookup: { providers: ['test-provider'] } });
assert.equal(p.elements.has('phishing-warning-overlay'), false);
p.root();
assert.equal(p.elements.has('phishing-warning-overlay'), true);
p.ready();
assert.equal(p.messages.length, 1); // A URL hit bypasses content analysis.
p.navigate('https://second.invalid/');
assert.equal(p.elements.has('phishing-warning-overlay'), false);
assert.equal(p.messages[1].message.type, 'CHECK_URL');
p.messages[1].callback({ status: 'pending' });
assert.equal(p.messages[2].message.type, 'SCAN_PAGE');

p = page(); p.root(); p.ready();
assert.equal(p.messages.length, 1); // Wait for URL verdict, even if text is ready first.
p.navigate('https://new.invalid/');
p.messages[0].callback({ status: 'phishing', source: 'known_url' });
assert.equal(p.elements.has('phishing-warning-overlay'), false); // Ignore old navigation verdict.
p.messages[1].callback({ status: 'error' });
assert.equal(p.messages[2].message.type, 'SCAN_PAGE'); // Full scan can recover from an early lookup outage.
p = page();
p.messages[0].callback({ status: 'phishing', source: 'known_url', lookup: { providers: ['test-provider'] } });
p.root();
p.elements.get('pw-leave').click();
assert.equal(p.messages[1].message.type, 'LEAVE_PAGE'); // The service worker closes the tab.
assert.equal(p.context.location.replaced, undefined);
p.context.chrome.runtime.lastError = { message: 'Extension context invalidated' };
p.messages[1].callback(undefined);
assert.equal(p.context.location.replaced, 'about:blank'); // Fallback when the tab cannot be closed.
p = page(); p.root(); p.ready(); p.messages[0].callback({ status: 'pending' });
let evidence = p.ask({ type: 'GET_PAGE_EVIDENCE' });
assert.equal(evidence.pageText, 'Welcome products'); // Reports carry exactly what the model scored.
assert.equal(evidence.pageContext.version, 1);
assert.equal(evidence.pageUrl, 'https://first.invalid/');

const texts = node => [node.textContent, ...(node.children || []).flatMap(texts)].filter(Boolean);
p = page();
p.messages[0].callback({ status: 'phishing', source: 'content_model', phishing_score: 0.9, thresholds: { warning: 0.575, clear: 0.15 },
  explanation: { towards_phishing: [{ kind: 'word', label: '“wallet”', contribution: 1.2 }], towards_legitimate: [] } });
p.root();
const details = p.elements.get('pw-details');
assert.equal(details.hidden, true);
p.elements.get('pw-why').click();
assert.equal(details.hidden, false);
assert.ok(texts(details).includes('Score 90% (clear at 15%, warning at 57.5%)'));
assert.ok(texts(details).includes('Why: Clearly above the warning line.'));
assert.ok(texts(details).includes('Signs of phishing: words like “wallet”.'));
assert.equal(p.elements.get('pw-report-box').hidden, true);
p.elements.get('pw-report').click();
assert.equal(p.elements.get('pw-report-box').hidden, false);
p.elements.get('pw-report-send').click();
assert.deepEqual({ ...p.messages.at(-1).message }, { type: 'REPORT_MISTAKE', correction: 'legitimate' });
p.messages.at(-1).callback({ status: 'recorded', applied: 'user_safe' });
assert.equal(p.elements.get('pw-report-send').disabled, true);
p.ask({ type: 'APPLY_DECISION', result: { status: 'user_safe', url: 'https://first.invalid/' } });
assert.equal(p.elements.has('phishing-warning-overlay'), false); // "Actually safe" removes the warning.
p.ask({ type: 'APPLY_DECISION', result: { status: 'phishing', source: 'user_decision', url: 'https://first.invalid/',
  user_decision: { decision: 'phishing', at: 0 }, model: { status: 'inconclusive', phishing_score: 0.3 } } });
assert.equal(p.elements.has('phishing-warning-overlay'), true); // Your own "phishing" decision warns.
const ids = node => [node.id, ...(node.children || []).flatMap(ids)].filter(Boolean);
const decided = p.elements.get('phishing-warning-overlay');
assert.equal(ids(decided).includes('pw-report'), false); // Undo lives in the popup instead.
assert.ok(texts(decided).includes('You reported this site as phishing. Avoid entering your password or payment details.'));
evidence = p.ask({ type: 'GET_PAGE_EVIDENCE' }); // Known-URL style verdicts collect evidence on request.
assert.equal(evidence.pageUrl, 'https://first.invalid/');
console.log('Content-script tests passed: URL first, DOM gating, early warning, content bypass, SPA navigation, stale rejection, outage retry, continuous-mutation rescans, leave-page closing, why panel, mistake reports, and remembered decisions.');

p = page();
const node = (tag, props = {}) => ({ tagName: tag, closest: () => null, getAttribute: key => props[key] ?? null, ...props,
  get value() { throw new Error('Credential values must never be read'); } });
let action = 'https://sso.invalid/auth';
const form = node('FORM'); form.getAttribute = key => key === 'action' ? action : null;
Object.defineProperty(form, 'action', { get: () => action });
p.context.location.origin = 'https://first.invalid';
p.context.URL = URL;
p.context.document.querySelectorAll = () => [form, node('INPUT', {type:'password'}), node('INPUT', {type:'hidden'}), node('A', {href:'https://first.invalid/help'})];
p.root(); p.ready(); p.messages[0].callback({status:'pending'});
assert.equal(p.messages[1].message.pageContext.forms,1);
assert.equal(p.messages[1].message.pageContext.passwords,1);
assert.equal(p.messages[1].message.pageContext.external_forms,1);
assert.equal(p.messages[1].message.pageContext.external_links,0);
p.messages[1].callback({status:'inconclusive'});
action = 'https://first.invalid/auth';
p.context.Date = { now: () => Date.now()+4000 };
p.mutate(); [...p.timers.values()][0].fn();
assert.equal(p.messages[2].message.pageContext.external_forms,0); // Same text, changed submission destination.
console.log('DOM evidence tests passed: no credential reads and structural-only changes trigger rescanning.');
