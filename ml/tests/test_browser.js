// Actual Chromium MV3 test. Uses only temporary profiles and localhost pages.
// Requires Node 22+, Chromium, and the local PHP runtime; no npm dependencies.
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const assert = require('node:assert/strict');
const root = path.resolve(__dirname, '../..');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

async function until(check, description, timeout = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    const value = await check(); if (value) return value;
    await delay(100);
  }
  throw new Error(`Timed out: ${description}`);
}

async function freePort() {
  const server = net.createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  return port;
}

async function connect(url) {
  const ws = new WebSocket(url);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  let id = 0;
  const waiting = new Map();
  ws.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (message.id && waiting.has(message.id)) {
      const { resolve, reject } = waiting.get(message.id); waiting.delete(message.id);
      if (message.error) reject(new Error(message.error.message)); else resolve(message.result);
    }
  };
  return {
    call(method, params = {}, sessionId) {
      return new Promise((resolve, reject) => {
        const next = ++id; waiting.set(next, { resolve, reject });
        ws.send(JSON.stringify({ id: next, method, params, ...(sessionId ? { sessionId } : {}) }));
      });
    }, close() { ws.close(); },
  };
}

(async () => {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'phishing-browser-'));
  const children = [];
  let cdp, server;
  try {
    let releaseBody = null;
    server = http.createServer((req, res) => {
      if (req.url === '/reported') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.write('<!doctype html><html><head><title>Controlled reported URL</title></head>');
        // Keep DOMContentLoaded pending until the early warning is observed.
        releaseBody = () => { if (!res.destroyed) res.end('<body>Page content arrives later</body></html>'); };
      } else res.end('<!doctype html><html><body>Welcome to our online store. Browse products and compare prices.<form action="http://127.0.0.1:1/auth"><input type="password" value="BROWSER_TEST_SECRET"><input type="hidden" value="HIDDEN_SECRET"></form></body></html>');
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${server.address().port}`;
    const known = `${base}/reported`;
    const apiPort = await freePort();
    const lookup = path.join(tmp, 'lookup'); await fs.mkdir(lookup);
    const hash = crypto.createHash('sha256').update(known).digest('hex');
    const shards = {};
    for (let i = 0; i < 256; i++) {
      const shard = i.toString(16).padStart(2, '0');
      const value = JSON.stringify(shard === hash.slice(0, 2) ? { [hash]: { url_key: known, sources: ['browser-test-provider'] } } : {});
      await fs.writeFile(path.join(lookup, `${shard}.json`), value);
      shards[shard] = crypto.createHash('sha256').update(value).digest('hex');
    }
    await fs.writeFile(path.join(lookup, 'metadata.json'), JSON.stringify({ snapshot_at: new Date().toISOString(), shards }));
    const api = spawn(path.join(root, 'ml/.runtime/php-8.4.26/sapi/cli/php'), ['-S', `127.0.0.1:${apiPort}`, '-t', path.join(root, 'phishing-mitigation-system/backend')], {
      env: { ...process.env, PHISHING_LOOKUP_DIR: lookup,
        ...(process.env.PHISHING_TEST_MODEL ? { PHISHING_MODEL_PATH: process.env.PHISHING_TEST_MODEL } : {}) }, stdio: ['ignore', 'ignore', 'pipe'],
    });
    children.push(api); api.stderr.on('data', () => {});
    await until(async () => { try { await fetch(`http://127.0.0.1:${apiPort}/api/classify.php`); return true; } catch { return false; } }, 'PHP server');
    const extension = path.join(tmp, 'extension');
    await fs.cp(path.join(root, 'phishing-mitigation-system/extension'), extension, { recursive: true });
    const worker = await fs.readFile(path.join(extension, 'background.js'), 'utf8');
    await fs.writeFile(path.join(extension, 'background.js'), worker.replace('http://127.0.0.1:8088/api/classify.php', `http://127.0.0.1:${apiPort}/api/classify.php`) + '\nchrome.runtime.onMessage.addListener(message => { if (message.type === "SCAN_PAGE") chrome.storage.session.set({ browser_test_context: message.pageContext }); });');
    const profile = path.join(tmp, 'profile');
    const chromium = spawn('/usr/bin/chromium', ['--headless=new', '--no-first-run', '--no-default-browser-check', '--remote-debugging-port=0', `--user-data-dir=${profile}`, `--disable-extensions-except=${extension}`, `--load-extension=${extension}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
    children.push(chromium); let browserLog = '';
    chromium.stderr.on('data', chunk => { browserLog = (browserLog + chunk.toString()).slice(-8000); });
    const active = await until(async () => { try { return await fs.readFile(path.join(profile, 'DevToolsActivePort'), 'utf8'); } catch { if (chromium.exitCode !== null) throw new Error(browserLog); return false; } }, 'Chromium debugging port');
    const [port, endpoint] = active.trim().split('\n');
    cdp = await connect(`ws://127.0.0.1:${port}${endpoint}`);
    const { targetId } = await cdp.call('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.call('Target.attachToTarget', { targetId, flatten: true });
    await cdp.call('Runtime.enable', {}, sessionId);
    const evaluate = async expression => {
      const result = await cdp.call('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, sessionId);
      if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
      return result.result.value;
    };
    await cdp.call('Page.navigate', { url: known }, sessionId);
    await until(() => evaluate("!!document.getElementById('phishing-warning-overlay')"), 'known URL overlay before page load');
    assert.equal(await evaluate('document.readyState'), 'loading');
    assert.match(await evaluate("document.getElementById('phishing-warning-overlay').innerText"), /browser-test-provider/);
    assert.ok(releaseBody); releaseBody();
    await until(() => evaluate("document.readyState !== 'loading'"), 'delayed page ready');
    await cdp.call('Page.navigate', { url: `${base}/unknown` }, sessionId);
    const background = await until(async () => {
      const { targetInfos } = await cdp.call('Target.getTargets');
      return targetInfos.find(t => t.type === 'service_worker' && t.url.endsWith('/background.js'));
    }, 'extension worker');
    const { sessionId: workerSession } = await cdp.call('Target.attachToTarget', { targetId: background.targetId, flatten: true });
    const scan = await until(async () => {
      const result = await cdp.call('Runtime.evaluate', {
        expression: `(async () => { const all = await chrome.storage.session.get(null); return Object.values(all).find(s => s.url === ${JSON.stringify(`${base}/unknown`)} && s.source === 'content_model'); })()`,
        returnByValue: true, awaitPromise: true,
      }, workerSession);
      return result.result.value;
    }, 'content model result after URL miss');
    assert.ok(['phishing', 'no_phishing_detected', 'inconclusive'].includes(scan.status));
    const context = async () => (await cdp.call('Runtime.evaluate', {
      expression: '(async () => (await chrome.storage.session.get("browser_test_context")).browser_test_context)()',
      returnByValue: true, awaitPromise: true,
    }, workerSession)).result.value;
    const initial = await until(context, 'collected page structure');
    assert.equal(initial.forms, 1); assert.equal(initial.passwords, 1);
    assert.equal(initial.hidden_inputs, 1); assert.equal(initial.external_forms, 1);
    assert.equal(JSON.stringify(initial).includes('SECRET'), false);
    await evaluate('document.querySelector("form").action = location.href');
    await until(async () => (await context())?.external_forms === 0, 'structural-only rescan');
    const { targetId: leaveTarget } = await cdp.call('Target.createTarget', { url: 'about:blank' });
    const { sessionId: leaveSession } = await cdp.call('Target.attachToTarget', { targetId: leaveTarget, flatten: true });
    const inLeaveTab = async expression => (await cdp.call('Runtime.evaluate', { expression, returnByValue: true }, leaveSession)).result.value;
    await cdp.call('Page.navigate', { url: known }, leaveSession);
    await until(() => inLeaveTab("!!document.getElementById('pw-leave')"), 'leave button on warning');
    await inLeaveTab("document.getElementById('pw-leave').click()");
    await until(async () => !(await cdp.call('Target.getTargets')).targetInfos.some(t => t.targetId === leaveTarget), 'leave closes the tab');
    console.log('Chromium checks passed: MV3 warning before page load; unknown URL fallback; count-only DOM evidence; same-text form-action rescanning; leave closes the tab.');
  } finally {
    cdp?.close();
    for (const child of children) {
      if (child.exitCode === null) {
        const stopped = new Promise(resolve => child.once('exit', resolve)); child.kill();
        await Promise.race([stopped, delay(5000)]);
        if (child.exitCode === null) child.kill('SIGKILL');
      }
    }
    if (server) { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
    await fs.rm(tmp, { recursive: true, force: true });
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
