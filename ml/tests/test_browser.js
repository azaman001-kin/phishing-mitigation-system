// Actual Chrome/Chromium MV3 test. Uses only temporary profiles and localhost pages.
// Requires Node 22+, Google Chrome or Chromium, and PHP 8.1+; no npm dependencies.
// Works on Linux, macOS and Windows; see runtime.js for PHISHING_PHP / PHISHING_TEST_BROWSER.
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const assert = require('node:assert/strict');
const { phpCommand, browserPath, launchBrowser } = require('./runtime');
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
      } else if (req.url === '/wallet') {
        res.end('<!doctype html><html><body><h1>MetaMask Wallet Security Alert</h1><p>Your wallet has been temporarily locked due to suspicious activity. Verify your account now by entering your secret recovery phrase and wallet password.</p><form action="http://collect.localhost:1/submit"><input name="phrase"><input type="password"><input type="hidden" value="x"><button>Verify and unlock wallet</button></form></body></html>');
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
    const [php, ...phpFlags] = phpCommand();
    const api = spawn(php, [...phpFlags, '-S', `127.0.0.1:${apiPort}`, '-t', path.join(root, 'phishing-mitigation-system/backend')], {
      env: { ...process.env, PHISHING_LOOKUP_DIR: lookup, PHISHING_FEEDBACK_PATH: path.join(tmp, 'feedback', 'reports.jsonl'),
        ...(process.env.PHISHING_TEST_MODEL ? { PHISHING_MODEL_PATH: process.env.PHISHING_TEST_MODEL } : {}) }, stdio: ['ignore', 'ignore', 'pipe'],
    });
    children.push(api); api.stderr.on('data', () => {});
    await until(async () => { try { await fetch(`http://127.0.0.1:${apiPort}/api/classify.php`); return true; } catch { return false; } }, 'PHP server');
    const extension = path.join(tmp, 'extension');
    await fs.cp(path.join(root, 'phishing-mitigation-system/extension'), extension, { recursive: true });
    const worker = await fs.readFile(path.join(extension, 'background.js'), 'utf8');
    await fs.writeFile(path.join(extension, 'background.js'), worker.replace('http://127.0.0.1:8088/api/classify.php', `http://127.0.0.1:${apiPort}/api/classify.php`) + '\nchrome.runtime.onMessage.addListener(message => { if (message.type === "SCAN_PAGE") chrome.storage.session.set({ browser_test_context: message.pageContext }); });');
    cdp = launchBrowser(path.join(tmp, 'profile'));
    children.push(cdp.child);
    const extensionId = await cdp.loadExtension(extension);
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
      return targetInfos.find(t => t.type === 'service_worker' && t.url === `chrome-extension://${extensionId}/background.js`);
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
    await inLeaveTab("document.getElementById('pw-why').click()");
    assert.match(await inLeaveTab("document.getElementById('pw-details').innerText"), /browser-test-provider/);
    await inLeaveTab("document.getElementById('pw-report').click(); document.getElementById('pw-report-send').click()");
    await until(() => inLeaveTab("/saved for review/.test(document.getElementById('pw-report-box').innerText)"), 'report confirmation');
    const reports = (await fs.readFile(path.join(tmp, 'feedback', 'reports.jsonl'), 'utf8')).trim().split('\n').map(JSON.parse);
    assert.equal(reports.length, 1);
    assert.equal(reports[0].page_url, known);
    assert.equal(reports[0].correction, 'legitimate');
    assert.equal(reports[0].verdict.source, 'known_url');
    await inLeaveTab("document.getElementById('pw-leave').click()");
    await until(async () => !(await cdp.call('Target.getTargets')).targetInfos.some(t => t.targetId === leaveTarget), 'leave closes the tab');
    const { targetId: walletTarget } = await cdp.call('Target.createTarget', { url: 'about:blank' });
    const { sessionId: walletSession } = await cdp.call('Target.attachToTarget', { targetId: walletTarget, flatten: true });
    const inWallet = async expression => (await cdp.call('Runtime.evaluate', { expression, returnByValue: true }, walletSession)).result.value;
    // A separate site: the earlier report remembered a decision for the base origin.
    const wallet = `http://wallet.localhost:${server.address().port}/wallet`;
    await cdp.call('Page.navigate', { url: wallet }, walletSession);
    await until(() => inWallet("!!document.getElementById('pw-report')"), 'content-model warning on phishing-like page');
    await inWallet("document.getElementById('pw-report').click(); document.getElementById('pw-report-send').click()");
    await until(async () => !(await inWallet("!!document.getElementById('phishing-warning-overlay')")), '"actually safe" removes the warning');
    await cdp.call('Page.reload', {}, walletSession);
    const remembered = await until(async () => {
      const result = await cdp.call('Runtime.evaluate', {
        expression: `(async () => Object.values(await chrome.storage.session.get(null)).find(s => s.url === ${JSON.stringify(wallet)} && s.status === 'user_safe'))()`,
        returnByValue: true, awaitPromise: true,
      }, workerSession);
      return result.result.value;
    }, 'remembered decision after reload');
    assert.equal(remembered.model.status, 'phishing'); // The model's own verdict is still recorded.
    assert.equal(await inWallet("!!document.getElementById('phishing-warning-overlay')"), false);
    console.log(`${path.basename(browserPath())} checks passed: MV3 warning before page load; unknown URL fallback; count-only DOM evidence; same-text form-action rescanning; why panel; mistake report saved; leave closes the tab; remembered "safe" decision survives reload.`);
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
