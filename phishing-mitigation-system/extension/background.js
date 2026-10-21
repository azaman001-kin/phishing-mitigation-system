const API_ENDPOINT = 'http://127.0.0.1:8088/api/classify.php';
const REPORT_ENDPOINT = API_ENDPOINT.replace(/classify\.php$/, 'report.php');
const pending = new Map();
const scanKey = (tabId) => `scan:${tabId}`;
const DECISIONS = 'decisions';
const originOf = (url) => { try { return new URL(url).origin; } catch { return null; } };
const decisions = async () => (await chrome.storage.local.get(DECISIONS))[DECISIONS] || {};

// A personal decision changes what this browser shows; the model's own verdict is kept beside it.
function applyDecision(data, decision) {
  if (!decision || !['phishing', 'no_phishing_detected', 'inconclusive'].includes(data.status)) return data;
  if (data.source === 'known_url') return { ...data, user_decision: decision }; // A reported-phishing listing always wins.
  const model = { status: data.status, phishing_score: data.phishing_score ?? null };
  return decision.decision === 'phishing'
    ? { ...data, status: 'phishing', source: 'user_decision', user_decision: decision, model }
    : { ...data, status: 'user_safe', user_decision: decision, model };
}

function withoutDecision(scan) {
  if (!scan?.user_decision) return scan;
  const { user_decision: _, model, ...rest } = scan;
  return model ? { ...rest, status: model.status, source: 'content_model' } : rest;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!['CHECK_URL', 'SCAN_PAGE'].includes(message.type) || !sender.tab || !Number.isInteger(sender.tab.id)) return;
  const tabId = sender.tab.id;
  const request = {};
  pending.set(tabId, request);
  const url = message.pageUrl;
  const urlOnly = message.type === 'CHECK_URL';
  (async () => {
    await chrome.storage.session.set({ [scanKey(tabId)]: {
      status: urlOnly ? 'checking_url' : 'analysing_content', url, scannedAt: Date.now(),
    } });
    if (pending.get(tabId) !== request) { sendResponse({ status: 'superseded' }); return; }
    let data;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(API_ENDPOINT, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(urlOnly ? { mode: 'url', page_url: url } : { mode: 'content', page_text: message.pageText, page_url: url, page_context: message.pageContext }),
        signal: controller.signal,
      });
      if (!response.ok) throw new Error(`Backend returned ${response.status}`);
      data = await response.json();
      if (!(urlOnly ? ['phishing', 'pending'] : ['phishing', 'no_phishing_detected', 'inconclusive']).includes(data.status)) throw new Error('Invalid scan response');
    } catch (error) {
      data = { status: 'error', reason: 'scan_unavailable' };
      console.error('Classification request failed:', error);
    } finally {
      clearTimeout(timeout);
    }
    if (pending.get(tabId) !== request) {
      sendResponse({ status: 'superseded' });
      return;
    }
    data = applyDecision(data, (await decisions())[originOf(url)]);
    const scan = { ...data, url, scannedAt: Date.now() };
    await chrome.storage.session.set({ [scanKey(tabId)]: scan });
    sendResponse(data);
  })().catch((error) => { console.error(error); sendResponse({ status: 'error' }); });
  return true;
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type !== 'LEAVE_PAGE' || !sender.tab || !Number.isInteger(sender.tab.id)) return;
  // Close the warned tab; open a new tab first if it is the window's last one.
  (async () => {
    const tabs = await chrome.tabs.query({ windowId: sender.tab.windowId });
    if (tabs.length === 1) await chrome.tabs.create({ windowId: sender.tab.windowId });
    await chrome.tabs.remove(sender.tab.id);
  })().catch((error) => { console.error('Closing the tab failed:', error); sendResponse({ closed: false }); });
  return true;
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type !== 'REPORT_MISTAKE' || !['legitimate', 'phishing'].includes(message.correction)) return;
  // The overlay reports from its own tab; the popup names the tab it is showing.
  const tabId = sender.tab ? sender.tab.id : message.tabId;
  if (!Number.isInteger(tabId)) return;
  (async () => {
    const scan = withoutDecision((await chrome.storage.session.get(scanKey(tabId)))[scanKey(tabId)]);
    if (!scan || !['phishing', 'no_phishing_detected', 'inconclusive'].includes(scan.status)) throw new Error('No finished scan to report');
    const evidence = await chrome.tabs.sendMessage(tabId, { type: 'GET_PAGE_EVIDENCE' });
    if (!evidence || evidence.pageUrl !== scan.url) throw new Error('The page changed since it was scanned');
    const response = await fetch(REPORT_ENDPOINT, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        page_url: scan.url, correction: message.correction, note: message.note || '',
        verdict: { status: scan.status, source: scan.source, phishing_score: scan.phishing_score ?? null, algorithm: scan.algorithm ?? null },
        page_text: evidence.pageText || '', page_context: evidence.pageContext ?? null,
      }),
    });
    if (!response.ok) throw new Error(`Backend returned ${response.status}`);
    const result = await response.json();
    if (result.status === 'recorded') {
      // Remember the decision for this site in this browser only; the model and other users are unaffected.
      const decision = { decision: message.correction === 'legitimate' ? 'safe' : 'phishing', at: Date.now(), report_id: result.id };
      const all = await decisions();
      all[originOf(scan.url)] = decision;
      await chrome.storage.local.set({ [DECISIONS]: all });
      const updated = applyDecision(scan, decision);
      await chrome.storage.session.set({ [scanKey(tabId)]: updated });
      chrome.tabs.sendMessage(tabId, { type: 'APPLY_DECISION', result: updated }).catch(() => {});
      result.applied = updated.status;
    }
    sendResponse(result);
  })().catch((error) => { console.error('Report failed:', error); sendResponse({ status: 'error' }); });
  return true;
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type !== 'UNDO_DECISION' || !Number.isInteger(message.tabId)) return;
  (async () => {
    const scan = (await chrome.storage.session.get(scanKey(message.tabId)))[scanKey(message.tabId)];
    const origin = scan && originOf(scan.url);
    if (!origin) throw new Error('No scanned page in this tab');
    const all = await decisions();
    delete all[origin];
    await chrome.storage.local.set({ [DECISIONS]: all });
    await chrome.tabs.reload(message.tabId);
    sendResponse({ status: 'undone' });
  })().catch((error) => { console.error('Undo failed:', error); sendResponse({ status: 'error' }); });
  return true;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  pending.delete(tabId);
  chrome.storage.session.remove(scanKey(tabId));
});
// No tabs.onUpdated clearing: client-side routers report 'loading' without a new
// document, which erased finished results. A new page's CHECK_URL supersedes the
// old request, and the popup only shows a result whose URL matches the tab.
