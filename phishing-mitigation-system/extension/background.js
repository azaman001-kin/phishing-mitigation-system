const API_ENDPOINT = 'http://127.0.0.1:8088/api/classify.php';
const pending = new Map();
const scanKey = (tabId) => `scan:${tabId}`;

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

chrome.tabs.onRemoved.addListener((tabId) => {
  pending.delete(tabId);
  chrome.storage.session.remove(scanKey(tabId));
});
// No tabs.onUpdated clearing: client-side routers report 'loading' without a new
// document, which erased finished results. A new page's CHECK_URL supersedes the
// old request, and the popup only shows a result whose URL matches the tab.
