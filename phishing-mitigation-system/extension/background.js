const API_ENDPOINTS = [
  'http://localhost/backend/api/classify.php',
  'http://127.0.0.1/backend/api/classify.php',
  'http://localhost:8080/backend/api/classify.php',
  'http://127.0.0.1:8080/backend/api/classify.php',
  'http://localhost:8000/backend/api/classify.php',
  'http://127.0.0.1:8000/backend/api/classify.php',
  'http://backend.test/api/classify.php'
];

let primaryEndpoint = API_ENDPOINTS[0];
const MOCK_MODE = false;

const TRUSTED_PAGES = 'trusted_pages';

// Trust applies to origin and path, ignoring query strings and fragments.
function pageKey(url) {
  try {
    const u = new URL(url);
    return u.origin + u.pathname;
  } catch (e) {
    return null;
  }
}

async function getTrustedPages() {
  const res = await chrome.storage.local.get(TRUSTED_PAGES);
  return res[TRUSTED_PAGES] || {};
}

async function applyUserTrust(data, pageUrl) {
  // Confirmed phishing URLs cannot be overridden by local trust.
  if (data.status !== 'phishing' || data.source === 'known_url') return data;
  const key = pageKey(pageUrl);
  const trusted = key ? (await getTrustedPages())[key] : null;
  return trusted ? { ...data, status: 'user_trusted', model_status: 'phishing', trusted_at: trusted.at } : data;
}

async function finishScan(tabId, pageUrl, pageText, data, sendResponse, endpoint = primaryEndpoint) {
  const result = await applyUserTrust(data, pageUrl);
  updateBadge(tabId, result.status);
  saveScanRecord(tabId, {
    ...result,
    apiEndpoint: endpoint,
    url: pageUrl,
    textLength: pageText.length,
    scannedAt: Date.now(),
  });
  sendResponse(result);
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'SCAN_PAGE') {
    const tabId = sender.tab ? sender.tab.id : null;
    const pageUrl = message.pageUrl || (sender.tab ? sender.tab.url : '');
    const pageText = message.pageText || '';
    const formTargets = Array.isArray(message.formTargets) ? message.formTargets : [];

    if (MOCK_MODE) {
      const mock = { status: 'safe', label: 'legitimate', confidence: 0.12 };
      finishScan(tabId, pageUrl, pageText, mock, sendResponse);
      return true;
    }

    const scanEndpoint = primaryEndpoint;
    fetchVerdict(scanEndpoint, pageText, pageUrl, formTargets)
      .then((data) => finishScan(tabId, pageUrl, pageText, data, sendResponse, scanEndpoint))
      .catch(async (err) => {
        console.warn(`Primary endpoint [${primaryEndpoint}] failed. Trying fallbacks...`, err);
        for (const endpoint of API_ENDPOINTS) {
          if (endpoint === primaryEndpoint) continue;
          try {
            const data = await fetchVerdict(endpoint, pageText, pageUrl, formTargets);
            primaryEndpoint = endpoint;
            await finishScan(tabId, pageUrl, pageText, data, sendResponse, endpoint);
            return;
          } catch (e) {
          }
        }

        console.error('All backend classification endpoints unreachable.');
        updateBadge(tabId, 'error');
        sendResponse({ status: 'error', message: 'Backend unreachable' });
      });

    return true; // Keep the message channel open for the asynchronous response.
  }

  if (message.type === 'TRUST_PAGE') {
    const tabId = Number.isInteger(message.tabId) ? message.tabId : (sender.tab ? sender.tab.id : null);
    trustPage(tabId)
      .then(sendResponse)
      .catch((err) => {
        console.error('Could not trust page:', err);
        sendResponse({ status: 'error', message: err.message });
      });
    return true;
  }

  if (message.type === 'UNTRUST_PAGE') {
    untrustPage(message.tabId)
      .then(sendResponse)
      .catch((err) => {
        console.error('Could not stop trusting page:', err);
        sendResponse({ status: 'error', message: err.message });
      });
    return true;
  }

  if (message.type === 'RESCAN_ACTIVE_TAB') {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (!tabs || !tabs[0] || !tabs[0].id) {
        sendResponse({ status: 'error', message: 'No active tab found' });
        return;
      }
      const activeTab = tabs[0];
      chrome.tabs.sendMessage(activeTab.id, { type: 'TRIGGER_SCAN' }, (tabResponse) => {
        if (chrome.runtime.lastError) {
          sendResponse({ status: 'error', message: chrome.runtime.lastError.message });
          return;
        }
        sendResponse(tabResponse);
      });
    });
    return true;
  }

  return false;
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'loading' && changeInfo.url) {
    chrome.action.setBadgeText({ tabId, text: '...' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#3B82F6' });
  }

  if (changeInfo.status === 'complete' && tab.url && (tab.url.startsWith('http://') || tab.url.startsWith('https://') || tab.url.startsWith('file://'))) {
    chrome.tabs.sendMessage(tabId, { type: 'TRIGGER_SCAN' }, () => {
      if (chrome.runtime.lastError) {
      }
    });
  }
});

chrome.tabs.onActivated.addListener(async (activeInfo) => {
  const tabId = activeInfo.tabId;
  const storeKey = `scan_tab_${tabId}`;
  chrome.storage.session.get([storeKey], (res) => {
    const record = res[storeKey];
    if (record && record.status) {
      updateBadge(tabId, record.status);
    } else {
      chrome.action.setBadgeText({ tabId, text: '' });
    }
  });
});

async function fetchVerdict(endpoint, pageText, pageUrl, formTargets = []) {
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ page_text: pageText, page_url: pageUrl, form_targets: formTargets }),
  });

  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${res.statusText}`);
  }

  return await res.json();
}

async function trustPage(tabId) {
  if (!Number.isInteger(tabId)) throw new Error('No tab to trust');
  const storeKey = `scan_tab_${tabId}`;
  const record = (await chrome.storage.session.get(storeKey))[storeKey];
  const key = record ? pageKey(record.url) : null;
  if (!key || record.status !== 'phishing') throw new Error('This tab has no phishing warning to correct');
  if (record.source === 'known_url') throw new Error('Confirmed phishing links cannot be marked as safe');

  // Confirm storage before dismissing the warning so failed reports can be retried.
  const reported = await sendMistakeReport(tabId, record);
  if (!reported) throw new Error('Could not save your report. Check that the backend and MySQL are running, then try again.');
  const trusted = await getTrustedPages();
  trusted[key] = { url: record.url, at: Date.now() };
  await chrome.storage.local.set({ [TRUSTED_PAGES]: trusted });

  const updated = { ...record, status: 'user_trusted', model_status: 'phishing', trusted_at: trusted[key].at };
  saveScanRecord(tabId, updated);
  updateBadge(tabId, updated.status);
  chrome.tabs.sendMessage(tabId, { type: 'APPLY_TRUST' }, () => void chrome.runtime.lastError);

  return { status: 'trusted', reported };
}

async function untrustPage(tabId) {
  if (!Number.isInteger(tabId)) throw new Error('No tab given');
  const storeKey = `scan_tab_${tabId}`;
  const record = (await chrome.storage.session.get(storeKey))[storeKey];
  const key = record ? pageKey(record.url) : null;
  if (!key) throw new Error('No scanned page in this tab');

  const trusted = await getTrustedPages();
  delete trusted[key];
  await chrome.storage.local.set({ [TRUSTED_PAGES]: trusted });

  const scan = await new Promise((resolve) => {
    chrome.tabs.sendMessage(tabId, { type: 'FORCE_RESCAN' }, (response) => {
      resolve(chrome.runtime.lastError ? null : response);
    });
  });
  return { status: 'untrusted', scan };
}

async function sendMistakeReport(tabId, record) {
  const pageText = await new Promise((resolve) => {
    chrome.tabs.sendMessage(tabId, { type: 'GET_PAGE_TEXT' }, (response) => {
      resolve(chrome.runtime.lastError || !response ? '' : String(response.text || ''));
    });
  });
  // A scan's server survives service-worker restarts in session storage.
  // Older scan records have no endpoint, so allow discovery for those records.
  const endpoints = record.apiEndpoint
    ? [record.apiEndpoint]
    : [...new Set([primaryEndpoint, ...API_ENDPOINTS])];
  for (const endpoint of endpoints) {
    try {
      const res = await fetch(endpoint.replace(/classify\.php$/, 'report.php'), {
        method: 'POST',
        signal: AbortSignal.timeout(5000),
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          page_url: record.url,
          page_text: pageText.slice(0, 20000),
          model_label: record.label || 'phishing',
          model_confidence: Number(record.confidence) || 0,
        }),
      });
      if (!res.ok) {
        console.warn('Mistake report rejected:', endpoint, res.status);
        if (res.status === 404) continue;
        return false;
      }
      return (await res.json()).status === 'recorded';
    } catch (e) {
      console.warn('Mistake report not sent:', e);
    }
  }
  return false;
}

function updateBadge(tabId, status) {
  if (tabId === null || tabId === undefined) return;

  if (status === 'phishing') {
    chrome.action.setBadgeText({ tabId, text: 'WARN' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#DC2626' });
  } else if (status === 'user_trusted') {
    chrome.action.setBadgeText({ tabId, text: 'OK' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#16A34A' });
  } else if (status === 'safe') {
    chrome.action.setBadgeText({ tabId, text: 'SAFE' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#16A34A' });
  } else if (status === 'inconclusive') {
    chrome.action.setBadgeText({ tabId, text: 'INFO' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#6B7280' });
  } else if (status === 'error') {
    chrome.action.setBadgeText({ tabId, text: 'ERR' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#F59E0B' });
  } else {
    chrome.action.setBadgeText({ tabId, text: '' });
  }
}

function saveScanRecord(tabId, scanData) {
  const storeKey = tabId ? `scan_tab_${tabId}` : 'lastScan';
  chrome.storage.session.set({ [storeKey]: scanData, lastScan: scanData });
}
