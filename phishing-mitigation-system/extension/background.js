/**
 * AI-Powered Real-Time Phishing Mitigation System
 * Background Service Worker (Manifest V3)
 *
 * Implements BackgroundWorker from Chapter 3 (Figure 3.2, 3.3).
 * Manages communication between ContentScript, Popup, and PHP backend.
 * Provides:
 * - Dynamic tab navigation listeners (tabs.onUpdated) to detect page enters & transitions
 * - Active tab switching sync (tabs.onActivated)
 * - Automatic badge state management (SAFE / WARN / INFO / scanning)
 * - Automatic backend fallback routing
 */

// Supports Laragon (http://localhost/backend), localhost:8000, localhost:8080, and backend.test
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

// Pages the user marked as safe, kept in this browser only: { pageKey: { url, at } }
const TRUSTED_PAGES = 'trusted_pages';

/** One trusted entry per page: scheme + host + path, ignoring ?query and #hash. */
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

/** A page the user trusted is shown as "Trusted by you"; the model's verdict is kept alongside. */
async function applyUserTrust(data, pageUrl) {
  // A confirmed phishing link (PhishTank/OpenPhish) always stays blocked.
  if (data.status !== 'phishing' || data.source === 'known_url') return data;
  const key = pageKey(pageUrl);
  const trusted = key ? (await getTrustedPages())[key] : null;
  return trusted ? { ...data, status: 'user_trusted', model_status: 'phishing', trusted_at: trusted.at } : data;
}

async function finishScan(tabId, pageUrl, pageText, data, sendResponse) {
  const result = await applyUserTrust(data, pageUrl);
  updateBadge(tabId, result.status);
  saveScanRecord(tabId, {
    ...result,
    url: pageUrl,
    textLength: pageText.length,
    scannedAt: Date.now(),
  });
  sendResponse(result);
}

// 1. Message listener from ContentScript & Popup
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

    fetchVerdict(primaryEndpoint, pageText, pageUrl, formTargets)
      .then((data) => finishScan(tabId, pageUrl, pageText, data, sendResponse))
      .catch(async (err) => {
        console.warn(`Primary endpoint [${primaryEndpoint}] failed. Trying fallbacks...`, err);
        for (const endpoint of API_ENDPOINTS) {
          if (endpoint === primaryEndpoint) continue;
          try {
            const data = await fetchVerdict(endpoint, pageText, pageUrl, formTargets);
            primaryEndpoint = endpoint; // remember working endpoint
            await finishScan(tabId, pageUrl, pageText, data, sendResponse);
            return;
          } catch (e) {
            // continue fallback loop
          }
        }

        console.error('All backend classification endpoints unreachable.');
        updateBadge(tabId, 'error');
        sendResponse({ status: 'error', message: 'Backend unreachable' });
      });

    return true; // Keep message channel open for async response
  }

  // "This page is safe": from the warning overlay (its own tab) or the popup (names the tab)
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

  // "Stop trusting this page" from the popup: forget the decision and scan again
  if (message.type === 'UNTRUST_PAGE') {
    untrustPage(message.tabId)
      .then(sendResponse)
      .catch((err) => {
        console.error('Could not stop trusting page:', err);
        sendResponse({ status: 'error', message: err.message });
      });
    return true;
  }

  // Popup requesting an immediate rescan of the active tab
  if (message.type === 'RESCAN_ACTIVE_TAB') {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (!tabs || !tabs[0] || !tabs[0].id) {
        sendResponse({ status: 'error', message: 'No active tab found' });
        return;
      }
      const activeTab = tabs[0];
      chrome.tabs.sendMessage(activeTab.id, { type: 'TRIGGER_SCAN' }, (tabResponse) => {
        if (chrome.runtime.lastError) {
          // If content script was not ready, try scripting injection or return error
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

// 2. Navigation Listener: detects when entering new pages, subpages, or hard reloads
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  // If navigating to a new URL, clear old badge and mark scanning
  if (changeInfo.status === 'loading' && changeInfo.url) {
    chrome.action.setBadgeText({ tabId, text: '...' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#3B82F6' });
  }

  // Once page completes loading, ensure fresh scan is triggered
  if (changeInfo.status === 'complete' && tab.url && (tab.url.startsWith('http://') || tab.url.startsWith('https://') || tab.url.startsWith('file://'))) {
    // Send trigger message to content script
    chrome.tabs.sendMessage(tabId, { type: 'TRIGGER_SCAN' }, () => {
      // Ignore error if content script handles scan on its own
      if (chrome.runtime.lastError) {
        // Content script might be initializing
      }
    });
  }
});

// 3. Tab Activated: sync toolbar badge to the newly focused tab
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

  // Remember the decision first, so it works even when the backend is offline.
  const trusted = await getTrustedPages();
  trusted[key] = { url: record.url, at: Date.now() };
  await chrome.storage.local.set({ [TRUSTED_PAGES]: trusted });

  const updated = { ...record, status: 'user_trusted', model_status: 'phishing', trusted_at: trusted[key].at };
  saveScanRecord(tabId, updated);
  updateBadge(tabId, updated.status);
  chrome.tabs.sendMessage(tabId, { type: 'APPLY_TRUST' }, () => void chrome.runtime.lastError);

  const reported = await sendMistakeReport(tabId, record);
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

/** Sends the page to api/report.php for the team to review. Returns true when stored. */
async function sendMistakeReport(tabId, record) {
  const pageText = await new Promise((resolve) => {
    chrome.tabs.sendMessage(tabId, { type: 'GET_PAGE_TEXT' }, (response) => {
      resolve(chrome.runtime.lastError || !response ? '' : String(response.text || ''));
    });
  });
  try {
    const res = await fetch(primaryEndpoint.replace(/classify\.php$/, 'report.php'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        page_url: record.url,
        page_text: pageText.slice(0, 20000),
        model_label: record.label || 'phishing',
        model_confidence: Number(record.confidence) || 0,
      }),
    });
    return res.ok && (await res.json()).status === 'recorded';
  } catch (e) {
    console.warn('Mistake report not sent:', e);
    return false;
  }
}

function updateBadge(tabId, status) {
  if (tabId === null || tabId === undefined) return;

  if (status === 'phishing') {
    chrome.action.setBadgeText({ tabId, text: 'WARN' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#DC2626' }); // Vivid Red
  } else if (status === 'user_trusted') {
    chrome.action.setBadgeText({ tabId, text: 'OK' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#16A34A' });
  } else if (status === 'safe') {
    chrome.action.setBadgeText({ tabId, text: 'SAFE' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#16A34A' }); // Crisp Green
  } else if (status === 'inconclusive') {
    chrome.action.setBadgeText({ tabId, text: 'INFO' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#6B7280' }); // Neutral Gray
  } else if (status === 'error') {
    chrome.action.setBadgeText({ tabId, text: 'ERR' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#F59E0B' }); // Amber warning
  } else {
    chrome.action.setBadgeText({ tabId, text: '' });
  }
}

function saveScanRecord(tabId, scanData) {
  const storeKey = tabId ? `scan_tab_${tabId}` : 'lastScan';
  chrome.storage.session.set({ [storeKey]: scanData, lastScan: scanData });
}
