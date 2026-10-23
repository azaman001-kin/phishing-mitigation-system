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

// 1. Message listener from ContentScript & Popup
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'SCAN_PAGE') {
    const tabId = sender.tab ? sender.tab.id : null;
    const pageUrl = message.pageUrl || (sender.tab ? sender.tab.url : '');
    const pageText = message.pageText || '';

    if (MOCK_MODE) {
      const mock = { status: 'safe', label: 'legitimate', confidence: 0.12 };
      updateBadge(tabId, mock.status);
      saveScanRecord(tabId, { ...mock, url: pageUrl, textLength: pageText.length, scannedAt: Date.now() });
      sendResponse(mock);
      return true;
    }

    fetchVerdict(primaryEndpoint, pageText, pageUrl)
      .then((data) => {
        updateBadge(tabId, data.status);
        saveScanRecord(tabId, {
          ...data,
          url: pageUrl,
          textLength: pageText.length,
          scannedAt: Date.now(),
        });
        sendResponse(data);
      })
      .catch(async (err) => {
        console.warn(`Primary endpoint [${primaryEndpoint}] failed. Trying fallbacks...`, err);
        let success = false;
        for (const endpoint of API_ENDPOINTS) {
          if (endpoint === primaryEndpoint) continue;
          try {
            const data = await fetchVerdict(endpoint, pageText, pageUrl);
            primaryEndpoint = endpoint; // remember working endpoint
            updateBadge(tabId, data.status);
            saveScanRecord(tabId, {
              ...data,
              url: pageUrl,
              textLength: pageText.length,
              scannedAt: Date.now(),
            });
            sendResponse(data);
            success = true;
            break;
          } catch (e) {
            // continue fallback loop
          }
        }

        if (!success) {
          console.error('All backend classification endpoints unreachable.');
          updateBadge(tabId, 'error');
          sendResponse({ status: 'error', message: 'Backend unreachable' });
        }
      });

    return true; // Keep message channel open for async response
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

async function fetchVerdict(endpoint, pageText, pageUrl) {
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ page_text: pageText, page_url: pageUrl }),
  });

  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${res.statusText}`);
  }

  return await res.json();
}

function updateBadge(tabId, status) {
  if (tabId === null || tabId === undefined) return;

  if (status === 'phishing') {
    chrome.action.setBadgeText({ tabId, text: 'WARN' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#DC2626' }); // Vivid Red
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
