// Adjust this to match your Laragon vhost or your PHP built-in server address.
const API_ENDPOINT = 'http://backend.test/api/classify.php';

// Set MOCK_MODE = true to build/test the extension UI before the real
// backend exists — lets both team members work in parallel from day 1.
const MOCK_MODE = false;

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type !== 'SCAN_PAGE') return;

  if (MOCK_MODE) {
    const mock = { status: 'safe', label: 'legitimate', confidence: 0.12 };
    chrome.storage.session.set({ lastScan: { ...mock, url: message.pageUrl, scannedAt: Date.now() } });
    sendResponse(mock);
    return true;
  }

  fetch(API_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ page_text: message.pageText, page_url: message.pageUrl }),
  })
    .then((res) => res.json())
    .then((data) => {
      chrome.storage.session.set({ lastScan: { ...data, url: message.pageUrl, scannedAt: Date.now() } });
      sendResponse(data);
    })
    .catch((err) => {
      console.error('Classification request failed:', err);
      sendResponse({ status: 'error' });
    });

  return true; // keep the message channel open for the async fetch
});
