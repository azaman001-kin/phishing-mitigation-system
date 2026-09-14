chrome.storage.session.get('lastScan', ({ lastScan }) => {
  const el = document.getElementById('status');

  if (!lastScan) {
    el.textContent = 'No scan data yet for this tab.';
    return;
  }

  const isPhishing = lastScan.status === 'phishing';
  const confidencePct = ((lastScan.confidence || 0) * 100).toFixed(1);

  el.innerHTML = [
    '<div class="' + (isPhishing ? 'phishing' : 'safe') + '">',
    isPhishing ? 'Phishing detected' : 'No phishing indicators found',
    '</div>',
    '<div class="meta">Confidence: ' + confidencePct + '%</div>',
    '<div class="meta">' + (lastScan.url || '') + '</div>',
  ].join('');
});
