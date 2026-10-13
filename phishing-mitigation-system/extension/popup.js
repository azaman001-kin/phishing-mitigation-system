(async () => {
  const el = document.getElementById('status');
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !Number.isInteger(tab.id)) { el.textContent = 'No active tab.'; return; }
  const key = `scan:${tab.id}`;
  const stored = await chrome.storage.session.get(key);
  const scan = stored[key];
  if (!scan || scan.url !== tab.url) { el.textContent = 'No completed scan for this page yet.'; return; }
  const descriptions = {
    checking_url: 'Checking reported phishing URLs…',
    pending: 'URL check complete — waiting for page content',
    analysing_content: 'Analysing page content…',
    phishing: scan.source === 'known_url' ? 'Reported phishing URL' : 'Signs of phishing detected',
    no_phishing_detected: 'No phishing detected',
    inconclusive: 'Inconclusive — insufficient or uncertain evidence',
    error: 'Scan unavailable — page has not been assessed',
  };
  const line = (text, className = 'meta') => {
    const item = document.createElement('div');
    item.className = className;
    item.textContent = text;
    el.appendChild(item);
  };
  el.replaceChildren();
  line(descriptions[scan.status] || 'Scan unavailable', scan.status === 'phishing' ? 'phishing' : scan.status === 'no_phishing_detected' ? 'safe' : 'neutral');
  if (scan.source === 'known_url' && scan.status === 'phishing') line(`Reported by: ${(scan.lookup?.providers || []).join(', ')}`);
  else if (typeof scan.phishing_score === 'number') line(`Page suspicion score: ${(scan.phishing_score * 100).toFixed(1)}%`);
  if (scan.status === 'no_phishing_detected') line('This does not guarantee the website is safe.');
  if (scan.lookup && !['matched', 'no_match'].includes(scan.lookup.status)) line('Known-URL check unavailable or outdated; content check only.');
  line(scan.url);
})().catch(() => { document.getElementById('status').textContent = 'Unable to read this tab’s scan.'; });
