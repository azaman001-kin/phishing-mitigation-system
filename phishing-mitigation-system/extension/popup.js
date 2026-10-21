const el = document.getElementById('status');

async function show() {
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
    phishing: scan.source === 'known_url' ? 'Reported phishing URL'
      : scan.source === 'user_decision' ? 'You reported this site as phishing' : 'Signs of phishing detected',
    no_phishing_detected: 'No phishing detected',
    inconclusive: 'Inconclusive — not sure either way',
    user_safe: 'You marked this site as safe',
    error: 'Scan unavailable — page has not been assessed',
  };
  const line = (text, className = 'meta', parent = el) => {
    const item = document.createElement('div');
    item.className = className;
    item.textContent = text;
    parent.appendChild(item);
    return item;
  };
  el.replaceChildren();
  const tone = scan.status === 'phishing' ? 'phishing' : ['no_phishing_detected', 'user_safe'].includes(scan.status) ? 'safe' : 'neutral';
  line(descriptions[scan.status] || 'Scan unavailable', tone);
  if (scan.source === 'known_url' && scan.status === 'phishing') line(`Reported by: ${(scan.lookup?.providers || []).join(', ')}`);
  else if (typeof scan.phishing_score === 'number' && !scan.thresholds) line(`Page suspicion score: ${(scan.phishing_score * 100).toFixed(1)}%`);
  if (scan.status === 'no_phishing_detected') line('This does not guarantee the website is safe.');
  if (scan.lookup && !['matched', 'no_match'].includes(scan.lookup.status)) line('Known-URL check unavailable or outdated; content check only.');
  line(scan.url);
  if (!['phishing', 'no_phishing_detected', 'inconclusive', 'user_safe'].includes(scan.status)) return;
  const why = document.createElement('div'); why.className = 'why';
  globalThis.phishingExplain.render(document, why, scan);
  el.appendChild(why);

  const box = document.createElement('div'); box.className = 'report';
  const outcome = document.createElement('div'); outcome.className = 'meta';
  const disable = (value) => { for (const b of box.querySelectorAll('button')) b.disabled = value; };
  if (scan.user_decision) {
    line('Your report is waiting for review. This browser remembers your decision for this site.', 'meta', box);
    const undo = document.createElement('button'); undo.textContent = 'Undo my decision';
    undo.addEventListener('click', () => {
      disable(true); outcome.textContent = 'Removing…';
      chrome.runtime.sendMessage({ type: 'UNDO_DECISION', tabId: tab.id }, (response) => {
        const done = !chrome.runtime.lastError && response?.status === 'undone';
        outcome.textContent = done ? 'Decision removed. The page is being scanned again.' : 'Could not remove the decision.';
        if (!done) disable(false);
      });
    });
    box.append(undo, outcome);
    el.appendChild(box);
    return;
  }
  line('Wrong result? Reporting saves this page’s address, visible text and page-structure counts to your backend for review, and this browser remembers your decision for this site.', 'meta', box);
  const choices = scan.status === 'phishing' ? [['legitimate', 'This site is actually safe']]
    : scan.status === 'no_phishing_detected' ? [['phishing', 'This site is actually phishing']]
      : [['legitimate', 'Actually safe'], ['phishing', 'Actually phishing']];
  for (const [correction, label] of choices) {
    const button = document.createElement('button'); button.textContent = label;
    button.addEventListener('click', () => {
      disable(true); outcome.textContent = 'Sending…';
      chrome.runtime.sendMessage({ type: 'REPORT_MISTAKE', tabId: tab.id, correction }, (response) => {
        if (chrome.runtime.lastError || response?.status !== 'recorded') {
          outcome.textContent = 'Could not save the report. Is the backend running?';
          disable(false);
          return;
        }
        show().catch(fail); // Redraw with the remembered decision.
      });
    });
    box.appendChild(button);
  }
  box.appendChild(outcome);
  el.appendChild(box);
}

function fail() { el.textContent = 'Unable to read this tab’s scan.'; }
show().catch(fail);
