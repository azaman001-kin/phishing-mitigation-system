(() => {
  let lastText = null;
  let lastContext = null;
  let lastUrl = null;
  let lastSent = 0;
  let sequence = 0;
  let timer;
  let dismissedUrl = null;
  let urlResult = null;
  let pageReady = document.readyState !== 'loading';
  let pendingWarning = null;
  let retryDelay = 3000;

  function checkUrl() {
    clearTimeout(timer);
    timer = undefined;
    const pageUrl = location.href;
    if (!/^https?:\/\//i.test(pageUrl)) return;
    document.getElementById('phishing-warning-overlay')?.remove();
    dismissedUrl = null; pendingWarning = null;
    lastUrl = pageUrl; lastText = null; lastContext = null; lastSent = 0; urlResult = null; retryDelay = 3000;
    const requestId = ++sequence;
    // Runs at document_start: no DOM text, model, or page-load wait is needed.
    chrome.runtime.sendMessage({ type: 'CHECK_URL', pageUrl }, (response) => {
      if (requestId !== sequence || location.href !== pageUrl) return;
      urlResult = chrome.runtime.lastError ? { status: 'error' } : response;
      if (urlResult?.status === 'superseded') return;
      if (urlResult?.status === 'phishing') {
        pendingWarning = { result: urlResult, url: pageUrl };
        renderPendingWarning();
      } else if (pageReady) scan();
    });
  }

  function renderPendingWarning() {
    if (pendingWarning && document.documentElement && dismissedUrl !== pendingWarning.url) {
      displayWarning(pendingWarning.result, pendingWarning.url);
    }
  }

  function scan() {
    clearTimeout(timer);
    timer = undefined;
    if (location.href !== lastUrl) { checkUrl(); return; }
    if (!pageReady || !document.body || !urlResult || urlResult.status === 'phishing') return;
    const remaining = 3000 - (Date.now() - lastSent);
    if (remaining > 0) { timer = setTimeout(scan, remaining); return; }
    const pageText = document.body ? document.body.innerText.slice(0, 150000) : '';
    const pageUrl = location.href;
    const pageContext = collectPageContext();
    const contextKey = JSON.stringify(pageContext);
    if (pageText === lastText && pageUrl === lastUrl && contextKey === lastContext) return;
    lastText = pageText; lastContext = contextKey; lastUrl = pageUrl; lastSent = Date.now();
    const requestId = ++sequence;
    chrome.runtime.sendMessage({ type: 'SCAN_PAGE', pageText, pageUrl, pageContext }, (response) => {
      if (requestId !== sequence || location.href !== pageUrl) return;
      if (chrome.runtime.lastError || !response || response.status === 'error') {
        lastText = null;
        clearTimeout(timer);
        timer = setTimeout(scan, retryDelay);
        retryDelay = Math.min(retryDelay * 2, 60000);
        return;
      }
      retryDelay = 3000;
      if (response.status === 'phishing' && dismissedUrl !== pageUrl) {
        pendingWarning = { result: response, url: pageUrl };
        renderPendingWarning();
      }
    });
  }
  function collectPageContext() {
    const c = { version: 1, forms: 0, passwords: 0, inputs: 0, hidden_inputs: 0, links: 0,
      iframes: 0, scripts: 0, external_forms: 0, insecure_forms: 0, empty_forms: 0, external_links: 0 };
    // Query tag names only; never inspect values, names, or submitted credentials.
    const nodes = document.querySelectorAll('form,input,a[href],iframe,script');
    for (const node of nodes) {
      if (node.closest('#phishing-warning-overlay')) continue;
      switch (node.tagName.toLowerCase()) {
        case 'form': {
          c.forms++;
          const action = node.getAttribute('action') || '';
          c.empty_forms += !action.trim();
          try {
            const dest = new URL(action ? node.action : location.href);
            c.external_forms += dest.origin !== location.origin;
            c.insecure_forms += dest.protocol === 'http:';
          } catch {}
          break;
        }
        case 'input': c.inputs++; c.passwords += node.type === 'password'; c.hidden_inputs += node.type === 'hidden'; break;
        case 'a': {
          c.links++;
          try { c.external_links += new URL(node.href).origin !== location.origin; } catch {}
          break;
        }
        case 'iframe': c.iframes++; break;
        case 'script': c.scripts++; break;
      }
    }
    // Oversized structures cannot be represented faithfully in the bounded contract.
    return Object.values(c).some(v => v > 10000) ? null : c;
  }
  function displayWarning(result, url) {
    if (document.getElementById('phishing-warning-overlay')) return;
    const overlay = document.createElement('div');
    overlay.id = 'phishing-warning-overlay';
    const box = document.createElement('div'); box.className = 'pw-box';
    const heading = document.createElement('h1'); heading.textContent = 'Phishing Warning';
    const message = document.createElement('p');
    message.textContent = result.source === 'known_url'
      ? `This URL was reported as phishing by ${(result.lookup?.providers || []).join(', ')}.`
      : 'This page has signs of phishing. Avoid entering your password or payment details.';
    const address = document.createElement('p'); address.className = 'pw-url'; address.textContent = url;
    const leave = document.createElement('button'); leave.id = 'pw-leave'; leave.textContent = 'Leave this page';
    // Pages cannot close their own tab, so the service worker closes it; blank the page if that fails.
    const blank = () => location.replace('about:blank');
    leave.addEventListener('click', () => {
      try {
        chrome.runtime.sendMessage({ type: 'LEAVE_PAGE' }, (response) => {
          if (chrome.runtime.lastError || response?.closed === false) blank();
        });
      } catch { blank(); }
    });
    const proceed = document.createElement('button'); proceed.id = 'pw-proceed'; proceed.textContent = 'Proceed anyway';
    proceed.addEventListener('click', () => { dismissedUrl = url; overlay.remove(); });
    box.append(heading, message, address, leave, proceed); overlay.append(box);
    document.documentElement.appendChild(overlay);
  }
  new MutationObserver(() => {
    renderPendingWarning();
    // Keep the first scheduled scan: continuous updates must not postpone it
    // forever. scan() still enforces the three-second request interval.
    if (pageReady && urlResult?.status !== 'phishing' && timer === undefined) timer = setTimeout(scan, 750);
  }).observe(document, { childList: true, subtree: true, characterData: true,
    attributes: true, attributeFilter: ['class', 'style', 'hidden', 'aria-hidden', 'action', 'type', 'href', 'src'] });
  document.addEventListener('DOMContentLoaded', () => { pageReady = true; renderPendingWarning(); scan(); }, { once: true });
  // Captures URL changes from client-side navigation without patching page code.
  setInterval(() => { if (location.href !== lastUrl) checkUrl(); }, 1500);
  checkUrl();
})();
