/**
 * Phishing Mitigation Shield
 * Extension Popup Logic — True-Black Stealth Console
 *
 * Implements real-time analysis sync with active tab and on-demand rescan.
 */

const ICONS = {
  safe: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#30d158" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
    <path d="M9 12l2 2 4-4"/>
  </svg>`,
  phishing: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#ff453a" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
    <line x1="12" y1="9" x2="12" y2="13"/>
    <line x1="12" y1="17" x2="12.01" y2="17"/>
  </svg>`,
  inconclusive: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#888888" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
    <circle cx="12" cy="12" r="10"/>
    <line x1="12" y1="16" x2="12" y2="12"/>
    <line x1="12" y1="8" x2="12.01" y2="8"/>
  </svg>`,
  scanning: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38l5.67-5.67"/>
  </svg>`,
  idle: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#888888" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
    <circle cx="12" cy="12" r="3"/>
  </svg>`,
};

document.addEventListener('DOMContentLoaded', async () => {
  const statusCard = document.getElementById('statusCard');
  const statusIcon = document.getElementById('statusIcon');
  const statusHeading = document.getElementById('statusHeading');
  const statusDescription = document.getElementById('statusDescription');
  const liveDot = document.getElementById('liveDot');

  const confidenceMeter = document.getElementById('confidenceMeter');
  const confidenceBar = document.getElementById('confidenceBar');
  const confidencePctLabel = document.getElementById('confidencePctLabel');

  const detailsSection = document.getElementById('detailsSection');
  const detailClass = document.getElementById('detailClass');
  const detailConfidence = document.getElementById('detailConfidence');
  const detailLength = document.getElementById('detailLength');
  const detailUrl = document.getElementById('detailUrl');
  const rescanBtn = document.getElementById('rescanBtn');
  const trustActions = document.getElementById('trustActions');
  const trustBtn = document.getElementById('trustBtn');
  const trustNote = document.getElementById('trustNote');

  let activeTab = null;

  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tabs && tabs[0]) {
      activeTab = tabs[0];
    }
  } catch (e) {
    console.warn('Could not query active tab:', e);
  }

  // Which correction the popup offers for the shown verdict: 'trust', 'untrust' or none
  let trustAction = null;

  function renderTrustActions(record) {
    trustAction = null;
    if (record && record.status === 'phishing' && record.source !== 'known_url') {
      trustAction = 'trust';
      trustBtn.textContent = 'Mark this page as safe';
      trustNote.textContent = 'Only if you are sure. It will not be blocked again in this browser, and its text is sent to the project team for review.';
    } else if (record && record.status === 'user_trusted') {
      trustAction = 'untrust';
      trustBtn.textContent = 'Stop trusting this page';
      trustNote.textContent = 'The page will be scanned again and blocked if the model still flags it.';
    }
    trustBtn.disabled = false;
    trustActions.style.display = trustAction ? 'flex' : 'none';
  }

  function renderRecord(record, fallbackUrl) {
    renderTrustActions(record);
    if (!record) {
      statusCard.className = 'status-card idle';
      statusIcon.innerHTML = ICONS.idle;
      statusHeading.textContent = 'Awaiting Tab Content';
      statusDescription.textContent = 'Navigate to any web page or click refresh to initiate real-time inspection.';
      if (confidenceMeter) confidenceMeter.style.display = 'none';
      if (detailsSection) detailsSection.style.display = 'none';
      if (liveDot) liveDot.style.background = '#888888';
      return;
    }

    const confScore = record.confidence !== undefined ? Number(record.confidence) : 0;
    const confPctStr = (confScore * 100).toFixed(1) + '%';

    if (detailsSection) detailsSection.style.display = 'block';
    
    // Verdict Pill
    const rawStatus = (record.status || record.label || 'unknown').toLowerCase();
    const verdictNames = { user_trusted: 'TRUSTED BY YOU' };
    if (detailClass) {
      detailClass.textContent = record.source === 'trusted_list' ? 'TRUSTED SITE'
        : record.source === 'known_url' ? 'KNOWN PHISHING'
        : record.source === 'trusted_site_form' ? 'POSSIBLY HACKED'
        : (verdictNames[rawStatus] || rawStatus.toUpperCase());
      detailClass.className = `telemetry-val ${rawStatus}`;
    }

    // List decisions are not predictions, so they have no percentage.
    if (detailConfidence) {
      detailConfidence.textContent = record.source === 'known_url' ? 'Confirmed list'
        : record.source === 'trusted_list' ? 'Trusted list'
        : record.source === 'trusted_site_form' ? 'Form check' : confPctStr;
    }

    if (detailLength) {
      detailLength.textContent = (record.textLength !== undefined ? record.textLength : '—') + ' chars';
    }

    if (detailUrl) {
      detailUrl.textContent = record.url || fallbackUrl || 'Active Tab';
    }

    // Configure Confidence Gauge Bar
    if (confidenceMeter && confidenceBar && confidencePctLabel) {
      if ((record.status === 'phishing' || record.status === 'safe') && !['trusted_list', 'known_url', 'trusted_site_form'].includes(record.source)) {
        confidenceMeter.style.display = 'flex';
        confidencePctLabel.textContent = confPctStr;
        confidenceBar.style.width = `${Math.min(100, Math.max(5, confScore * 100))}%`;
        confidenceBar.style.backgroundColor = record.status === 'phishing' ? 'var(--threat)' : 'var(--safe)';
      } else {
        confidenceMeter.style.display = 'none';
      }
    }

    if (record.status === 'phishing' && record.source === 'known_url') {
      statusCard.className = 'status-card phishing';
      statusIcon.innerHTML = ICONS.phishing;
      statusHeading.textContent = 'Known Phishing Link';
      statusDescription.textContent = `This address is on the ${(record.providers || ['PhishTank', 'OpenPhish']).join(' / ')} list of confirmed phishing websites.`;
      if (liveDot) liveDot.style.background = 'var(--threat)';
    } else if (record.status === 'phishing' && record.source === 'trusted_site_form') {
      statusCard.className = 'status-card phishing';
      statusIcon.innerHTML = ICONS.phishing;
      statusHeading.textContent = 'Trusted Site May Be Hacked';
      statusDescription.textContent = `This website is on the trusted list, but its login form sends your password to ${record.form_destination}, a different website.`;
      if (liveDot) liveDot.style.background = 'var(--threat)';
    } else if (record.status === 'phishing') {
      statusCard.className = 'status-card phishing';
      statusIcon.innerHTML = ICONS.phishing;
      statusHeading.textContent = 'Deceptive Site Intercepted';
      statusDescription.textContent = 'High probability of credential harvesting or psychological deception.';
      if (liveDot) liveDot.style.background = 'var(--threat)';
    } else if (record.status === 'user_trusted') {
      statusCard.className = 'status-card user_trusted';
      statusIcon.innerHTML = ICONS.safe;
      statusHeading.textContent = 'Trusted by You';
      statusDescription.textContent = `You marked this page as safe. The model's verdict was phishing (${confPctStr}), so it is not blocked in this browser.`;
      if (liveDot) liveDot.style.background = 'var(--safe)';
    } else if (record.status === 'safe' && record.source === 'trusted_list') {
      statusCard.className = 'status-card safe';
      statusIcon.innerHTML = ICONS.safe;
      statusHeading.textContent = 'Trusted Website';
      statusDescription.textContent = 'This site is on the list of well-known websites, so it is cleared by its address.';
      if (liveDot) liveDot.style.background = 'var(--safe)';
    } else if (record.status === 'safe') {
      statusCard.className = 'status-card safe';
      statusIcon.innerHTML = ICONS.safe;
      statusHeading.textContent = 'Verified Legitimate';
      statusDescription.textContent = 'Page content evaluated as authentic and safe for user interaction.';
      if (liveDot) liveDot.style.background = 'var(--safe)';
    } else if (record.status === 'inconclusive') {
      statusCard.className = 'status-card inconclusive';
      statusIcon.innerHTML = ICONS.inconclusive;
      statusHeading.textContent = 'Inconclusive Analysis';
      statusDescription.textContent = 'Sparse DOM content (< 20 tokens) is insufficient for Bayesian convergence.';
      if (liveDot) liveDot.style.background = 'var(--inconclusive)';
    } else if (record.status === 'scanning') {
      statusCard.className = 'status-card scanning';
      statusIcon.innerHTML = ICONS.scanning;
      statusHeading.textContent = 'Inspecting Active Page...';
      statusDescription.textContent = 'Tokenizing DOM text & computing Multinomial posterior likelihood...';
      if (liveDot) liveDot.style.background = '#ffffff';
    } else {
      statusCard.className = 'status-card idle';
      statusIcon.innerHTML = ICONS.idle;
      statusHeading.textContent = 'Status: ' + (record.status || 'Ready');
      statusDescription.textContent = record.message || 'Heuristic inspection standing by.';
      if (liveDot) liveDot.style.background = 'var(--safe)';
    }
  }

  async function triggerLiveScan() {
    if (!activeTab || !activeTab.id) return;

    rescanBtn.classList.add('spinning');
    statusCard.className = 'status-card scanning';
    statusIcon.innerHTML = ICONS.scanning;
    statusHeading.textContent = 'Analyzing Active Page...';
    statusDescription.textContent = 'Extracting tokens and querying backend Bayesian engine...';
    if (confidenceMeter) confidenceMeter.style.display = 'none';

    chrome.tabs.sendMessage(activeTab.id, { type: 'TRIGGER_SCAN' }, (response) => {
      rescanBtn.classList.remove('spinning');

      if (chrome.runtime.lastError || !response) {
        // Fallback: check storage
        const key = `scan_tab_${activeTab.id}`;
        chrome.storage.session.get([key, 'lastScan'], (res) => {
          const rec = res[key] || res.lastScan;
          renderRecord(rec, activeTab.url);
        });
        return;
      }

      // Reload updated tab record
      const key = `scan_tab_${activeTab.id}`;
      chrome.storage.session.get([key, 'lastScan'], (res) => {
        const rec = res[key] || response;
        renderRecord(rec, activeTab.url);
      });
    });
  }

  // Load existing tab data
  if (activeTab && activeTab.id) {
    const key = `scan_tab_${activeTab.id}`;
    chrome.storage.session.get([key, 'lastScan'], (res) => {
      const record = res[key] || res.lastScan;

      if (record && record.url === activeTab.url) {
        renderRecord(record, activeTab.url);
      } else {
        renderRecord(null, activeTab.url);
        triggerLiveScan();
      }
    });
  }

  trustBtn.addEventListener('click', () => {
    if (!activeTab || !activeTab.id || !trustAction) return;
    trustBtn.disabled = true;
    const type = trustAction === 'trust' ? 'TRUST_PAGE' : 'UNTRUST_PAGE';
    chrome.runtime.sendMessage({ type, tabId: activeTab.id }, () => {
      void chrome.runtime.lastError;
      const key = `scan_tab_${activeTab.id}`;
      chrome.storage.session.get([key], (res) => renderRecord(res[key], activeTab.url));
    });
  });

  // Rescan button click handler
  rescanBtn.addEventListener('click', () => {
    triggerLiveScan();
  });
});
