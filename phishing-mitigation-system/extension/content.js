/**
 * AI-Powered Real-Time Phishing Mitigation System
 * Content Script (Manifest V3)
 *
 * Implements ContentScript from Chapter 3 (Figure 3.2, 3.3).
 * Fully supports:
 * - Dynamic Single Page Applications (SPA) & client-side route changes
 * - Automatic re-scanning on page navigation (e.g. unn.portal -> unn.portal/login)
 * - MutationObserver for dynamically injected login forms & deferred DOM elements
 * - On-demand scan triggers from BackgroundWorker and Popup UI
 */
(function () {
  'use strict';

  // Prevent duplicate execution if content script is injected multiple times
  if (window.__phishingMitigationShieldInjected) {
    return;
  }
  window.__phishingMitigationShieldInjected = true;

  class ContentScript {
    constructor() {
      this.currentUrl = window.location.href;
      this.lastScannedUrl = '';
      this.lastScannedText = '';
      this.lastFormKey = '';
      this.scanInProgress = false;
      this.mutationTimeout = null;
    }

    /**
     * Reads all visible text from the page DOM using document.body.innerText.
     */
    extractText() {
      if (!document.body) {
        return '';
      }
      return (document.body.innerText || '').trim();
    }

    /**
     * Where the page's password or card forms send their data (absolute URLs).
     * Only destinations are read, never what the user types. The backend uses
     * them to spot a hacked page on a trusted site sending passwords elsewhere.
     */
    extractFormTargets() {
      const targets = new Set();
      for (const form of document.querySelectorAll('form')) {
        if (!form.querySelector('input[type="password" i], input[autocomplete^="cc-" i]')) continue;
        // getAttribute, not form.action: an <input name="action"> can hide the property.
        const destinations = [form.getAttribute('action') || '',
          ...Array.from(form.querySelectorAll('[formaction]'), (el) => el.getAttribute('formaction') || '')];
        for (const destination of destinations) {
          try {
            targets.add(new URL(destination || window.location.href, document.baseURI).href);
          } catch (e) {
            // unparseable destination: ignore
          }
        }
      }
      return Array.from(targets).slice(0, 20);
    }

    /**
     * Passes the extracted text to the BackgroundWorker via chrome.runtime.sendMessage()
     */
    sendToBackend(text, url, callback, formTargets = []) {
      if (this.scanInProgress) {
        if (callback) callback({ status: 'in_progress' });
        return;
      }
      this.scanInProgress = true;

      chrome.runtime.sendMessage(
        {
          type: 'SCAN_PAGE',
          pageText: text,
          pageUrl: url,
          formTargets,
        },
        (response) => {
          this.scanInProgress = false;

          if (chrome.runtime.lastError) {
            console.warn('[PhishingMitigation] Scan notice:', chrome.runtime.lastError.message);
            if (callback) callback(null);
            return;
          }
          if (!response) {
            if (callback) callback(null);
            return;
          }

          if (response.status === 'phishing') {
            this.displayWarning(response, url);
          } else if (response.status === 'safe') {
            this.displaySafe(response);
          } else if (response.status === 'user_trusted') {
            this.removeOverlay();
            console.log('[PhishingMitigation] Page flagged by the model but trusted by the user. Not blocking.');
          } else if (response.status === 'inconclusive') {
            this.removeOverlay();
            console.log('[PhishingMitigation] Page scan inconclusive (<20 tokens). Proceeding silently.');
          }

          if (callback) callback(response);
        }
      );
    }

    /**
     * Performs a page scan if content or URL has changed (or if forced).
     */
    executeScan(force = false, callback = null) {
      const activeUrl = window.location.href;
      const text = this.extractText();
      const formTargets = this.extractFormTargets();
      const formKey = formTargets.join('\n');

      // Skip duplicate scan if URL, content and form destinations haven't changed, unless forced
      if (!force && activeUrl === this.lastScannedUrl && text === this.lastScannedText && formKey === this.lastFormKey) {
        if (callback) callback({ status: 'cached', url: activeUrl });
        return;
      }

      this.lastScannedUrl = activeUrl;
      this.lastScannedText = text;
      this.lastFormKey = formKey;
      this.currentUrl = activeUrl;

      this.sendToBackend(text, activeUrl, callback, formTargets);
    }

    /**
     * Removes the warning overlay if present (e.g. user navigated to safe page)
     */
    removeOverlay() {
      const existing = document.getElementById('phishing-warning-overlay');
      if (existing) {
        existing.classList.add('pw-dismissed');
        setTimeout(() => existing.remove(), 250);
      }
    }

    /**
     * Injects or updates a full-page warning overlay into the DOM
     */
    displayWarning(result, suspectUrl) {
      const confidencePct = ((result.confidence || 0) * 100).toFixed(1);
      const targetUrl = suspectUrl || window.location.href;

      let overlay = document.getElementById('phishing-warning-overlay');

      if (overlay) {
        // Update existing overlay with new verdict info
        const confEl = overlay.querySelector('.pw-confidence');
        if (confEl) confEl.textContent = `${confidencePct}%`;
        const urlEl = overlay.querySelector('.pw-url-text');
        if (urlEl) urlEl.textContent = targetUrl;
        this.describeWarningSource(overlay, result);
        overlay.classList.remove('pw-dismissed');
        return;
      }

      overlay = document.createElement('div');
      overlay.id = 'phishing-warning-overlay';
      overlay.innerHTML = `
        <div class="pw-card">
          <div class="pw-icon-badge">
            <svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="#ff453a" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
              <line x1="12" y1="9" x2="12" y2="13"></line>
              <line x1="12" y1="17" x2="12.01" y2="17"></line>
            </svg>
          </div>
          <div class="pw-title">Deceptive Website Blocked</div>
          <div class="pw-subtitle">Real-time Bayesian content inspection detected deceptive patterns, urgency coercion, or credential-harvesting indicators on this page.</div>

          <div class="pw-metrics">
            <div class="pw-metric-item">
              <span class="pw-metric-label">Threat Classification</span>
              <span class="pw-metric-value pw-danger">Phishing Detected</span>
            </div>
            <div class="pw-metric-item">
              <span class="pw-metric-label">Confidence Score</span>
              <span class="pw-metric-value pw-confidence">${confidencePct}%</span>
            </div>
          </div>

          <div class="pw-url-box">
            <span class="pw-url-label">Suspect URL:</span>
            <span class="pw-url-text">${targetUrl}</span>
          </div>

          <div class="pw-actions">
            <button id="pw-leave-btn" class="pw-btn pw-btn-primary">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M19 12H5M12 19l-7-7 7-7"/></svg>
              Leave This Page (Recommended)
            </button>
            <button id="pw-proceed-btn" class="pw-btn pw-btn-secondary">
              Proceed Anyway (Unsafe)
            </button>
            <button id="pw-trust-btn" class="pw-btn pw-btn-link">
              I know this page — it's safe
            </button>
          </div>

          <div class="pw-trust-confirm" id="pw-trust-confirm" hidden>
            <div class="pw-trust-title">Mark this page as safe?</div>
            <div class="pw-trust-text">Only do this if you are sure. This page will not be blocked again in this browser, and its text will be sent to the project team to review the mistake.</div>
            <div class="pw-trust-actions">
              <button id="pw-trust-yes" class="pw-btn pw-btn-safe">Yes, it's safe</button>
              <button id="pw-trust-cancel" class="pw-btn pw-btn-secondary">Cancel</button>
            </div>
          </div>

          <div class="pw-footer">
            Protected by Phishing Mitigation Shield — Developed by Godsvictory, John and Purity
          </div>
        </div>
      `;

      document.documentElement.appendChild(overlay);
      this.describeWarningSource(overlay, result);

      document.getElementById('pw-leave-btn')?.addEventListener('click', () => {
        if (window.history.length > 1) {
          window.history.back();
        } else {
          window.location.href = 'about:blank';
        }
      });

      document.getElementById('pw-proceed-btn')?.addEventListener('click', () => {
        this.removeOverlay();
      });

      const actions = overlay.querySelector('.pw-actions');
      const confirmBox = document.getElementById('pw-trust-confirm');
      document.getElementById('pw-trust-btn')?.addEventListener('click', () => {
        actions.hidden = true;
        confirmBox.hidden = false;
      });
      document.getElementById('pw-trust-cancel')?.addEventListener('click', () => {
        confirmBox.hidden = true;
        actions.hidden = false;
      });
      document.getElementById('pw-trust-yes')?.addEventListener('click', (event) => {
        const yesBtn = event.currentTarget; // currentTarget is cleared once the event finishes
        yesBtn.disabled = true;
        chrome.runtime.sendMessage({ type: 'TRUST_PAGE' }, (response) => {
          if (chrome.runtime.lastError || !response || response.status !== 'trusted') {
            console.warn('[PhishingMitigation] Could not mark page as safe.', chrome.runtime.lastError || response);
            yesBtn.disabled = false;
            return;
          }
          this.removeOverlay();
        });
      });
    }

    /**
     * Words the warning for what triggered it: a confirmed phishing link from
     * PhishTank/OpenPhish (cannot be marked safe) or the Naive Bayes classifier.
     */
    describeWarningSource(overlay, result) {
      const known = result.source === 'known_url';
      const hacked = result.source === 'trusted_site_form';
      const subtitle = overlay.querySelector('.pw-subtitle');
      const classification = overlay.querySelector('.pw-danger');
      const trustBtn = overlay.querySelector('#pw-trust-btn');
      if (subtitle) {
        subtitle.textContent = known
          ? `This address is on the ${(result.providers || ['PhishTank', 'OpenPhish']).join(' / ')} list of confirmed phishing websites.`
          : hacked
            ? `This is a trusted website, but this page's login form sends your password to ${result.form_destination}, a different website. The site may have been hacked.`
            : 'Real-time Bayesian content inspection detected deceptive patterns, urgency coercion, or credential-harvesting indicators on this page.';
      }
      if (classification) classification.textContent = known ? 'Known Phishing Link' : hacked ? 'Possibly Hacked Site' : 'Phishing Detected';
      // A list match is a confirmed report, not a prediction, so it has no percentage.
      const scoreLabel = overlay.querySelectorAll('.pw-metric-label')[1];
      if (scoreLabel) scoreLabel.textContent = known || hacked ? 'Evidence' : 'Confidence Score';
      if (known || hacked) {
        const scoreValue = overlay.querySelector('.pw-confidence');
        if (scoreValue) scoreValue.textContent = known ? 'Confirmed report' : 'Password sent off-site';
      }
      if (trustBtn) trustBtn.hidden = known;
    }

    /**
     * Updates UI / emits confirmation when page is legitimate.
     */
    displaySafe(result) {
      this.removeOverlay();
      console.log('[PhishingMitigation] Page verified as legitimate. Confidence: ' + ((result.confidence || 0) * 100).toFixed(1) + '%');
    }

    /**
     * Listens for SPA navigation (HTML5 History API) and URL changes
     */
    setupSpaAndUrlListeners() {
      const notifyUrlChange = () => {
        if (window.location.href !== this.lastScannedUrl) {
          this.executeScan(false);
        }
      };

      // Wrap history.pushState
      const originalPushState = history.pushState;
      if (typeof originalPushState === 'function') {
        history.pushState = function () {
          originalPushState.apply(this, arguments);
          window.dispatchEvent(new Event('phishing_shield_locationchange'));
        };
      }

      // Wrap history.replaceState
      const originalReplaceState = history.replaceState;
      if (typeof originalReplaceState === 'function') {
        history.replaceState = function () {
          originalReplaceState.apply(this, arguments);
          window.dispatchEvent(new Event('phishing_shield_locationchange'));
        };
      }

      window.addEventListener('popstate', notifyUrlChange);
      window.addEventListener('hashchange', notifyUrlChange);
      window.addEventListener('phishing_shield_locationchange', () => {
        setTimeout(notifyUrlChange, 50);
      });

      // Periodic check every 800ms for silent framework transitions
      setInterval(() => {
        if (window.location.href !== this.lastScannedUrl) {
          notifyUrlChange();
        }
      }, 800);
    }

    /**
     * Observes DOM mutations for dynamically loaded login forms or async content
     */
    setupDomObserver() {
      if (!window.MutationObserver) return;
      const OBSERVE = { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ['action', 'formaction', 'type'] };

      const observer = new MutationObserver((mutations) => {
        // Debounce mutations so we don't spam the classifier during rapid rendering
        if (this.mutationTimeout) {
          clearTimeout(this.mutationTimeout);
        }

        this.mutationTimeout = setTimeout(() => {
          const currentText = this.extractText();
          // Re-scan if significant text appeared or changed (>40 characters difference),
          // or a password form now sends its data somewhere else
          if (Math.abs(currentText.length - this.lastScannedText.length) > 40
              || this.extractFormTargets().join('\n') !== this.lastFormKey) {
            this.executeScan(false);
          }
        }, 600);
      });

      if (document.body) {
        observer.observe(document.body, OBSERVE);
      } else {
        document.addEventListener('DOMContentLoaded', () => {
          if (document.body) {
            observer.observe(document.body, OBSERVE);
          }
        });
      }
    }

    /**
     * Handles messages from background service worker and popup UI
     */
    setupMessageListener() {
      chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
        if (message.type === 'TRIGGER_SCAN' || message.type === 'FORCE_RESCAN') {
          this.executeScan(true, (result) => {
            sendResponse(result);
          });
          return true; // Keep channel open for async response
        }

        if (message.type === 'GET_PAGE_TEXT') {
          sendResponse({ text: this.extractText() });
          return false;
        }

        if (message.type === 'APPLY_TRUST') {
          this.removeOverlay();
          return false;
        }

        if (message.type === 'GET_DOM_STATE') {
          sendResponse({
            url: window.location.href,
            textLength: this.extractText().length,
            lastScannedUrl: this.lastScannedUrl,
          });
          return false;
        }

        return false;
      });
    }

    /**
     * Initializer method
     */
    init() {
      this.setupSpaAndUrlListeners();
      this.setupDomObserver();
      this.setupMessageListener();

      const runInitialScan = () => {
        this.executeScan(false);
        // Secondary verification after 1.2s to capture late-rendering dynamic scripts
        setTimeout(() => {
          const currentText = this.extractText();
          if (currentText.length !== this.lastScannedText.length) {
            this.executeScan(false);
          }
        }, 1200);
      };

      if (document.readyState === 'complete' || document.readyState === 'interactive') {
        runInitialScan();
      } else {
        window.addEventListener('DOMContentLoaded', runInitialScan);
      }
    }
  }

  const agent = new ContentScript();
  agent.init();
})();
