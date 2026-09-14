(function () {
  const pageText = document.body ? document.body.innerText : '';
  const pageUrl = window.location.href;

  chrome.runtime.sendMessage({ type: 'SCAN_PAGE', pageText, pageUrl }, (response) => {
    if (response && response.status === 'phishing') {
      displayWarning(response, pageUrl);
    }
  });

  function displayWarning(result, url) {
    if (document.getElementById('phishing-warning-overlay')) return;

    const overlay = document.createElement('div');
    overlay.id = 'phishing-warning-overlay';
    overlay.innerHTML = [
      '<div class="pw-box">',
      '<h1>Phishing Warning</h1>',
      '<p>This page shows strong signs of a phishing attempt.</p>',
      '<p>Confidence: ' + (result.confidence * 100).toFixed(1) + '%</p>',
      '<p class="pw-url"></p>',
      '<button id="pw-leave">Leave this page</button>',
      '<button id="pw-proceed">Proceed anyway</button>',
      '</div>',
    ].join('');

    document.documentElement.appendChild(overlay);
    overlay.querySelector('.pw-url').textContent = url;

    document.getElementById('pw-leave').addEventListener('click', () => history.back());
    document.getElementById('pw-proceed').addEventListener('click', () => overlay.remove());
  }
})();
