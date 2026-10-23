# AI-Powered Real-Time Phishing Mitigation System — Starter Project

Matches the architecture in Chapter 3 (ContentScript, BackgroundWorker,
TextPreprocessor, PhishingClassifier, ScanLogger). No Composer/php-ml
dependency is required to run this — the classifier is a self-contained
implementation of the Laplace-smoothed Multinomial Naive Bayes formulas
from Section 3.4.6, so there's nothing to `composer install` before you
can test it.

## 1. Backend (Laragon)

1. Copy the `backend/` folder into `C:\laragon\www\backend`.
   With Auto Virtual Hosts on (default), it'll be served at `http://backend.test`.
2. Start Apache/Nginx and MySQL from Laragon.
3. Import the schema:
   - Open HeidiSQL (Laragon tray icon → MySQL → HeidiSQL) or phpMyAdmin.
   - Run `database/schema.sql`. It is safe to run again on an existing
     database: it only adds missing tables (e.g. the new `mistake_report`).
4. A trained model (`backend/training/model/model.json`) is included, so the
   backend works straight away. To retrain it, first write the real web pages
   from `backend/training/datasets/` into the corpus folders (next to the
   hand-written samples), then train:
   ```
   cd C:\laragon\www\backend
   php training/import_dataset.php
   php training/train.php
   ```
5. Measure it on 2,210 real pages it has never seen (independent test), and
   with 5-fold cross-validation on the training corpus:
   ```
   php training/benchmark.php
   php training/evaluate.php
   ```
6. Sanity-check it before touching the extension or database:
   ```
   php training/quick_test.php "Your account will be suspended, verify now"
   php training/quick_test.php "Welcome to our store, browse our products"
   ```
7. Test the real endpoint with curl or Postman:
   ```
   curl -X POST http://backend.test/api/classify.php ^
     -H "Content-Type: application/json" ^
     -d "{\"page_text\":\"Verify your account immediately or it will be suspended\",\"page_url\":\"http://test.com\"}"
   ```

## 2. Extension

1. Open `extension/background.js` and confirm `API_ENDPOINT` matches your
   Laragon vhost (`http://backend.test/api/classify.php` by default).
2. To build the extension UI *before* the backend is ready, set
   `MOCK_MODE = true` in `background.js` — it returns a fake response so
   both team members can work in parallel.
3. Chrome → `chrome://extensions` → enable Developer mode → Load unpacked
   → select the `extension/` folder.
4. Visit any page — check the console (service worker "Inspect views" link
   on the extensions page) to confirm the POST request fires.

## 3. Known adjustments already made vs. the written chapters

- `scan_log.classification` ENUM includes `'inconclusive'` (Table 3.1 only
  listed phishing/legitimate, but 3.4.4/3.5.2 describe logging inconclusive
  scans too — this reconciles it).
- Classification is a self-implemented smoothed Naive Bayes rather than
  calling php-ml's `NaiveBayes::predict()` directly, because that method
  only returns a label, not the confidence score the warning threshold needs.
  It implements the exact formulas in Section 3.4.6: each class uses its own
  feature total in the Laplace denominator.
- Training data: 20,456 real web pages from the PhreshPhish dataset
  (https://huggingface.co/datasets/phreshphish/phreshphish, CC-BY-4.0, for
  anti-phishing research) plus the 115 hand-written samples. Features seen
  in fewer than 3 pages are dropped, and only the first 200 words of a page
  are used.
- Warning cut-off is 0.99 (`PhishingClassifier::WARNING_THRESHOLD`), not
  0.70: Naive Bayes posteriors are overconfident, and on the benchmark 0.99
  gives fewer false warnings (3.1% vs 4.3%) for 2 points less recall.
- Independent benchmark (`php training/benchmark.php`): 87.7% accuracy,
  91.3% precision, 68.2% of phishing pages caught, 3.1% of legitimate pages
  wrongly warned. No benchmark website appears in the training data.
  5-fold cross-validation (`php training/evaluate.php`): 92.3% accuracy.

## 4. How a page is checked

1. **Extension reads the page.** When a page loads (or its address or text
   changes), `content.js` reads the visible text and sends it with the URL
   to `background.js`, which POSTs both to `api/classify.php`.
2. **Trusted-site list (address check).** If the page's host is on
   `backend/config/trusted_domains.txt` (Google, Facebook, Microsoft, UNN,
   JAMB, Nigerian banks, ...), it is safe and the model is skipped. Phishing
   kits copy these sites' login pages word for word, so text alone cannot
   tell the copy from the original. Shared-content hosts such as Google
   Docs/Sites/Forms and OneDrive are excluded and always go to the model.
3. **Naive Bayes (text check).** Otherwise the first 200 words are
   preprocessed. Fewer than 20 usable features is *inconclusive*; a phishing
   posterior of at least 0.99 is *phishing*; anything else is *safe*.
4. **Logged.** Every verdict is written to `scan_log` (see `audit.php`).
5. **User's own decision.** If the user earlier marked this exact page as
   safe, the extension shows "Trusted by you" instead of blocking. The
   model's verdict is still logged.
6. **Warning.** A phishing verdict shows the full-page warning: *Leave*,
   *Proceed anyway*, or *I know this page — it's safe*.

### "I know this page — it's safe"

After a confirm step, the extension:

- remembers the page (scheme + host + path, ignoring `?query` and `#hash`)
  in this browser only (`chrome.storage.local`), so it is not blocked again;
  other pages on the same site are still checked;
- sends the URL, the model's verdict and the page text to `api/report.php`,
  which stores them in `mistake_report` ("Reported Mistakes" on `audit.php`).

Reports never retrain the model automatically: anyone could otherwise mark a
real phishing site as safe. Review them, and copy genuine mistakes into
`backend/training/corpus/legitimate/` before retraining. The popup shows
"Trusted by you" with a *Stop trusting this page* button that undoes it.

## 5. Next steps

- Tighten `Access-Control-Allow-Origin` in `api/classify.php` before final
  demo (currently `*` for ease of local testing).
- Add extension icons to `extension/icons/` and reference them in
  `manifest.json` if you want a custom toolbar icon (optional).
