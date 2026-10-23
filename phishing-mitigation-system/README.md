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
6. Download the current confirmed phishing links (PhishTank + OpenPhish).
   **Run this on the day of a demo**: links older than 48 hours are ignored.
   ```
   php training/refresh_feeds.php
   ```
   If PhishTank refuses (HTTP 429, too many requests), the last good copy is
   kept; try again an hour later. Files go to `backend/data/` (not in Git).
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
- Confidence is calibrated. Raw Naive Bayes posteriors are almost always 0%
  or 100% (the independence assumption multiplies hundreds of correlated word
  likelihoods). `train.php` fits Platt scaling, P = 1 / (1 + e^-(a·s + b)) on
  the log-odds s, using pages from one website in five held out of a second
  model, so the percentage shown matches how often the model is right. Shown
  values are capped at 0.1%–99.9%.
- Warning cut-off: calibrated probability ≥ 0.70, as in Chapter 3
  (`PhishingClassifier::WARNING_THRESHOLD`).
- Independent benchmark (`php training/benchmark.php`): 86.7% accuracy,
  96.8% precision, 60.4% of phishing pages caught, 0.9% of legitimate pages
  wrongly warned. No benchmark website appears in the training data.
  5-fold cross-validation (`php training/evaluate.php`): 90.0% accuracy.
  The known-link check below is not part of these numbers.

## 4. How a page is checked

1. **Extension reads the page.** When a page loads (or its address or text
   changes), `content.js` reads the visible text and sends it with the URL
   to `background.js`, which POSTs both to `api/classify.php`.
2. **Known phishing link (address check).** If the exact address is on the
   PhishTank or OpenPhish list of confirmed phishing links (downloaded by
   `training/refresh_feeds.php`, used only while under 48 hours old), the page
   is phishing. This runs first, so a reported phishing page hosted on a
   trusted website is still blocked, and users cannot mark it as safe.
3. **Trusted-site list (address check).** If the page's host is on
   `backend/config/trusted_domains.txt` (Google, Facebook, Microsoft, UNN,
   JAMB, Nigerian banks, ...), it is safe and the model is skipped. Phishing
   kits copy these sites' login pages word for word, so text alone cannot
   tell the copy from the original. Shared-content hosts such as Google
   Docs/Sites/Forms and OneDrive are excluded and always go to the model.
   **A trusted site is not unchecked:** the extension also sends where the
   page's password or card forms submit (never what is typed). If any of them
   sends data to a website outside the trusted list, or by e-mail, the page is
   blocked as *Possibly Hacked Site*: a hacked page on a trusted site usually
   sends stolen passwords to the attacker's own server, while a real login
   page sends them to its own site or a trusted sign-in provider. The check
   reruns if a form's destination changes after the page loads. It cannot see
   an attacker who collects passwords on the same site, or sends them with
   scripts instead of the form; reported pages are then caught by step 2, and
   removing the domain from `trusted_domains.txt` protects every user at once.
4. **Naive Bayes (text check).** Otherwise the first 200 words are
   preprocessed. Fewer than 20 usable features is *inconclusive*; a
   calibrated phishing probability of at least 0.70 is *phishing*; anything
   else is *safe*.
5. **Logged.** Every verdict is written to `scan_log` (see `audit.php`).
6. **User's own decision.** If the user earlier marked this exact page as
   safe, the extension shows "Trusted by you" instead of blocking. The
   model's verdict is still logged.
7. **Warning.** A phishing verdict shows the full-page warning: *Leave*,
   *Proceed anyway*, or *I know this page — it's safe*.

### Demo: a hacked trusted site

`trusted-demo.localhost` is on the trusted list for demos only (browsers send
every `*.localhost` address to your own computer). Open
`http://trusted-demo.localhost/testbench/hacked_trusted_site.html` (add the
port if your server uses one, e.g. `:8000`): it looks like the UNN login but
its form sends the password to `collect-passwords.example`, so it is blocked
as *Possibly Hacked Site*. `unn_legitimate_login.html` on the same address is
trusted and not blocked.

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
