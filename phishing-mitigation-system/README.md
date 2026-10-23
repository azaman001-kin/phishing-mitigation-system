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
   - Run `database/schema.sql`.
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
  only returns a label, not the confidence score the 0.70 threshold needs.
  It implements the exact formulas in Section 3.4.6: each class uses its own
  feature total in the Laplace denominator.
- Training data: 20,456 real web pages from the PhreshPhish dataset
  (https://huggingface.co/datasets/phreshphish/phreshphish, CC-BY-4.0, for
  anti-phishing research) plus the 115 hand-written samples. Features seen
  in fewer than 3 pages are dropped, and only the first 200 words of a page
  are used.
- Independent benchmark (`php training/benchmark.php`): 87.6% accuracy,
  88.5% precision, 70.4% of phishing pages caught, 4.3% of legitimate pages
  wrongly warned. No benchmark website appears in the training data.

## 4. Next steps

- Tighten `Access-Control-Allow-Origin` in `api/classify.php` before final
  demo (currently `*` for ease of local testing).
- Add extension icons to `extension/icons/` and reference them in
  `manifest.json` if you want a custom toolbar icon (optional).
