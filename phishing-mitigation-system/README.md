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
4. Add training text files to `backend/training/corpus/phishing/*.txt`
   and `backend/training/corpus/legitimate/*.txt` (3 samples of each are
   included so you can test the pipeline immediately — replace/expand
   with 60-100+ real files per class before your evaluation chapter).
5. Train the model:
   ```
   cd C:\laragon\www\backend
   php training/train.php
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
  It implements the exact formulas in Section 3.4.6.

## 4. Next steps

- Replace the sample corpus with a real one (60-100+ files per class).
- Tighten `Access-Control-Allow-Origin` in `api/classify.php` before final
  demo (currently `*` for ease of local testing).
- Add extension icons to `extension/icons/` and reference them in
  `manifest.json` if you want a custom toolbar icon (optional).
